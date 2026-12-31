import json
import hashlib
import urllib.request

BASE_URL = "https://auditglobalintelligence.com"
MAD_CONSISTENCY_FACTOR = 1.4826
MEAN_AD_CONSISTENCY_FACTOR = 1.2533

def _normalize_number(val):
    if isinstance(val, float) and val.is_integer():
        return int(val)
    return val

def _median(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    n = len(ordered)
    mid = n // 2
    return (ordered[mid - 1] + ordered[mid]) / 2.0 if n % 2 == 0 else float(ordered[mid])

def compute_dataset_hash(entries: list[dict]) -> str:
    """Calcula el SHA-256 determinista byte a byte identico a canonicalizeEntries() en JS."""
    normalized = [
        {
            "entryId": str(e["entryId"]).strip(),
            "timestamp": str(e["timestamp"]).strip() if e.get("timestamp") else None,
            "periodKey": str(e["periodKey"]).strip(),
            "cycleParity": str(e["cycleParity"]).strip() if e.get("cycleParity") else "default",
            "amount": _normalize_number(e["amount"]),
            "accountCode": str(e["accountCode"]).strip(),
            "isScheduledEvent": bool(e.get("isScheduledEvent", False)),
        }
        for e in entries
    ]
    canonical = sorted(
        normalized,
        key=lambda x: (
            x["accountCode"],
            x["cycleParity"],
            x["periodKey"],
            "null" if x["timestamp"] is None else x["timestamp"],
            x["entryId"],
        ),
    )
    serialized = json.dumps(canonical, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()

def evaluate_series_scale(entries: list[dict]) -> dict:
    """Evaluacion de solo lectura (3 niveles MAD/MeanAD + sigma) en paridad con forensicSeries.js."""
    if not entries:
        return {"scaleMethod": "EMPTY", "median": 0, "mad": 0, "meanAd": 0, "sigma": 0}

    amounts = [float(e["amount"]) for e in entries]
    med = _median(amounts)
    abs_devs = [abs(x - med) for x in amounts]
    mad = _median(abs_devs)
    mean_ad = sum(abs_devs) / len(abs_devs)

    if mad > 0:
        method = "MAD_STANDARD"
        sigma = MAD_CONSISTENCY_FACTOR * mad
    elif mean_ad > 0:
        method = "MEAN_AD_FALLBACK"
        sigma = MEAN_AD_CONSISTENCY_FACTOR * mean_ad
    else:
        method = "CONSTANT_SERIES"
        sigma = 0.0

    return {
        "scaleMethod": method,
        "median": round(med, 6),
        "mad": round(mad, 6),
        "meanAd": round(mean_ad, 6),
        "sigma": round(sigma, 6),
    }

def verify_external_status(cert_id: str, base_url: str = BASE_URL) -> dict:
    """Consulta el estado del certificado y valida la firma Ed25519 contra /.well-known/public-key.pem."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    pem_bytes = urllib.request.urlopen(f"{base_url}/.well-known/public-key.pem", timeout=15).read()
    status = json.loads(urllib.request.urlopen(f"{base_url}/api/v1/status/{cert_id}", timeout=15).read().decode("utf-8"))

    if not status.get("verified"):
        return {"verified": False, "certificateId": cert_id, "error": "Certificado no encontrado"}

    pub_key = serialization.load_pem_public_key(pem_bytes)
    assert isinstance(pub_key, Ed25519PublicKey)

    author = status.get("author") or status.get("authorAlias") or "omnifinance-pro"
    ts = str(status["timestamp"])
    candidates = [ts]
    if ts.endswith("+00:00"):
        candidates.append(ts.replace("+00:00", "Z"))
        candidates.append(ts.replace("+00:00", ".000Z"))

    sig_bytes = bytes.fromhex(status["ed25519Signature"])
    is_valid = False
    for candidate_ts in candidates:
        canonical_msg = "|".join([
            str(status["certificateId"]),
            "MerkleQuill",
            str(status["sha256"]),
            str(author),
            str(status.get("humanScore", 0)),
            str(status.get("shannonEntropy", 0)),
            candidate_ts,
        ]).encode("utf-8")
        try:
            pub_key.verify(sig_bytes, canonical_msg)
            is_valid = True
            break
        except Exception:
            continue

    return {
        "certificateId": status["certificateId"],
        "sha256": status["sha256"],
        "publicKeyEndpoint": f"{base_url}/.well-known/public-key.pem",
        "cryptographicSignatureValid": is_valid,
    }


def _parse_flexible_amount(raw) -> float | None:
    if isinstance(raw, (int, float)):
        return float(raw)
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().replace(" ", "")
    if not cleaned:
        return None
    if "," in cleaned and cleaned.rfind(",") > cleaned.rfind("."):
        cleaned = cleaned.replace(".", "").replace(",", ".")
    else:
        cleaned = cleaned.replace(",", "")
    try:
        val = float(cleaned)
        return val if val == val and abs(val) != float("inf") else None
    except ValueError:
        return None

def parse_annual_csv_content(csv_text: str) -> dict:
    """Procesa un libro diario/balance CSV anual en memoria (Zero-Knowledge, sin guardar en disco)."""
    import csv
    import io

    lines = [l for l in csv_text.splitlines() if l.strip()]
    if len(lines) < 2:
        raise ValueError("El archivo CSV debe contener encabezados y al menos un asiento.")

    delimiter = ";" if ";" in lines[0] else ","
    reader = csv.DictReader(io.StringIO("\n".join(lines)), delimiter=delimiter)

    entries = []
    skipped = 0
    for idx, row in enumerate(reader, start=1):
        norm_row = {str(k).strip().lower(): (v.strip() if isinstance(v, str) else "") for k, v in row.items() if k}
        raw_date = norm_row.get("fecha") or norm_row.get("date") or norm_row.get("timestamp") or f"2026-01-01T00:00:00Z"
        period_key = raw_date[:7] if len(raw_date) >= 7 else "2026-12"
        account_code = norm_row.get("cuenta") or norm_row.get("account") or norm_row.get("accountcode") or "GENERAL"
        entry_id = norm_row.get("asiento") or norm_row.get("comprobante") or norm_row.get("num") or norm_row.get("entryid") or f"ANUAL-{idx:05d}"

        raw_amt = norm_row.get("monto") or norm_row.get("amount")
        if raw_amt is None and ("debit" in norm_row or "debe" in norm_row):
            d_val = _parse_flexible_amount(norm_row.get("debit") or norm_row.get("debe") or "0") or 0.0
            c_val = _parse_flexible_amount(norm_row.get("credit") or norm_row.get("haber") or "0") or 0.0
            amt = d_val - c_val
        else:
            amt = _parse_flexible_amount(raw_amt)

        if amt is None or not account_code:
            skipped += 1
            continue

        sched_raw = (norm_row.get("programado") or norm_row.get("isscheduledevent") or "false").lower()
        entries.append({
            "entryId": entry_id,
            "timestamp": raw_date if "T" in raw_date else f"{raw_date[:10]}T12:00:00Z",
            "periodKey": period_key,
            "cycleParity": "default",
            "amount": amt,
            "accountCode": account_code,
            "isScheduledEvent": sched_raw in ("true", "1", "si", "sí"),
        })

    if not entries:
        raise ValueError("No se encontraron asientos numericos validos en el CSV.")

    dataset_hash = compute_dataset_hash(entries)
    by_account = {}
    for e in entries:
        by_account.setdefault(e["accountCode"], []).append(e)

    account_summaries = []
    for acc, acc_entries in sorted(by_account.items()):
        sc = evaluate_series_scale(acc_entries)
        account_summaries.append({
            "Cuenta": acc,
            "Asientos": len(acc_entries),
            "MetodoEscala": sc["scaleMethod"],
            "Mediana": sc["median"],
            "Sigma": sc["sigma"],
        })

    return {
        "datasetHash": dataset_hash,
        "validEntries": len(entries),
        "skippedRows": skipped,
        "periodsCovered": sorted({e["periodKey"] for e in entries}),
        "accountSummaries": account_summaries,
    }
