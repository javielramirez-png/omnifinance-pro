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
