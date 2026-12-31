import json
import hashlib
import urllib.request

BASE_URL = "https://auditglobalintelligence.com"


def _normalize_number(val):
    if isinstance(val, float) and val.is_integer():
        return int(val)
    return val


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


def verify_external_status(cert_id: str, base_url: str = BASE_URL) -> dict:
    """Consulta el estado del certificado y valida la firma Ed25519 contra /.well-known/public-key.pem."""
    pem_bytes = urllib.request.urlopen(f"{base_url}/.well-known/public-key.pem", timeout=15).read()
    status = json.loads(urllib.request.urlopen(f"{base_url}/api/v1/status/{cert_id}", timeout=15).read().decode('utf-8'))

    if not status.get("verified"):
        return {"verified": False, "certificateId": cert_id, "error": "Certificado no encontrado"}

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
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


if __name__ == "__main__":
    sample_t01 = [
        {"entryId": "T01-01", "timestamp": "2026-10-01T10:00:00Z", "periodKey": "2026-10", "cycleParity": "even", "amount": 1200.0, "accountCode": "5101", "isScheduledEvent": False},
        {"entryId": "T01-02", "timestamp": "2026-10-02T10:00:00Z", "periodKey": "2026-10", "cycleParity": "even", "amount": 1250.0, "accountCode": "5101", "isScheduledEvent": False},
        {"entryId": "T01-03", "timestamp": "2026-10-03T10:00:00Z", "periodKey": "2026-10", "cycleParity": "even", "amount": 1180.0, "accountCode": "5101", "isScheduledEvent": False},
        {"entryId": "T01-04", "timestamp": "2026-10-04T10:00:00Z", "periodKey": "2026-10", "cycleParity": "even", "amount": 1220.0, "accountCode": "5101", "isScheduledEvent": False},
        {"entryId": "T01-05", "timestamp": "2026-10-05T10:00:00Z", "periodKey": "2026-10", "cycleParity": "even", "amount": 9800.0, "accountCode": "5101", "isScheduledEvent": False},
    ]
    print(json.dumps({
        "t01DatasetHash": compute_dataset_hash(sample_t01),
        "liveCertificateCheck": verify_external_status("MQ-334C4C884091")
    }, indent=2))

def evaluate_series_scale(entries: list[dict]) -> dict:
    """Evaluacion de solo lectura (3 niveles MAD/MeanAD) en paridad con forensicSeries.js."""
    if not entries:
        return {"scaleMethod": "EMPTY", "median": 0, "mad": 0, "meanAd": 0}
    amounts = sorted(float(e["amount"]) for e in entries)
    n = len(amounts)
    mid = n // 2
    med = (amounts[mid - 1] + amounts[mid]) / 2.0 if n % 2 == 0 else amounts[mid]
    abs_devs = sorted(abs(x - med) for x in amounts)
    mad = (abs_devs[mid - 1] + abs_devs[mid]) / 2.0 if n % 2 == 0 else abs_devs[mid]
    mean_ad = sum(abs_devs) / n

    if mad > 0:
        method = "MAD_STANDARD"
    elif mean_ad > 0:
        method = "MEAN_AD_FALLBACK"
    else:
        method = "CONSTANT_SERIES"

    return {
        "scaleMethod": method,
        "median": round(med, 6),
        "mad": round(mad, 6),
        "meanAd": round(mean_ad, 6),
    }
