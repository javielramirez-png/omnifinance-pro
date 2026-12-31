import json
import hashlib
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BASE_URL = "https://auditglobalintelligence.com"


def compute_dataset_hash(entries: list[dict]) -> str:
    """Calcula el SHA-256 determinista del lote contable sin alterar el cierre."""
    canonical = sorted(
        [
            {
                "entryId": str(e["entryId"]).strip(),
                "timestamp": str(e.get("timestamp") or "").strip() or None,
                "periodKey": str(e["periodKey"]).strip(),
                "cycleParity": str(e.get("cycleParity") or "default").strip(),
                "amount": e["amount"],
                "accountCode": str(e["accountCode"]).strip(),
                "isScheduledEvent": bool(e.get("isScheduledEvent", False)),
            }
            for e in entries
        ],
        key=lambda x: (
            x["accountCode"],
            x["cycleParity"],
            x["periodKey"],
            str(x["timestamp"]),
            x["entryId"],
        ),
    )
    serialized = json.dumps(canonical, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def verify_external_status(cert_id: str, base_url: str = BASE_URL) -> dict:
    """Consulta el estado del certificado y valida la firma Ed25519 contra /.well-known/public-key.pem."""
    pem_bytes = requests.get(f"{base_url}/.well-known/public-key.pem", timeout=15).content
    status = requests.get(f"{base_url}/api/v1/status/{cert_id}", timeout=15).json()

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


if __name__ == "__main__":
    print(json.dumps(verify_external_status("MQ-334C4C884091"), indent=2))
