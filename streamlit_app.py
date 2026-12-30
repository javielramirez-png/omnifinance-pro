import os
import re
import time
import json
import hashlib
import secrets
import requests
import streamlit as st
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

API_URL = "https://merklequill-api.onrender.com/api/certify"

st.title("Omnifinance Pro — Sellado MerkleQuill")

kid = (
    str(st.secrets.get("ED25519_KID", "") or "")
    or os.getenv("ED25519_KID", "")
).strip()

raw_seed = (
    str(st.secrets.get("ED25519_SEED", "") or "")
    or os.getenv("ED25519_SEED", "")
)
seed_hex = re.sub(r"\s+", "", raw_seed.strip())
if seed_hex.lower().startswith("0x"):
    seed_hex = seed_hex[2:]

if not re.fullmatch(r"[0-9a-fA-F]{64}", seed_hex):
    st.error("Configura ED25519_SEED (64 caracteres hex) en Secrets.")
    st.stop()

if not kid:
    st.error("Configura ED25519_KID en Secrets.")
    st.stop()

st.success(f"Clave activa configurada: `{kid}`")

if st.button("Emitir cierre de prueba"):
    try:
        priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))

        now_sec = int(time.time())
        nonce = secrets.token_hex(16)
        domain = "omnifinance-pro.cierre"
        version = "mq-receipt/v1"
        issued_at = now_sec
        expires_at = now_sec + 120

        payload = {
            "action": "omnifinance.closure",
            "timestamp": now_sec,
            "nonce": nonce,
            "source": domain,
        }
        canonical_payload = json.dumps(
            payload, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        content_hash = hashlib.sha256(canonical_payload).hexdigest()

        canonical_receipt = "|".join([
            version,
            domain,
            kid,
            nonce,
            str(issued_at),
            str(expires_at),
            content_hash,
        ]).encode("utf-8")
        receipt_sig_hex = priv.sign(canonical_receipt).hex()

        body = {
            "contentHash": content_hash,
            "authorAlias": "omnifinance-pro",
            "metrics": {
                "source": domain,
                "action": payload["action"],
                "timestamp": now_sec,
                "nonce": nonce,
                "keystrokes": 100,
                "durationMs": 12000,
                "pasteEvents": 0,
                "humanScore": 100,
            },
            "receipt": {
                "version": version,
                "domain": domain,
                "kid": kid,
                "nonce": nonce,
                "issued_at": issued_at,
                "expires_at": expires_at,
                "payload_hash": content_hash,
                "signature": receipt_sig_hex,
            },
        }

        r = requests.post(API_URL, json=body, timeout=30)
        st.write("HTTP:", r.status_code)
        if r.headers.get("content-type", "").startswith("application/json"):
            st.json(r.json())
        else:
            st.json({"raw": r.text})
    except Exception as exc:
        st.error(f"Error al emitir el cierre: {exc}")
