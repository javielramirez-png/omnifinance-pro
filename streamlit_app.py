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

in_secrets = "ED25519_SEED" in st.secrets
raw_len = len(str(st.secrets.get("ED25519_SEED", "") or ""))
st.caption(f"in_secrets={in_secrets} | raw_len={raw_len} | seed_hex_len={len(seed_hex)}")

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
        payload = {
            "action": "omnifinance.closure",
            "timestamp": int(time.time()),
            "nonce": secrets.token_hex(16),
            "source": "omnifinance-pro",
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        content_hash = hashlib.sha256(canonical).hexdigest()
        sig_hex = priv.sign(canonical).hex()

        body = {
            "contentHash": content_hash,
            "authorAlias": "omnifinance-pro",
            "metrics": {
                "source": "omnifinance-pro",
                "action": payload["action"],
                "timestamp": payload["timestamp"],
                "nonce": payload["nonce"],
                "keystrokes": 100,
                "durationMs": 12000,
                "pasteEvents": 0,
                "humanScore": 100,
            },
            "kid": kid,
            "signature": sig_hex,
            "payload": payload,
        }

        r = requests.post(API_URL, json=body, timeout=30)
        st.write("HTTP:", r.status_code)
        if r.headers.get("content-type", "").startswith("application/json"):
            st.json(r.json())
        else:
            st.json({"raw": r.text})
    except Exception as exc:
        st.error(f"Error al emitir el cierre: {exc}")
