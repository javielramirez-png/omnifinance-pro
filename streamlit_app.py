import streamlit as st
import requests, hashlib, json, secrets, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

API_URL = "https://merklequill-api.onrender.com/api/certify"

st.title("Omnifinance Pro — Sellado MerkleQuill")

kid = st.secrets.get("ED25519_KID", "")
seed_hex = st.secrets.get("ED25519_SEED", "").strip()

if len(seed_hex) != 64:
    st.error("Configura ED25519_SEED (64 caracteres hex) en Secrets.")
    st.stop()

st.success(f"Clave activa configurada: `{kid}`")

if st.button("Emitir cierre de prueba"):
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
    payload = {
        "action": "omnifinance.closure",
        "timestamp": int(time.time()),
        "nonce": secrets.token_hex(16),
        "source": "omnifinance-pro",
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    sig_hex = priv.sign(canonical).hex()
    body = {
        "kid": kid,
        "payload": payload,
        "payload_hash": hashlib.sha256(canonical).hexdigest(),
        "signature": sig_hex,
    }
    r = requests.post(API_URL, json=body, timeout=20)
    st.write("HTTP:", r.status_code)
    st.json(r.json() if r.headers.get("content-type", "").startswith("application/json") else {"raw": r.text})
