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

st.divider()
st.subheader("Auditoria y Verificacion Externa (Solo Lectura - v1.1)")
try:
    import audit_reader
    sample_batch = [
        {"entryId": "LOTE-01", "timestamp": "2026-12-30T10:00:00Z", "periodKey": "2026-12", "cycleParity": "even", "amount": 5000, "accountCode": "6102", "isScheduledEvent": False},
        {"entryId": "LOTE-02", "timestamp": "2026-12-30T11:00:00Z", "periodKey": "2026-12", "cycleParity": "even", "amount": 5000, "accountCode": "6102", "isScheduledEvent": False},
        {"entryId": "LOTE-03", "timestamp": "2026-12-30T12:00:00Z", "periodKey": "2026-12", "cycleParity": "even", "amount": 5000, "accountCode": "6102", "isScheduledEvent": False},
        {"entryId": "LOTE-04", "timestamp": "2026-12-30T13:00:00Z", "periodKey": "2026-12", "cycleParity": "even", "amount": 19500, "accountCode": "6102", "isScheduledEvent": False},
    ]
    ds_hash = audit_reader.compute_dataset_hash(sample_batch)
    scale_info = audit_reader.evaluate_series_scale(sample_batch)
    st.code(f"datasetHash (SHA-256): {ds_hash}\nscaleMethod: {scale_info['scaleMethod']} (MAD={scale_info['mad']}, MeanAD={scale_info['meanAd']}, sigma={scale_info['sigma']})")

    
    st.markdown("#### Cargar Libro Diario / Balance Anual (CSV — Procesamiento Local Zero-Knowledge)")
    uploaded_csv = st.file_uploader(
        "Selecciona el archivo CSV exportado de tu sistema contable (QuickBooks, Xero, Saint, Profit, Excel). No se almacena en servidores.",
        type=["csv"],
        key="annual_csv_uploader"
    )
    if uploaded_csv is not None:
        raw_bytes = uploaded_csv.getvalue()
        try:
            csv_str = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            csv_str = raw_bytes.decode("latin-1")
        parsed_report = audit_reader.parse_annual_csv_content(csv_str)
        st.success(f"Libro contable verificado en memoria: {parsed_report['validEntries']} asientos analizados en {len(parsed_report['periodsCovered'])} períodos (sus datos no se guardan en ningún servidor).")
        
        estado_map = {
            "CONSTANT_SERIES": "Sin variaciones (Montos uniformes)",
            "MAD_STANDARD": "Comportamiento normal",
            "MEAN_AD_FALLBACK": "Alta repetición (Revisar picos)",
            "EMPTY": "Sin movimientos"
        }
        tabla_contable = [
            {
                "Cuenta Contable": row["Cuenta"],
                "Asientos": row["Asientos"],
                "Monto Típico (Mediana)": f"{row['Mediana']:,.2f}",
                "Diagnóstico de Auditoría": estado_map.get(row["MetodoEscala"], row["MetodoEscala"])
            }
            for row in parsed_report["accountSummaries"]
        ]
        st.dataframe(tabla_contable, use_container_width=True)
        with st.expander("Ver huella criptográfica del ejercicio (SHA-256 para respaldo de auditoría)"):
            st.code(f"Huella Digital Única (SHA-256): {parsed_report['datasetHash']}\nPeríodos cubiertos: {', '.join(parsed_report['periodsCovered'])}")

    if st.button("Comprobar autenticidad de certificado en vivo (MQ-334C4C884091)"):
        verif = audit_reader.verify_external_status("MQ-334C4C884091")
        if verif.get("cryptographicSignatureValid"):
            st.success("Certificado Auténtico e Inalterado (MQ-334C4C884091) — Firma digital verificada ante AuditGlobal Intelligence.")
        else:
            st.error("No se pudo validar la autenticidad del certificado.")
        with st.expander("Ver evidencia técnica para auditoría de sistemas"):
            st.json(verif)
except Exception as read_exc:
    st.warning(f"Modulo de lectura v1.1 en espera: {read_exc}")

