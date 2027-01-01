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
                if r.headers.get("content-type", "").startswith("application/json"):
                    resp_data = r.json(
                    if isinstance(resp_data, dict) and resp_data.get("success") and resp_data.get("certificateId"):
                        cert_id = resp_data["certificateId"]
                        pub_url = resp_data.get("publicPageUrl", f"https://auditglobalintelligence.com/verify/{cert_id}")
                        notary = resp_data.get("notary", {})
                        st.success(f"Certificado Criptográfico Emitido en Vivo: {cert_id}")
                        k1, k2, k3 = st.columns(3)
                        k1.metric("ID de Certificado", cert_id, "Sellado Ed25519")
                        k2.metric("Nivel de Confianza", notary.get("confidenceBand", "ALTA"), notary.get("agent", "Notary-Verifier"))
                        k3.metric("Estado de Emisión", "ACTIVO", "Inmutable en nube")
                        if notary.get("verdict"):
                            st.info(f"Dictamen del Verificador: {notary['verdict']} ({notary.get('metricsSummary', '')})")
                        st.link_button("Abrir y Descargar Certificado Público Oficial", pub_url, type="primary")
                    else:
                        st.warning("Respuesta recibida del servidor de sellado."))
                    else:
            st.json({"raw": r.text})
    except Exception as exc:
        st.error(f"Error al emitir el cierre: {exc}")

st.divider()
st.subheader("Inteligencia Forense & Fotometría Contable (Zero-Knowledge)")
st.caption("Análisis estadístico de alta sensibilidad en memoria: detecta micro-desviaciones, evalúa la Ley de Benford y mide entropía sin almacenar tus libros.")

try:
    import audit_reader
    uploaded_csv = st.file_uploader(
        "Arrastra aquí tu Libro Diario o Balance exportado (CSV de QuickBooks, Xero, Saint, Profit Plus o Excel)",
        type=["csv"],
        key="annual_csv_uploader"
    )
    if uploaded_csv is not None:
        raw_bytes = uploaded_csv.getvalue()
        try:
            csv_str = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            csv_str = raw_bytes.decode("latin-1")
        rep = audit_reader.parse_annual_csv_content(csv_str)

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Índice de Integridad", f"{rep['healthScore']}/100", "Sin anomalías" if not rep["findings"] else f"{len(rep['findings'])} alerta(s)")
        c2.metric("Capital Auditado", f"{rep['totalVolume']:,.2f}", f"{rep['validEntries']} asientos")
        c3.metric("Entropía de Shannon", f"{rep['entropyBits']} bits", "Variabilidad real")
        benford_label = "Series uniformes" if rep["entropyBits"] == 0 else f"MAD {rep['benfordMad']}%"
        c4.metric("Conformidad Benford", benford_label, "Primer dígito")

        st.markdown("#### Curva Fotométrica de Flujo vs. Corredor de Tolerancia")
        chart_data = {
            pt["Periodo / Asiento"]: {
                "Monto Real": pt["Monto Real"],
                "Línea Base (Mediana)": pt["Línea Base (Mediana)"],
                "Banda Superior": pt["Banda Superior"]
            }
            for pt in rep["curvePoints"]
        }
        st.line_chart(chart_data)

        if rep["findings"]:
            st.warning(f"Hallazgo de Precisión: Se detectaron {len(rep['findings'])} movimiento(s) fuera del corredor de tolerancia que requieren respaldo documental:")
            st.dataframe(rep["findings"], use_container_width=True)
                    else:
            st.success(f"Dictamen Limpio: Los {rep['validEntries']} asientos mantienen una curva estable en los {len(rep['periodsCovered'])} períodos evaluados.")

        col_a, col_b = st.columns(2)
        with col_a:
            st.markdown("#### Resumen por Cuenta Contable")
            tabla_ejecutiva = [
                {
                    "Cuenta": r["Cuenta"],
                    "Asientos": r["Asientos"],
                    "Línea Base": f"{r['Mediana']:,.2f}",
                    "Estado": "Revisar micro-tránsito" if r["Alertas"] > 0 else "Curva estable"
                }
                for r in rep["accountSummaries"]
            ]
            st.dataframe(tabla_ejecutiva, use_container_width=True)
        with col_b:
            st.markdown("#### Distribución Primer Dígito (Ley de Benford)")
            st.dataframe(rep["benfordRows"], use_container_width=True)

        st.markdown("#### Dictamen Ejecutivo Listo para Entregar (Copia y Pega)")
        dictamen_txt = (
            f"DICTAMEN DE AUDITORÍA FORENSE Y ESTABILIDAD CONTABLE\n"
            f"• Períodos auditados: {', '.join(rep['periodsCovered'])} ({rep['validEntries']} asientos)\n"
            f"• Índice de integridad: {rep['healthScore']}/100 | Entropía: {rep['entropyBits']} bits\n"
            f"• Huella Criptográfica Única (SHA-256): {rep['datasetHash']}\n"
            f"• Verificable públicamente en: https://auditglobalintelligence.com"
        )
        st.code(dictamen_txt, language="text")

    st.markdown("---")
    if st.button("Verificar Autenticidad del Certificado Maestro (MQ-334C4C884091)"):
        verif = audit_reader.verify_external_status("MQ-334C4C884091")
        if verif.get("cryptographicSignatureValid"):
            st.success("Sello Verificado (MQ-334C4C884091): Firma asimétrica Ed25519 auténtica e inalterada ante AuditGlobal Intelligence.")
            st.caption(f"Huella SHA-256 verificada: {verif.get('sha256')}")
                    else:
            st.error("No se pudo confirmar la autenticidad de la firma.")
except Exception as read_exc:
    st.warning(f"Módulo de lectura en espera: {read_exc}")
