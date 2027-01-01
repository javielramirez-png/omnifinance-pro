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
st.caption("Vertical Financiera y Fiscal impulsada por **MerkleQuill Cloud** (Autoría Humana vs. IA • Gobernanza EU AI Act • Sellado Ed25519) — [Ir al Portal Principal MerkleQuill](https://auditglobalintelligence.com)")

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
            resp_data = r.json()
            if isinstance(resp_data, dict) and resp_data.get('success') and resp_data.get('certificateId'):
                cert_id = resp_data['certificateId']
                pub_url = resp_data.get('publicPageUrl', f'https://auditglobalintelligence.com/verify/{cert_id}')
                notary = resp_data.get('notary', {})
                st.success(f'Certificado CriptogrÃ¡fico Emitido en Vivo: {cert_id}')
                k1, k2, k3 = st.columns(3)
                k1.metric('ID de Certificado', cert_id, 'Sellado Ed25519')
                k2.metric('Nivel de Confianza', notary.get('confidenceBand', 'ALTA'), notary.get('agent', 'Notary-Verifier'))
                k3.metric('Estado de EmisiÃ³n', 'ACTIVO', 'Inmutable en nube')
                if notary.get('verdict'):
                    st.info(f"Dictamen del Verificador: {notary['verdict']} ({notary.get('metricsSummary', '')})")
                st.link_button('Abrir y Descargar Certificado PÃºblico Oficial', pub_url, type='primary')
            else:
                st.warning('Respuesta recibida del servidor de sellado.')
        else:
            st.json({"raw": r.text})
    except Exception as exc:
        st.error(f"Error al emitir el cierre: {exc}")

st.divider()
st.subheader("Inteligencia Forense, Aseguramiento NIIF & Blindaje Fiscal")
st.caption("Procesamiento Zero-Knowledge en memoria: diagnostica anomalías, riesgos tributarios y cumplimiento internacional sin almacenar tus datos.")

try:
    import audit_reader
    perfil = st.selectbox(
        "Selecciona el enfoque de revisión:",
        [
            "Contabilidad General (NIIF / IFRS / VEN-NIF)",
            "Conciliaciones Bancarias y Transferencias",
            "Inversiones y Tesorería Corporativa",
            "Movimientos Crypto y Activos Digitales"
        ]
    )

    uploaded_csv = st.file_uploader(
        "Arrastra aquí tu archivo Excel (.xlsx / .xls), CSV o PDF tabular (QuickBooks, Xero, SAP, Saint, Profit, Banco o Exchange)",
        type=["csv", "xlsx", "xls", "pdf"],
        key="annual_csv_uploader"
    )

    if uploaded_csv is not None:
        raw_bytes = uploaded_csv.getvalue()
        rep = audit_reader.parse_annual_file_bytes(raw_bytes, uploaded_csv.name, domain_profile=perfil)

        # 1. Tarjetas KPI Ejecutivas (Lenguaje 100% Humano)
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Salud Contable y Fiscal", f"{rep['healthScore']}/100", "Íntegro" if not rep["findings"] else f"{len(rep['findings'])} hallazgo(s)")
        c2.metric("Capital Auditado", f"{rep['totalVolume']:,.2f}", f"{rep['validEntries']} movimientos")
        div_label = "Uniforme" if rep["entropyBits"] == 0 else ("Dinámica" if rep["entropyBits"] >= 1.5 else "Repetitiva")
        c3.metric("Diversidad Operativa", div_label, f"~{rep['hoursSaved']} hrs ahorradas")
        auth_label = "Revisar patrón" if rep["topDigitAlert"] else "Orgánico"
        c4.metric("Autenticidad Natural", auth_label, "Control de dígitos")

        if rep["topDigitAlert"]:
            st.info(f"Patrón de Dígitos Detectado: {rep['topDigitAlert']}")

        # 2. Radar Visual (Curva Fotometrica Aletheia)
        st.markdown("#### Radar de Micro-Desviaciones vs. Línea Base Histórica")
        chart_rows = [
            {
                "Movimiento": pt["Periodo / Asiento"],
                "Monto Real": pt["Monto Real"],
                "Línea Base": pt["Linea Base"],
                "Banda Superior": pt["Banda Superior"]
            }
            for pt in rep["curvePoints"]
        ]
        st.line_chart(chart_rows, x="Movimiento", y=["Monto Real", "Línea Base", "Banda Superior"])
        st.info(
            "**Cómo interpretar este radar en 10 segundos:** "
            "**Monto Real** muestra cada movimiento registrado; **Línea Base** representa el comportamiento habitual de tu cuenta; "
            "**Banda Superior** marca el límite de normalidad. Si un pico del Monto Real supera la Banda Superior, el sistema lo señala abajo para revisión documental."
        )

        # 3. Hallazgos Puntuales Accionables (Siempre visibles)
        st.markdown("#### Asientos y Movimientos Dudosos Aislados para Revisión")
        if rep["findings"]:
            st.error(f"Alerta de Auditoría: Se detectaron {len(rep['findings'])} punto(s) crítico(s) que requieren verificación documental inmediata:")
            st.dataframe(rep["findings"], use_container_width=True)
        else:
            st.success(f"Sin Asientos Dudosos: Los {rep['validEntries']} movimientos mantienen coherencia estructural y fiscal en {len(rep['periodsCovered'])} período(s).")

        # 4. Pestanas Ejecutivas: NIIF/IFRS vs Simulador Fiscal
        tab_niif, tab_fiscal, tab_cuentas = st.tabs([
            "Aseguramiento NIIF / IFRS",
            "Simulador de Riesgo Fiscal",
            "Resumen por Cuenta / Activo"
        ])
        with tab_niif:
            st.dataframe(rep["ifrsChecks"], use_container_width=True)
        with tab_fiscal:
            st.dataframe(rep["taxChecks"], use_container_width=True)
        with tab_cuentas:
            tabla_ejecutiva = [
                {
                    "Cuenta / Activo": r["Cuenta"],
                    "Movimientos": r["Asientos"],
                    "Volumen Total": f"{r['Volumen']:,.2f}",
                    "Línea Base": f"{r['Mediana']:,.2f}",
                    "Estado": "Revisar micro-tránsito" if r["Alertas"] > 0 else "Estable"
                }
                for r in rep["accountSummaries"]
            ]
            st.dataframe(tabla_ejecutiva, use_container_width=True)

        # 5. Informe Narrativo Completo Adaptado al Caso
        st.markdown("#### Informe Ejecutivo Personalizado del Caso (Listo para Copiar y Entregar)")
        narrativa = rep.get("executiveNarrative", "")
        st.info(narrativa)
        dictamen_txt = (
            f"INFORME DE AUDITORÍA FORENSE, NIIF/IFRS Y COHERENCIA FISCAL (ZERO-KNOWLEDGE)\n\n"
            f"{narrativa}\n\n"
            f"RESUMEN DE CONTROL:\n"
            f"• Enfoque: {rep['domainProfile']} | Períodos: {', '.join(rep['periodsCovered'])} ({rep['validEntries']} mov.)\n"
            f"• Índice de salud contable/fiscal: {rep['healthScore']}/100 | Hallazgos puntuales: {len(rep['findings'])}\n"
            f"• Huella Criptográfica Única (SHA-256): {rep['datasetHash']}\n"
            f"• Verificable públicamente en: https://auditglobalintelligence.com"
        )
        st.code(dictamen_txt, language="text")

        # 6. Laboratorio Tecnico Oculto (Para Auditores de Sistemas)
        with st.expander("Laboratorio Técnico Oculto (Para Auditores de Sistemas: Benford, Entropía y Sigma)"):
            st.caption(f"Entropía de Shannon: {rep['entropyBits']} bits | Benford MAD: {rep['benfordMad']}%")
            st.dataframe(rep["benfordRows"], use_container_width=True)
            st.info(
                "**Cómo interpretar la Ley de Benford en 10 segundos:** En registros financieros naturales y orgánicos, alrededor del **30%** de las cifras comienzan con el dígito **1** y menos del **5%** comienzan con **9**. "
                "Cuando la columna **Real (%)** supera por amplio margen a **Benford (%)** en dígitos altos (como 4, 8 o 9), suele indicar ajustes manuales, estimaciones redondeadas o fraccionamiento de pagos justo debajo de un umbral de autorización."
            )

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
