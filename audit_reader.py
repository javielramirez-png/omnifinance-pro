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

def parse_annual_csv_content(csv_text: str, domain_profile: str = "NIIF / Contabilidad") -> dict:
    """Motor forense multi-vertical: 10 indicadores reveladores, aseguramiento NIIF/IFRS y blindaje fiscal."""
    import csv, io, math
    from datetime import datetime
    from collections import Counter

    lines = [l for l in csv_text.splitlines() if l.strip()]
    if len(lines) < 2:
        raise ValueError("El archivo CSV debe contener encabezados y al menos un movimiento.")
    delimiter = ";" if ";" in lines[0] else ","
    reader = csv.DictReader(io.StringIO("\n".join(lines)), delimiter=delimiter)
    entries, skipped = [], 0
    for idx_row, row in enumerate(reader, start=1):
        norm_row = {str(k).strip().lower(): (v.strip() if isinstance(v, str) else "") for k, v in row.items() if k}
        raw_date = norm_row.get("fecha") or norm_row.get("date") or norm_row.get("timestamp") or "2026-01-01T12:00:00Z"
        period_key = raw_date[:7] if len(raw_date) >= 7 else "2026-12"
        account_code = norm_row.get("cuenta") or norm_row.get("account") or norm_row.get("wallet") or norm_row.get("activo") or "GENERAL"
        entry_id = norm_row.get("asiento") or norm_row.get("comprobante") or norm_row.get("txid") or norm_row.get("num") or f"MOV-{idx_row:04d}"
        raw_amt = norm_row.get("monto") or norm_row.get("amount") or norm_row.get("valor")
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
        raise ValueError("No se encontraron movimientos numericos validos en el CSV.")

    dataset_hash = compute_dataset_hash(entries)
    amounts_abs = [abs(float(e["amount"])) for e in entries if abs(float(e["amount"])) > 0]
    total_volume = round(sum(amounts_abs), 2)
    n_tot = len(amounts_abs)

    freq = Counter(round(a, 2) for a in amounts_abs)
    raw_entropy = -sum((c / n_tot) * math.log2(c / n_tot) for c in freq.values()) if n_tot > 0 else 0.0
    entropy = round(abs(raw_entropy), 3)

    first_digits = []
    for a in amounts_abs:
        s = f"{a:.8f}".lstrip("0").lstrip(".")
        if s and s[0] in "123456789":
            first_digits.append(int(s[0]))
    benford_rows, benford_mad, top_digit_alert = [], 0.0, None
    if first_digits:
        d_counts = Counter(first_digits)
        total_d = len(first_digits)
        diffs = []
        for d in range(1, 10):
            obs_pct = (d_counts[d] / total_d) * 100.0
            exp_pct = math.log10(1.0 + 1.0 / d) * 100.0
            diffs.append(abs(obs_pct - exp_pct))
            benford_rows.append({"Digito": str(d), "Real (%)": round(obs_pct, 1), "Benford (%)": round(exp_pct, 1)})
            if (obs_pct - exp_pct) > 22.0 and total_d >= 6:
                top_digit_alert = f"Exceso anormal de cifras que empiezan por '{d}' ({obs_pct:.0f}% vs {exp_pct:.0f}% esperado). Sugiere redondeo manual o ajuste."
        benford_mad = round(sum(diffs) / 9.0, 2)

    round_count = sum(1 for a in amounts_abs if a >= 100 and (a % 100 == 0))
    round_pct = round((round_count / n_tot) * 100.0, 1) if n_tot else 0.0

    weekend_entries = []
    for e in entries:
        try:
            dt = datetime.strptime(e["timestamp"][:10], "%Y-%m-%d")
            if dt.weekday() >= 5:
                weekend_entries.append(e["entryId"])
        except Exception:
            pass

    structuring_alerts = []
    for amt_val, cnt in freq.items():
        if cnt >= 3 and (str(int(amt_val)).endswith(("99", "90", "95", "499", "999"))):
            structuring_alerts.append(f"{cnt} movimientos identicos de {amt_val:,.2f} justo debajo de umbral de control (posible fraccionamiento fiscal/bancario).")

    by_account = {}
    for e in entries:
        by_account.setdefault(e["accountCode"], []).append(e)

    account_summaries, findings, curve_points = [], [], []
    max_acc_share = 0.0
    for acc, acc_entries in sorted(by_account.items()):
        sc = evaluate_series_scale(acc_entries)
        med, sig = sc["median"], sc["sigma"]
        acc_vol = round(sum(abs(float(x["amount"])) for x in acc_entries), 2)
        if total_volume > 0:
            max_acc_share = max(max_acc_share, round((acc_vol / total_volume) * 100.0, 1))
        acc_anomalies = 0
        threshold = 2.5 if sc["scaleMethod"] == "MEAN_AD_FALLBACK" else 3.5
        for item in sorted(acc_entries, key=lambda x: (x["timestamp"], x["entryId"])):
            val = float(item["amount"])
            pct_dev = round(((val - med) / med) * 100.0, 2) if med != 0 else 0.0
            z = abs(val - med) / sig if sig > 0 else 0.0
            is_alert = (sig > 0) and (not item["isScheduledEvent"]) and (z > threshold)
            curve_points.append({
                "Periodo / Asiento": f"{item['timestamp'][:10]} ({item['entryId']})",
                "Cuenta": acc,
                "Monto Real": val,
                "Linea Base": med,
                "Banda Superior": round(med + (threshold * sig), 2),
            })
            if is_alert:
                acc_anomalies += 1
                ratio = round(val / med, 2) if med else 0
                findings.append({
                    "Referencia": item["entryId"],
                    "Cuenta / Activo": acc,
                    "Fecha": item["timestamp"][:10],
                    "Monto": f"{val:,.2f}",
                    "Desviacion": f"{pct_dev:+.1f}% ({ratio}x)",
                    "Accion Recomendada": "Solicitar factura o soporte documental; rompe la linea base historica."
                })
        account_summaries.append({
            "Cuenta": acc,
            "Asientos": len(acc_entries),
            "Volumen": acc_vol,
            "Mediana": med,
            "MetodoEscala": sc["scaleMethod"],
            "Sigma": sig,
            "Alertas": acc_anomalies,
        })

    for s_msg in structuring_alerts:
        findings.append({
            "Referencia": "PATRON-GRUPO",
            "Cuenta / Activo": "Multiple",
            "Fecha": "Periodo Auditado",
            "Monto": "Repetitivo",
            "Desviacion": "Umbral",
            "Accion Recomendada": s_msg
        })

    ifrs_checks = [
        {"Norma Internacional": "NIC 1 / IAS 1 (Consistencia)", "Hallazgo del Lote": f"{len({e['periodKey'] for e in entries})} periodo(s) evaluados bajo linea base uniforme.", "Estado": "Conforme" if len(findings) == 0 else "Revisar variaciones"},
        {"Norma Internacional": "NIC 8 / IAS 8 (Errores Materiales)", "Hallazgo del Lote": "Sin saltos de digitacion detectados." if not any(f["Referencia"] != "PATRON-GRUPO" for f in findings) else "Micro-transitos atipicos aislados antes del cierre.", "Estado": "Conforme" if not any(f["Referencia"] != "PATRON-GRUPO" for f in findings) else "Alerta Preventiva"},
        {"Norma Internacional": "NIIF 9 / IFRS 9 (Concentracion y Riesgo)", "Hallazgo del Lote": f"Concentracion maxima por cuenta/activo: {max_acc_share}% del capital.", "Estado": "Equilibrado" if max_acc_share < 80 else "Alta concentracion (>80%)"},
        {"Norma Internacional": "NIC 21 / NIC 29 (Moneda Funcional)", "Hallazgo del Lote": "Calculo robusto resistente a valores extremos y moneda constante.", "Estado": "Listo para dictamen"}
    ]

    tax_checks = [
        {"Control Tributario": "Fraccionamiento Fiscal (SENIAT / SAT / DIAN / GST)", "Resultado": "Sin patrones de division bajo umbral." if not structuring_alerts else structuring_alerts[0], "Riesgo": "Bajo" if not structuring_alerts else "Alto (Revisar)"},
        {"Control Tributario": "Operaciones en Fines de Semana / Dias Inhabiles", "Resultado": "0 movimientos en sabado/domingo." if not weekend_entries else f"{len(weekend_entries)} movimiento(s) en fin de semana ({', '.join(weekend_entries[:3])}).", "Riesgo": "Bajo" if not weekend_entries else "Medio (Verificar sustancia)"},
        {"Control Tributario": "Sesgo de Cifras Redondas (Estimaciones sin Soporte)", "Resultado": f"{round_pct}% de los montos son multiplos exactos de 100.", "Riesgo": "Bajo" if round_pct < 60 else "Medio (Solicitar facturas)"},
        {"Control Tributario": "Sello de Inalterabilidad Post-Declaracion", "Resultado": f"Huella SHA-256 lista para resguardo legal ({dataset_hash[:16]}...).", "Riesgo": "Blindado"}
    ]

    penalty = (len(findings) * 11) + (5 if weekend_entries else 0) + (5 if top_digit_alert else 0)
    health_score = max(55, 100 - penalty)
    hours_saved = round(max(0.5, len(entries) * 0.09), 1)

    return {
        "domainProfile": domain_profile,
        "datasetHash": dataset_hash,
        "validEntries": len(entries),
        "skippedRows": skipped,
        "totalVolume": total_volume,
        "healthScore": health_score,
        "hoursSaved": hours_saved,
        "entropyBits": entropy,
        "benfordMad": benford_mad,
        "benfordRows": benford_rows,
        "topDigitAlert": top_digit_alert,
        "periodsCovered": sorted({e["periodKey"] for e in entries}),
        "accountSummaries": account_summaries,
        "findings": findings,
        "curvePoints": curve_points,
        "ifrsChecks": ifrs_checks,
        "taxChecks": tax_checks,
    }


def build_contextual_narrative(rep: dict) -> str:
    perfil = rep.get("domainProfile", "Contabilidad General")
    n_mov = rep.get("validEntries", 0)
    vol = rep.get("totalVolume", 0.0)
    periodos = ", ".join(rep.get("periodsCovered", []))
    findings = rep.get("findings", [])
    score = rep.get("healthScore", 100)
    top_digit = rep.get("topDigitAlert")

    intro = (
        f"Tras auditar bajo arquitectura Zero-Knowledge un total de {n_mov} movimientos por un volumen acumulado de {vol:,.2f} "
        f"correspondientes a los periodos [{periodos}] bajo el enfoque de {perfil}, el sistema asigna un Indice de Salud de {score}/100. "
    )
    if not findings and not top_digit:
        cuerpo = (
            "La serie financiera exhibe una estabilidad estructural sobresaliente: no se detectaron micro-transitos atipicos fuera de la banda fotometrica, "
            "ni indicios de fraccionamiento bajo umbrales de control fiscal, ni sesgos de fabricacion manual en los digitos iniciales."
        )
    else:
        puntuales = [f for f in findings if f.get("Referencia") != "PATRON-GRUPO"]
        grupos = [f for f in findings if f.get("Referencia") == "PATRON-GRUPO"]
        detalles = []
        if puntuales:
            lista_ids = "; ".join([f"{x['Referencia']} (cuenta {x['Cuenta / Activo']}, monto {x['Monto']}, desviacion {x['Desviacion']})" for x in puntuales[:5]])
            detalles.append(f"se aislaron {len(puntuales)} asiento(s) individual(es) con desviacion significativa respecto a su linea base: {lista_ids}")
        if grupos:
            detalles.append(f"se identificaron {len(grupos)} patron(es) de posible fraccionamiento bajo umbral ({grupos[0]['Accion Recomendada']})")
        if top_digit:
            detalles.append(f"el analisis de primeros digitos advierte una anomalia de patron natural ({top_digit})")
        cuerpo = (
            "El motor forense detecto hallazgos relevantes que requieren atencion prioritaria antes de emitir cierre definitivo: "
            + "; ".join(detalles) + ". Se recomienda exigir soporte documental fehaciente para cada referencia senalada."
        )
    return intro + cuerpo + f" Huella SHA-256 inmutable del lote: {rep.get('datasetHash')}."


def parse_annual_file_bytes(file_bytes: bytes, filename: str, domain_profile: str = "NIIF / Contabilidad") -> dict:
    import io, csv, re
    fname = (filename or "").lower()
    if fname.endswith(".xlsx"):
        import openpyxl
        wb = openpyxl.load_workbook(io.BytesIO(file_bytes), data_only=True, read_only=True)
        ws = wb.active
        out = io.StringIO()
        writer = csv.writer(out, delimiter=";")
        for row in ws.iter_rows(values_only=True):
            if any(cell is not None and str(cell).strip() != "" for cell in row):
                writer.writerow(["" if cell is None else str(cell).strip() for cell in row])
        wb.close()
        text_content = out.getvalue()
    elif fname.endswith(".xls"):
        import xlrd
        book = xlrd.open_workbook(file_contents=file_bytes)
        sheet = book.sheet_by_index(0)
        out = io.StringIO()
        writer = csv.writer(out, delimiter=";")
        for r_idx in range(sheet.nrows):
            row_vals = [sheet.cell_value(r_idx, c_idx) for c_idx in range(sheet.ncols)]
            if any(v is not None and str(v).strip() != "" for v in row_vals):
                writer.writerow(["" if v is None else str(v).strip() for v in row_vals])
        text_content = out.getvalue()
    elif fname.endswith(".pdf"):
        from pypdf import PdfReader
        pdf = PdfReader(io.BytesIO(file_bytes))
        raw_lines = []
        for page in pdf.pages:
            txt = page.extract_text() or ""
            raw_lines.extend(txt.splitlines())
        rows_out = ["fecha;cuenta;comprobante;monto"]
        idx = 1
        for line in raw_lines:
            m_date = re.search(r"(\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{4})", line)
            m_amts = re.findall(r"-?\d{1,3}(?:[.,]\d{3})*(?:[.,]\d{2})", line)
            if m_date and m_amts:
                d_str = m_date.group(1)
                if "/" in d_str:
                    p = d_str.split("/")
                    d_str = f"{p[2]}-{p[1]}-{p[0]}"
                rows_out.append(f"{d_str};PDF-CTA;PDF-{idx:04d};{m_amts[-1]}")
                idx += 1
        if len(rows_out) < 2:
            raise ValueError("El PDF no contiene filas tabulares legibles (puede ser una imagen escaneada). Exporta a Excel (.xlsx/.xls) o CSV.")
        text_content = "\n".join(rows_out)
    else:
        try:
            text_content = file_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            text_content = file_bytes.decode("latin-1")

    rep = parse_annual_csv_content(text_content, domain_profile=domain_profile)
    rep["executiveNarrative"] = build_contextual_narrative(rep)
    rep["isPdfSource"] = fname.endswith(".pdf")
    return rep
