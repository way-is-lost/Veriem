"""Metadata and compliance-verdict-only PDF report exporter (no embedded images)."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from fpdf import FPDF

from app.db.models import Report, Upload, User


def _pdf_safe(text: str) -> str:
    """Coerce string safely to Latin-1 for standard PDF core fonts."""
    return text.encode("latin-1", errors="replace").decode("latin-1")


def generate_compliance_pdf(*, upload: Upload, report: Report, owner: User) -> bytes:
    """Render a clean forensic compliance PDF from verified report metadata & verdict only."""
    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Header band
    pdf.set_fill_color(24, 28, 36)
    pdf.rect(0, 0, 210, 26, style="F")
    pdf.set_xy(14, 7)
    pdf.set_text_color(245, 247, 250)
    pdf.set_font("Helvetica", "B", 15)
    pdf.cell(0, 7, "VARMINT FORENSIC VERIFICATION REPORT", new_x="LMARGIN", new_y="NEXT")
    pdf.set_x(14)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(178, 188, 202)
    pdf.cell(
        0,
        5,
        f"Generated UTC: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}  |  Metadata & Compliance Verdict",
        new_x="LMARGIN",
        new_y="NEXT",
    )

    pdf.set_y(34)
    pdf.set_text_color(24, 28, 36)

    # Verdict Summary Box
    pdf.set_draw_color(200, 206, 214)
    pdf.set_fill_color(246, 248, 250)
    pdf.rect(14, 34, 182, 26, style="DF")
    pdf.set_xy(18, 37)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(90, 100, 114)
    pdf.cell(0, 5, "DETECTION VERDICT", new_x="LMARGIN", new_y="NEXT")
    pdf.set_x(18)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_text_color(20, 24, 31)
    pdf.cell(
        0,
        9,
        _pdf_safe(f"{report.verdict_label}  ({float(report.ai_percentage):.2f}% AI Probability)"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.set_x(18)
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(80, 90, 102)
    pdf.cell(0, 5, _pdf_safe(f"Report ID: {report.id}   |   Upload ID: {upload.id}"), new_x="LMARGIN", new_y="NEXT")

    def section_title(title: str) -> None:
        pdf.ln(5)
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(30, 38, 48)
        pdf.cell(0, 6, _pdf_safe(title), new_x="LMARGIN", new_y="NEXT")
        y = pdf.get_y()
        pdf.set_draw_color(210, 216, 224)
        pdf.line(14, y, 196, y)
        pdf.ln(2)

    def kv_row(label: str, value: str, *, mono: bool = False) -> None:
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.set_text_color(88, 96, 105)
        pdf.cell(48, 5.5, _pdf_safe(label), border=0)
        pdf.set_font("Courier" if mono else "Helvetica", "", 8.5)
        pdf.set_text_color(24, 28, 36)
        pdf.multi_cell(0, 5.5, _pdf_safe(value), new_x="LMARGIN", new_y="NEXT")

    section_title("1. Image & Submission Metadata")
    kv_row("Original Filename", upload.original_filename)
    kv_row("Detected MIME Type", upload.detected_mime, mono=True)
    kv_row("Dimensions / Size", f"{upload.width_px} x {upload.height_px} px  ({upload.byte_size:,} bytes)", mono=True)
    kv_row("Image SHA-256", upload.sha256_hex, mono=True)
    kv_row("Submitted By", f"{owner.display_name} ({owner.username})")
    kv_row("Recorded At (UTC)", upload.created_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), mono=True)

    section_title("2. Model, Signal & Provenance Summary")
    kv_row("Model Identifier", report.model_name, mono=True)
    kv_row("Model Revision", report.model_version, mono=True)
    kv_row("Model Manifest SHA-256", report.model_checksum_sha256, mono=True)
    det_meta = {}
    try:
        det_meta = json.loads(report.canonical_payload).get("detection") or {}
    except Exception:
        det_meta = {}

    if det_meta.get("content_domain"):
        kv_row("Content Domain", str(det_meta["content_domain"]), mono=True)
    prov = det_meta.get("provenance")
    if isinstance(prov, dict):
        if prov.get("verified_ai_provenance"):
            prov_str = f"Verified C2PA AI ({prov.get('digital_source_type') or 'asserted'}, gen={prov.get('claim_generator') or 'unknown'})"
        elif prov.get("c2pa_tampered"):
            prov_str = "C2PA Present - Integrity Tampered (hash mismatch)"
        elif prov.get("c2pa_present"):
            prov_str = f"C2PA Present (gen={prov.get('claim_generator') or 'unknown'})"
        else:
            prov_str = "No embedded C2PA manifest"
        kv_row("C2PA Provenance", prov_str)
    sig = det_meta.get("signals")
    if isinstance(sig, dict):
        commfor_pct = float(sig.get("commfor_frontier_2026_08_prob", 0.0)) * 100.0
        raiw_pct = float(sig.get("raiw_v10_synthetic_prob", 0.0)) * 100.0
        raiw_prov = sig.get("raiw_v10_provider") or "unknown"
        kv_row(
            "Signal Breakdown",
            f"CommFor-2026-08={commfor_pct:.2f}% | RAIW-v10={raiw_pct:.2f}% ({raiw_prov}) | Agreed={bool(sig.get('models_agreed_ai'))}",
            mono=True,
        )
    if det_meta.get("warnings"):
        kv_row("Detection Warnings", ", ".join(str(w) for w in det_meta["warnings"]), mono=True)

    t = report.thresholds_json or {}
    kv_row(
        "Verdict Scale Thresholds",
        (
            f"Very Likely Authentic < {t.get('very_likely_authentic_max', 15)}% | "
            f"Likely Authentic < {t.get('likely_authentic_max', 35)}% | "
            f"Inconclusive <= {t.get('inconclusive_max', 65)}% | "
            f"Likely AI <= {t.get('likely_ai_max', 85)}% | Very Likely AI > {t.get('likely_ai_max', 85)}%"
        ),
    )

    section_title("3. Cryptographic Signing Details")
    kv_row("Signature Algorithm", report.signature_alg, mono=True)
    kv_row("Signing Cert Serial", report.signing_cert_serial, mono=True)
    kv_row("Cert SHA-256 Fingerprint", report.signing_cert_fingerprint_sha256, mono=True)
    kv_row("Signature (Base64)", report.signature_b64, mono=True)

    section_title("4. Forensic Advisory Notice")
    pdf.set_font("Helvetica", "I", 9)
    pdf.set_text_color(60, 68, 78)
    pdf.multi_cell(0, 5, _pdf_safe(report.advisory_notice))
    pdf.ln(2)
    pdf.set_font("Helvetica", "", 8)
    pdf.set_text_color(106, 115, 125)
    pdf.multi_cell(
        0,
        4.5,
        "Note: For machine-verifiable cryptographic verification against the Varmint Internal Root CA, "
        "export and verify the companion Signed JSON report.",
    )

    return bytes(pdf.output())
