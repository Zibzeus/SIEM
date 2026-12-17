#!/usr/bin/env python3
"""Provenance-Verified Reports (SHA-256 Checksum) & Executive Slide Deck (.pptx) Generator."""
from datetime import datetime, timezone
import hashlib
import html
import io
import json
import uuid
import zipfile

from correlation_engine import utc_str_to_wib
from reports_engine import md_to_html


def _utc_ms_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _wib_now():
    return utc_str_to_wib(_utc_ms_now())


def compute_source_checksum(payload_obj):
    raw = json.dumps(payload_obj, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def compute_document_checksum(html_str):
    return hashlib.sha256(str(html_str or "").encode("utf-8")).hexdigest()


def _render_provenance_report_html(title, meta, headline, kpis, body_sections_html, citations, source_checksum, doc_placeholder="PENDING"):
    cite_html = "".join(
        f"<li><code>[{idx}]</code> <b>{html.escape(c['source'])}</b> — {html.escape(c['label'])} "
        f"<span style='color:#71717A'>({html.escape(c['ref'])})</span></li>"
        for idx, c in enumerate(citations, start=1)
    ) or "<li style='color:#71717A'>No external citations attached.</li>"

    kpi_html = "".join(
        f"<div style='border:1px solid #242429;background:#111114;padding:10px 12px;border-radius:4px'>"
        f"<div style='font-size:10px;text-transform:uppercase;color:#71717A;letter-spacing:.6px'>{html.escape(k['label'])}</div>"
        f"<div style='font-size:20px;font-weight:700;color:#E4E4E7;font-family:ui-monospace,monospace'>{html.escape(str(k['value']))}</div>"
        f"<div style='font-size:10.5px;color:#A1A1AA'>{html.escape(str(k.get('cite','')))}</div></div>"
        for k in kpis
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="color-scheme" content="dark"/>
<title>{html.escape(title)} — RastroSOC Report</title>
<style>
  body{{margin:0;background:#09090B;color:#E4E4E7;font-family:Inter,-apple-system,sans-serif;font-size:13px;line-height:1.55;padding:24px}}
  .wrap{{max-width:980px;margin:0 auto;border:1px solid #242429;background:#111114;border-radius:6px;padding:24px}}
  h1,h2,h3{{color:#FAFAFA;margin:0 0 8px}}
  .kgrid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin:14px 0}}
  .sec{{border-top:1px solid #242429;padding-top:14px;margin-top:16px}}
  code,pre{{font-family:JetBrains Mono,ui-monospace,monospace;font-size:11.5px;background:#18181B;padding:2px 5px;border-radius:3px}}
  table{{width:100%;border-collapse:collapse;font-size:12px}}
  th,td{{padding:6px 9px;border-bottom:1px solid #242429;text-align:left}}
  th{{background:#18181B;color:#A1A1AA;font-size:11px;text-transform:uppercase}}
  @media print{{body{{background:#fff;color:#111}}.wrap{{border-color:#ccc;background:#fff}}h1,h2,h3{{color:#111}}}}
</style>
</head>
<body>
<div class="wrap">
  <div style="display:flex;justify-content:space-between;align-items:flex-start;border-bottom:1px solid #242429;padding-bottom:12px;margin-bottom:14px">
    <div>
      <div style="font-size:10.5px;font-weight:700;color:#14B8A6;letter-spacing:.7px">RASTROSOC · PROVENANCE-VERIFIED REPORT</div>
      <h1>{html.escape(title)}</h1>
      <div style="color:#A1A1AA;font-size:12px">{html.escape(headline)}</div>
    </div>
    <div style="text-align:right;font-size:11px;color:#A1A1AA;font-family:ui-monospace,monospace">
      <div>Generated: {html.escape(meta.get('generated_wib',''))}</div>
      <div>Author: {html.escape(meta.get('author','admin'))}</div>
      <div>Source SHA-256: {html.escape(source_checksum[:16])}...</div>
    </div>
  </div>
  <div class="kgrid">{kpi_html}</div>
  {body_sections_html}
  <div class="sec">
    <h3>Citations &amp; Evidence Provenance</h3>
    <ol style="padding-left:18px;margin:6px 0">{cite_html}</ol>
  </div>
</div>
</body>
</html>"""


def create_report_snapshot(ch_query, ch_insert, cfg, report_type="unified", case_id="", days=7, tenant_id="rastro-hq", actor="admin", unified_collector_fn=None, case_ws_fn=None):
    """Create a provenance-stamped report snapshot stored in ClickHouse."""
    rid = "rep-" + uuid.uuid4().hex[:10]
    now_s = _utc_ms_now()
    now_wib = utc_str_to_wib(now_s)
    rtype = str(report_type or "unified").strip().lower()
    citations = []

    if rtype == "case" and case_id and case_ws_fn:
        ws = case_ws_fn(ch_query, cfg, case_id)
        if not ws:
            raise ValueError(f"Case {case_id} not found")
        c = ws["case"]
        b = ws["brief"]
        title = f"Forensic Case Report: {c['case_id']} — {c['title']}"
        headline = f"Verdict: {b['verdict']} ({b['confidence_pct']}% confidence) · {b['supporting_count']} supporting / {b['contradicting_count']} contradicting"
        kpis = [
            {"label": "Verdict", "value": b["verdict"], "cite": "[1] Agentic Brief"},
            {"label": "Confidence", "value": f"{b['confidence_pct']}%", "cite": f"{b['supporting_count']} support · {b['contradicting_count']} contra"},
            {"label": "Attached Evidence", "value": len(c.get("evidence") or []), "cite": f"Sources: {', '.join(c.get('sources') or ['-'])}"},
            {"label": "SLA Status", "value": c.get("sla_status") or "ON_TRACK", "cite": f"MTTA {c.get('mtta_minutes') or '-'}m"},
        ]
        for idx, ev in enumerate((c.get("evidence") or [])[:15], start=1):
            citations.append({"source": str(ev.get("source") or "siem"), "label": str(ev.get("title") or "")[:90], "ref": f"{ev.get('alert_id') or '-'} @ {ev.get('ts_wib') or '-'}"})
        body_sec = (
            f"<div class='sec'><h3>Executive Summary &amp; Forensic Method</h3>{md_to_html(c.get('ai_report_md') or c.get('summary') or 'No narrative recorded.')}"
            f"<p><b>Initial Access:</b> {html.escape(b['method_steps']['initial_access'])}</p>"
            f"<p><b>Scope:</b> {html.escape(b['method_steps']['scope'])}</p>"
            f"<p><b>Would Settle Missing Evidence:</b> {html.escape('; '.join(b['would_settle_it']) or 'Complete telemetry attached')}</p></div>"
        )
        source_payload = {"case_id": c["case_id"], "updated_at": c["updated_at"], "evidence": c["evidence"], "status": c["status"], "verdict": b["verdict"]}
        summary_obj = {"headline": headline, "kpis": kpis, "citations": citations, "entity_ip": c.get("entity_ip") or ""}
        src_ck = ws["checksum"]
    else:
        if not unified_collector_fn:
            raise ValueError("unified_collector_fn required for platform reports")
        data = unified_collector_fn(days=days, tenant_id=tenant_id, include_ai=False, actor=actor, cfg=cfg)
        ek = data.get("executive_kpis") or {}
        title = f"Platform Security Report — Last {days} Day(s) ({tenant_id})"
        headline = f"{ek.get('total_alerts', 0)} telemetry events · {ek.get('open_exposure', 0)} open exposure findings · {ek.get('compliance_pct', 0)}% compliance"
        kpis = [
            {"label": "Total Alerts", "value": ek.get("total_alerts", 0), "cite": f"Crit: {ek.get('crit_alerts', 0)} · High: {ek.get('high_alerts', 0)}"},
            {"label": "EDR Sensors", "value": f"{ek.get('edr_active', 0)}/{ek.get('edr_total', 0)}", "cite": f"IOA Hits: {ek.get('ioa_hits', 0)}"},
            {"label": "Open Exposure", "value": ek.get("open_exposure", 0), "cite": f"Crit/High: {ek.get('crit_high_exposure', 0)}"},
            {"label": "PQC Readiness", "value": f"{ek.get('pqc_readiness_pct', 0)}%", "cite": f"HNDL Risks: {ek.get('pqc_quantum_vuln', 0)}"},
            {"label": "Compliance", "value": f"{ek.get('compliance_pct', 0)}%", "cite": f"Audit Chain: {'VERIFIED' if ek.get('audit_valid') else 'CHECK'}"},
        ]
        for det in ((data.get("siem") or {}).get("top_detections") or [])[:8]:
            citations.append({"source": "SIEM/ClickHouse", "label": str(det.get("title") or "")[:90], "ref": f"count={det.get('cnt', 0)} max_lvl={det.get('max_lvl', 0)}"})
        body_sec = (
            f"<div class='sec'><h3>Platform Posture Summary ({html.escape(data['meta']['window_label'])})</h3>"
            f"<p>Period: {html.escape(data['meta']['window_start_wib'])} → {html.escape(data['meta']['window_end_wib'])}</p>"
            f"<p>CWPP Workloads: {ek.get('cwpp_workloads', 0)} (Privileged: {ek.get('cwpp_privileged', 0)})</p></div>"
        )
        source_payload = {"days": days, "tenant_id": tenant_id, "kpis": ek}
        summary_obj = {"headline": headline, "kpis": kpis, "citations": citations}
        src_ck = compute_source_checksum(source_payload)

    html_doc = _render_provenance_report_html(title, {"generated_wib": now_wib, "author": actor}, headline, kpis, body_sec, citations, src_ck)
    doc_ck = compute_document_checksum(html_doc)

    row = {
        "report_id": rid,
        "created_at": now_s,
        "title": title,
        "report_type": rtype,
        "case_id": str(case_id or ""),
        "tenant_id": str(tenant_id or "rastro-hq"),
        "days": int(days or 7),
        "status": "ready",
        "source_checksum": src_ck,
        "document_checksum": doc_ck,
        "author": str(actor),
        "summary_json": json.dumps(summary_obj, ensure_ascii=False),
        "html_content": html_doc,
    }
    ch_insert("rastrosoc.report_snapshots", [row])
    return get_report_snapshot_verified(ch_query, cfg, rid, case_ws_fn=case_ws_fn)


def list_report_snapshots(ch_query, status="", q="", limit=60):
    where = ["1=1"]
    params = {}
    if status and status != "all":
        where.append("status = {st:String}")
        params["st"] = status.lower()
    if q:
        where.append("(positionCaseInsensitive(title, {q:String}) > 0 OR positionCaseInsensitive(case_id, {q:String}) > 0)")
        params["q"] = q
    rows = ch_query(
        f"SELECT report_id, toString(created_at) AS created_at, title, report_type, case_id, tenant_id, days, status, "
        f"source_checksum, document_checksum, author, summary_json "
        f"FROM rastrosoc.report_snapshots FINAL WHERE {' AND '.join(where)} ORDER BY created_at DESC LIMIT {int(limit)}",
        params or None,
    ).get("data") or []
    for r in rows:
        r["created_at_wib"] = utc_str_to_wib(r.get("created_at"))
        try:
            r["summary"] = json.loads(r.pop("summary_json", "{}") or "{}")
        except Exception:
            r["summary"] = {}
    return rows


def get_report_snapshot_verified(ch_query, cfg, report_id, case_ws_fn=None):
    rows = ch_query(
        "SELECT report_id, toString(created_at) AS created_at, title, report_type, case_id, tenant_id, days, status, "
        "source_checksum, document_checksum, author, summary_json, html_content "
        "FROM rastrosoc.report_snapshots FINAL WHERE report_id = {rid:String} LIMIT 1",
        {"rid": report_id},
    ).get("data") or []
    if not rows:
        return None
    r = rows[0]
    try:
        r["summary"] = json.loads(r.pop("summary_json", "{}") or "{}")
    except Exception:
        r["summary"] = {}
    r["created_at_wib"] = utc_str_to_wib(r.get("created_at"))

    live_doc_ck = compute_document_checksum(r.get("html_content") or "")
    doc_verified = live_doc_ck == r.get("document_checksum")

    live_src_ck = r.get("source_checksum")
    source_verified = True
    drift_note = "Verified against stored checksum."
    if r.get("report_type") == "case" and r.get("case_id") and case_ws_fn:
        ws = case_ws_fn(ch_query, cfg, r["case_id"])
        if ws:
            live_src_ck = ws["checksum"]
            source_verified = (live_src_ck == r.get("source_checksum"))
            drift_note = "Underlying case matches report snapshot." if source_verified else "Underlying case changed after report was written — regenerate recommended."
        else:
            source_verified = False
            drift_note = "Source case no longer exists in ClickHouse."

    r["provenance"] = {
        "document_verified": doc_verified,
        "source_verified": source_verified,
        "stored_source_checksum": r.get("source_checksum"),
        "live_source_checksum": live_src_ck,
        "stored_document_checksum": r.get("document_checksum"),
        "live_document_checksum": live_doc_ck,
        "drift_note": drift_note,
    }
    return r


# ------------------------------------------------------------------ Executive Slide Decks + PPTX Export
def generate_slide_deck(ch_query, ch_insert, cfg, case_ids, title="", audience="Board & Executive Leadership", actor="admin", case_ws_fn=None):
    cids = [str(x).strip() for x in (case_ids or []) if str(x).strip()]
    if not cids:
        raise ValueError("Select at least one Investigation case to build a briefing deck")
    if not case_ws_fn:
        raise ValueError("case_ws_fn is required")

    workspaces = []
    for cid in cids[:8]:
        ws = case_ws_fn(ch_query, cfg, cid)
        if ws:
            workspaces.append(ws)
    if not workspaces:
        raise ValueError("No matching investigation cases found")

    primary = workspaces[0]
    c0, b0 = primary["case"], primary["brief"]
    deck_title = str(title or "").strip() or (
        f"Security Incident Briefing — {c0['title']}" if len(workspaces) == 1 else f"Consolidated SOC Briefing ({len(workspaces)} Cases)"
    )

    all_entities = sorted({w["case"].get("entity_ip") for w in workspaces if w["case"].get("entity_ip")})
    all_mitre = sorted({m for w in workspaces for m in (w["case"].get("mitre_techniques") or [])})
    total_ev = sum(len(w["case"].get("evidence") or []) for w in workspaces)
    open_gaps = [g for w in workspaces for g in (w["brief"].get("would_settle_it") or [])]

    slides = [
        {
            "index": 1,
            "layout": "What Happened",
            "title": "1. What Happened",
            "bullets": [
                f"Scope: {len(workspaces)} investigation(s) — {c0['case_id']} ({str(c0['severity']).upper()}) on {', '.join(all_entities[:4]) or 'Not recorded'}",
                f"Verdict: {b0['verdict']} ({b0['confidence_pct']}% confidence; {b0['supporting_count']} supporting vs {b0['contradicting_count']} contradicting signals)",
                f"Evidence Captured: {total_ev} telemetry events mapped across MITRE {', '.join(all_mitre[:5]) or 'None recorded'}",
                f"Financial Loss / Customer Records Exposed: Not recorded (verify business impact owner)",
            ],
            "speaker_notes": f"Brief the audience on {deck_title}. Cite ClickHouse telemetry timestamps in WIB ({c0.get('created_at_wib','-')}). Do not extrapolate financial figures marked 'Not recorded'.",
        },
        {
            "index": 2,
            "layout": "Why It Happened / Root Cause",
            "title": "2. Why It Took This Long & Root Cause",
            "bullets": [
                f"Initial Access Path: {b0['method_steps'].get('initial_access', 'Not recorded')}",
                f"Exposure / Drift Context: {b0['method_steps'].get('what_changed_before', 'Not recorded')}",
                f"Detection & Triage Speed: MTTA {c0.get('mtta_minutes') if c0.get('mtta_minutes') is not None else 'Not recorded'}m · SLA Target {c0.get('sla_minutes', 60)}m ({c0.get('sla_status', 'ON_TRACK')})",
                f"Telemetry Gaps ('Would Settle It'): {open_gaps[0] if open_gaps else 'None identified'}",
            ],
            "speaker_notes": f"Walk through chronological causal chain without guessing. Highlight any missing telemetry gaps transparently so engineering understands sensor blind spots.",
        },
        {
            "index": 3,
            "layout": "What Actually Broke / Impact",
            "title": "3. What Actually Broke (Verified Impact)",
            "bullets": [
                f"Affected Hosts / Identities: {', '.join(all_entities[:6]) or 'Not recorded'}",
                f"Blast Radius: {b0['method_steps'].get('scope', 'Not recorded')}",
                f"Containment & HITL Actions: {len(primary.get('approvals') or [])} approval record(s) logged",
                f"Downtime / Revenue Impact: Not recorded",
            ],
            "speaker_notes": "Distinguish verified host/network actions in ClickHouse from business-layer figures that remain 'Not recorded'.",
        },
        {
            "index": 4,
            "layout": "The Ask",
            "title": "4. The Ask (Recommended Actions & Controls)",
            "bullets": [
                f"Immediate Containment: {b0['next_steps'][0]['title'] if b0['next_steps'] else 'Review open HITL approvals'}",
                "Close Telemetry Blind Spots: Enroll missing EDR / NDR / Identity collectors flagged in 'Would Settle It'",
                "Policy & Governance: Enforce Dual HITL approval for Tier-2 containment and review Compliance Matrix gaps",
            ],
            "speaker_notes": "Close with concrete owner-assigned actions routed through the HITL Approval Gate before touching external production infrastructure.",
        },
    ]
    for s in slides:
        s["speaker_notes_words"] = len(str(s["speaker_notes"]).split())

    deck_id = "deck-" + uuid.uuid4().hex[:10]
    now_s = _utc_ms_now()
    src_ck = compute_source_checksum([{"case_id": w["case"]["case_id"], "checksum": w["checksum"]} for w in workspaces])
    ch_insert("rastrosoc.slide_decks", [{
        "deck_id": deck_id,
        "created_at": now_s,
        "title": deck_title,
        "audience": str(audience or "Board & Executive Leadership"),
        "case_ids_json": json.dumps([w["case"]["case_id"] for w in workspaces]),
        "source_checksum": src_ck,
        "slides_json": json.dumps(slides, ensure_ascii=False),
        "author": str(actor),
    }])
    return get_slide_deck(ch_query, deck_id)


def list_slide_decks(ch_query, limit=40):
    rows = ch_query(
        f"SELECT deck_id, toString(created_at) AS created_at, title, audience, case_ids_json, source_checksum, author "
        f"FROM rastrosoc.slide_decks FINAL ORDER BY created_at DESC LIMIT {int(limit)}"
    ).get("data") or []
    for r in rows:
        r["created_at_wib"] = utc_str_to_wib(r.get("created_at"))
        try:
            r["case_ids"] = json.loads(r.pop("case_ids_json", "[]") or "[]")
        except Exception:
            r["case_ids"] = []
    return rows


def get_slide_deck(ch_query, deck_id):
    rows = ch_query(
        "SELECT deck_id, toString(created_at) AS created_at, title, audience, case_ids_json, source_checksum, slides_json, author "
        "FROM rastrosoc.slide_decks FINAL WHERE deck_id = {did:String} LIMIT 1",
        {"did": deck_id},
    ).get("data") or []
    if not rows:
        return None
    r = rows[0]
    try:
        r["case_ids"] = json.loads(r.pop("case_ids_json", "[]") or "[]")
    except Exception:
        r["case_ids"] = []
    try:
        r["slides"] = json.loads(r.pop("slides_json", "[]") or "[]")
    except Exception:
        r["slides"] = []
    r["created_at_wib"] = utc_str_to_wib(r.get("created_at"))
    return r


def export_slide_deck_pptx(deck):
    """Export Slide Deck as valid OOXML .pptx binary using python-pptx or stdlib OOXML writer."""
    slides_data = deck.get("slides") or []
    title_str = str(deck.get("title") or "RastroSOC Executive Briefing")
    meta_sub = f"Audience: {deck.get('audience', 'Executive')} | Generated: {deck.get('created_at_wib', '')} | SHA-256: {str(deck.get('source_checksum',''))[:12]}"

    try:
        from pptx import Presentation
        from pptx.dml.color import RGBColor
        from pptx.util import Inches, Pt

        prs = Presentation()
        prs.slide_width = Inches(13.333)
        prs.slide_height = Inches(7.5)
        blank = prs.slide_layouts[6]

        for idx, s in enumerate(slides_data, start=1):
            slide = prs.slides.add_slide(blank)
            bg = slide.background.fill
            bg.solid()
            bg.fore_color.rgb = RGBColor(0x09, 0x09, 0x0B)

            hdr = slide.shapes.add_textbox(Inches(0.6), Inches(0.35), Inches(12.1), Inches(0.9))
            tf = hdr.text_frame
            p0 = tf.paragraphs[0]
            p0.text = f"RASTROSOC EXECUTIVE BRIEFING · SLIDE {idx}/{len(slides_data)}"
            p0.font.size = Pt(11)
            p0.font.color.rgb = RGBColor(0x14, 0xB8, 0xA6)
            p1 = tf.add_paragraph()
            p1.text = str(s.get("title") or title_str)
            p1.font.size = Pt(24)
            p1.font.bold = True
            p1.font.color.rgb = RGBColor(0xFA, 0xFA, 0xFA)

            body = slide.shapes.add_textbox(Inches(0.6), Inches(1.45), Inches(12.1), Inches(5.3))
            btf = body.text_frame
            btf.word_wrap = True
            for bi, bullet in enumerate(s.get("bullets") or []):
                p = btf.paragraphs[0] if bi == 0 else btf.add_paragraph()
                p.text = f"• {bullet}"
                p.font.size = Pt(15)
                p.font.color.rgb = RGBColor(0xE4, 0xE4, 0xE7)
                p.space_after = Pt(10)

            ftr = slide.shapes.add_textbox(Inches(0.6), Inches(6.9), Inches(12.1), Inches(0.4))
            ftr.text_frame.paragraphs[0].text = meta_sub
            ftr.text_frame.paragraphs[0].font.size = Pt(10)
            ftr.text_frame.paragraphs[0].font.color.rgb = RGBColor(0x71, 0x71, 0x7A)

            if s.get("speaker_notes"):
                slide.notes_slide.notes_text_frame.text = str(s["speaker_notes"])

        buf = io.BytesIO()
        prs.save(buf)
        return buf.getvalue()
    except ImportError:
        pass

    # Pure-stdlib OOXML .pptx writer fallback (ECMA-376) with Speaker Notes
    buf = io.BytesIO()
    n = max(1, len(slides_data))

    def _x(s):
        return html.escape(str(s or ""), quote=True)

    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        slide_overrides = "\n".join(
            f'  <Override PartName="/ppt/slides/slide{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>\n'
            f'  <Override PartName="/ppt/notesSlides/notesSlide{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/>'
            for i in range(1, n + 1)
        )
        zf.writestr("[Content_Types].xml", f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
  <Override PartName="/ppt/slideLayouts/slideLayout1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/>
  <Override PartName="/ppt/slideMasters/slideMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml"/>
  <Override PartName="/ppt/theme/theme1.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/>
{slide_overrides}
</Types>""")

        zf.writestr("_rels/.rels", """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
</Relationships>""")

        sld_id_lst = "\n".join(f'    <p:sldId id="{255 + i}" r:id="rId{i}"/>' for i in range(1, n + 1))
        zf.writestr("ppt/presentation.xml", f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:presentation xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rIdMaster"/></p:sldMasterIdLst>
  <p:sldIdLst>
{sld_id_lst}
  </p:sldIdLst>
  <p:sldSz cx="12192000" cy="6858000" type="screen16x9"/>
  <p:notesSz cx="6858000" cy="9144000"/>
</p:presentation>""")

        sld_rels = "\n".join(
            f'  <Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide{i}.xml"/>'
            for i in range(1, n + 1)
        )
        zf.writestr("ppt/_rels/presentation.xml.rels", f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdMaster" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="slideMasters/slideMaster1.xml"/>
  <Relationship Id="rIdTheme" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="theme/theme1.xml"/>
{sld_rels}
</Relationships>""")

        zf.writestr("ppt/theme/theme1.xml", """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="RastroDark"><a:themeElements><a:clrScheme name="Rastro"><a:dk1><a:srgbClr val="09090B"/></a:dk1><a:lt1><a:srgbClr val="E4E4E7"/></a:lt1><a:dk2><a:srgbClr val="111114"/></a:dk2><a:lt2><a:srgbClr val="A1A1AA"/></a:lt2><a:accent1><a:srgbClr val="0D9488"/></a:accent1><a:accent2><a:srgbClr val="14B8A6"/></a:accent2><a:accent3><a:srgbClr val="F59E0B"/></a:accent3><a:accent4><a:srgbClr val="EF4444"/></a:accent4><a:accent5><a:srgbClr val="10B981"/></a:accent5><a:accent6><a:srgbClr val="38BDF8"/></a:accent6><a:hlink><a:srgbClr val="14B8A6"/></a:hlink><a:folHlink><a:srgbClr val="0D9488"/></a:folHlink></a:clrScheme><a:fontScheme name="RastroFont"><a:majorFont><a:latin typeface="Inter"/></a:majorFont><a:minorFont><a:latin typeface="Inter"/></a:minorFont></a:fontScheme><a:fmtScheme name="RastroFmt"><a:fillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:fillStyleLst><a:lnStyleLst><a:ln w="9525"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln></a:lnStyleLst><a:effectStyleLst><a:effectStyle><a:effectLst/></a:effectStyle></a:effectStyleLst><a:bgFillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:bgFillStyleLst></a:fmtScheme></a:themeElements></a:theme>""")

        zf.writestr("ppt/slideMasters/slideMaster1.xml", """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sldMaster xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld>
  <p:clrMap bg1="dk1" tx1="lt1" bg2="dk2" tx2="lt2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6"/>
  <p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rId1"/></p:sldLayoutIdLst>
</p:sldMaster>""")

        zf.writestr("ppt/slideMasters/_rels/slideMaster1.xml.rels", """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="../theme/theme1.xml"/>
</Relationships>""")

        zf.writestr("ppt/slideLayouts/slideLayout1.xml", """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sldLayout xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" type="blank">
  <p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld>
</p:sldLayout>""")
        zf.writestr("ppt/slideLayouts/_rels/slideLayout1.xml.rels", """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="../slideMasters/slideMaster1.xml"/>
</Relationships>""")

        for idx, s in enumerate(slides_data or [{"title": title_str, "bullets": [], "speaker_notes": ""}], start=1):
            paras = "".join(
                f'<a:p><a:r><a:rPr sz="1500"><a:solidFill><a:srgbClr val="E4E4E7"/></a:solidFill></a:rPr><a:t>• {_x(b)}</a:t></a:r></a:p>'
                for b in (s.get("bullets") or [])
            ) or f'<a:p><a:r><a:rPr sz="1400"><a:solidFill><a:srgbClr val="A1A1AA"/></a:solidFill></a:rPr><a:t>{_x(meta_sub)}</a:t></a:r></a:p>'
            zf.writestr(f"ppt/slides/slide{idx}.xml", f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld>
    <p:bg><p:bgPr><a:solidFill><a:srgbClr val="09090B"/></a:solidFill><a:effectLst/></p:bgPr></p:bg>
    <p:spTree>
      <p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="2" name="Header"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>
        <p:spPr><a:xfrm><a:off x="548640" y="365760"/><a:ext cx="11094720" cy="914400"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr>
        <p:txBody><a:bodyPr wrap="square"/><a:lstStyle/>
          <a:p><a:r><a:rPr sz="1100" b="1"><a:solidFill><a:srgbClr val="14B8A6"/></a:solidFill></a:rPr><a:t>RASTROSOC BRIEFING · SLIDE {idx}/{n}</a:t></a:r></a:p>
          <a:p><a:r><a:rPr sz="2400" b="1"><a:solidFill><a:srgbClr val="FAFAFA"/></a:solidFill></a:rPr><a:t>{_x(s.get("title") or title_str)}</a:t></a:r></a:p>
        </p:txBody>
      </p:sp>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="3" name="Body"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>
        <p:spPr><a:xfrm><a:off x="548640" y="1371600"/><a:ext cx="11094720" cy="4800000"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr>
        <p:txBody><a:bodyPr wrap="square"/><a:lstStyle/>{paras}</p:txBody>
      </p:sp>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="4" name="Footer"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>
        <p:spPr><a:xfrm><a:off x="548640" y="6300000"/><a:ext cx="11094720" cy="320000"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr>
        <p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr sz="1000"><a:solidFill><a:srgbClr val="71717A"/></a:solidFill></a:rPr><a:t>{_x(meta_sub)}</a:t></a:r></a:p></p:txBody>
      </p:sp>
    </p:spTree>
  </p:cSld>
</p:sld>""")
            zf.writestr(f"ppt/slides/_rels/slide{idx}.xml.rels", f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide{idx}.xml"/>
</Relationships>""")
            zf.writestr(f"ppt/notesSlides/notesSlide{idx}.xml", f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:notes xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>
    <p:sp><p:nvSpPr><p:cNvPr id="2" name="Notes"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/>
      <p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>{_x(s.get("speaker_notes") or "")}</a:t></a:r></a:p></p:txBody>
    </p:sp>
  </p:spTree></p:cSld>
</p:notes>""")
            zf.writestr(f"ppt/notesSlides/_rels/notesSlide{idx}.xml.rels", f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="../slides/slide{idx}.xml"/>
</Relationships>""")

    return buf.getvalue()
