#!/usr/bin/env python3
"""Virtus SIEM: Branded HTML5 Report Generator, Markdown->HTML Renderer, SVG Attack Graph & Compliance Engine."""
import base64
import html
import os
import re
from datetime import datetime, timedelta, timezone

WIB_TZ = timezone(timedelta(hours=7))
_LOGO_B64_CACHE = None


def now_wib_str():
    return datetime.now(WIB_TZ).strftime("%Y-%m-%d %H:%M:%S WIB")


def load_virtus_logo_b64():
    """Load Virtus logo PNG as a base64 data URI for standalone offline HTML/PDF reports."""
    global _LOGO_B64_CACHE
    if _LOGO_B64_CACHE is not None:
        return _LOGO_B64_CACHE
    for path in ("/var/www/virtus-assets/virtus-report.png", "/var/www/virtus-assets/virtus-header.png"):
        if os.path.exists(path):
            try:
                with open(path, "rb") as f:
                    b64 = base64.b64encode(f.read()).decode("ascii")
                _LOGO_B64_CACHE = f"data:image/png;base64,{b64}"
                return _LOGO_B64_CACHE
            except Exception:
                pass
    _LOGO_B64_CACHE = ""
    return _LOGO_B64_CACHE


def strip_raw_model_footer(text):
    """Remove raw trailing '[Model: ... | Tokens: ...]' metadata tags so UI/reports render clean cards."""
    if not text:
        return ""
    cleaned = re.sub(r"\n*\[(?:Model|Tokens):[^\]]+\]\s*$", "", str(text).strip(), flags=re.IGNORECASE)
    return cleaned.strip()


def _inline_md(s):
    s = html.escape(s, quote=False)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"__([^_]+)__", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"<em>\1</em>", s)
    return s


def md_to_html(md_text):
    """Safely convert AI Markdown output into structured semantic HTML without exposing raw markers."""
    txt = strip_raw_model_footer(md_text or "")
    if not txt:
        return "<p class='muted'>No narrative content generated.</p>"

    lines = txt.splitlines()
    out = []
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        stripped = line.strip()

        # Fenced code block
        if stripped.startswith("```"):
            lang = html.escape(stripped[3:].strip())
            code_lines = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                code_lines.append(html.escape(lines[i]))
                i += 1
            out.append(f"<pre class='code-blk' data-lang='{lang}'><code>" + "\n".join(code_lines) + "</code></pre>")
            i += 1
            continue

        # Blank line
        if not stripped:
            i += 1
            continue

        # Horizontal rule
        if re.match(r"^(-{3,}|\*{3,}|_{3,})$", stripped):
            out.append("<hr/>")
            i += 1
            continue

        # Headings
        hm = re.match(r"^(#{1,4})\s+(.+)$", stripped)
        if hm:
            lvl = len(hm.group(1))
            out.append(f"<h{lvl}>{_inline_md(hm.group(2))}</h{lvl}>")
            i += 1
            continue

        # Markdown pipe table
        if "|" in stripped and i + 1 < n and re.match(r"^\|?[\s:\-]+\|", lines[i + 1].strip()):
            hdr_cells = [c.strip() for c in stripped.strip("|").split("|")]
            i += 2
            rows_html = []
            while i < n and "|" in lines[i].strip():
                rcells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                rows_html.append("<tr>" + "".join(f"<td>{_inline_md(c)}</td>" for c in rcells) + "</tr>")
                i += 1
            th_html = "".join(f"<th>{_inline_md(c)}</th>" for c in hdr_cells)
            out.append(f"<table class='md-tbl'><thead><tr>{th_html}</tr></thead><tbody>{''.join(rows_html)}</tbody></table>")
            continue

        # Blockquote
        if stripped.startswith(">"):
            q_lines = []
            while i < n and lines[i].strip().startswith(">"):
                q_lines.append(_inline_md(lines[i].strip().lstrip(">").strip()))
                i += 1
            out.append("<blockquote>" + "<br/>".join(q_lines) + "</blockquote>")
            continue

        # Unordered list
        if re.match(r"^[-*•]\s+", stripped):
            items = []
            while i < n and re.match(r"^[-*•]\s+", lines[i].strip()):
                items.append("<li>" + _inline_md(re.sub(r"^[-*•]\s+", "", lines[i].strip())) + "</li>")
                i += 1
            out.append("<ul>" + "".join(items) + "</ul>")
            continue

        # Ordered list
        if re.match(r"^\d+[.)]\s+", stripped):
            items = []
            while i < n and re.match(r"^\d+[.)]\s+", lines[i].strip()):
                items.append("<li>" + _inline_md(re.sub(r"^\d+[.)]\s+", "", lines[i].strip())) + "</li>")
                i += 1
            out.append("<ol>" + "".join(items) + "</ol>")
            continue

        # Paragraph
        p_lines = []
        while i < n:
            cur = lines[i].strip()
            if (
                not cur
                or cur.startswith("#")
                or cur.startswith("```")
                or cur.startswith(">")
                or re.match(r"^[-*•]\s+", cur)
                or re.match(r"^\d+[.)]\s+", cur)
                or re.match(r"^(-{3,}|\*{3,})$", cur)
            ):
                break
            p_lines.append(_inline_md(cur))
            i += 1
        out.append("<p>" + "<br/>".join(p_lines) + "</p>")

    return "\n".join(out)


def render_attack_graph_svg(nodes, edges, theme="dark"):
    """Render layered interactive Attack Path SVG connecting Sensor -> Source -> Destination -> MITRE."""
    if not nodes:
        col_txt = "#64748b" if theme == "light" else "#8ea4c8"
        return (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 140" style="width:100%;height:140px">'
            f'<text x="460" y="74" text-anchor="middle" fill="{col_txt}" font-size="13" font-family="system-ui,sans-serif">'
            'No entity relationships found in selected window</text></svg>'
        )

    is_light = theme == "light"
    bg = "#f8fafc" if is_light else "#070d19"
    hdr_fill = "#475569" if is_light else "#8ea4c8"
    edge_col = "#94a3b8" if is_light else "#3b5683"
    edge_lbl_fill = "#334155" if is_light else "#93c5fd"

    cols = {"sensor": [], "source": [], "destination": [], "mitre": []}
    for nd in nodes:
        k = nd.get("kind", "source")
        cols.setdefault(k, cols["source"]).append(nd)

    max_rows = max(1, *(len(v) for v in cols.values()))
    row_h = 62
    top_pad = 44
    h = max(210, top_pad + max_rows * row_h + 24)
    col_x = {"sensor": 26, "source": 250, "destination": 485, "mitre": 715}
    col_titles = [
        ("sensor", "SENSORS"),
        ("source", "SOURCE ENTITIES"),
        ("destination", "TARGET ASSETS"),
        ("mitre", "MITRE ATT&CK"),
    ]
    node_w, node_h = 180, 44
    pos = {}

    palette = {
        "sensor": ("#0ea5e9", "#e0f2fe" if is_light else "#0c2542", "#0369a1" if is_light else "#7dd3fc"),
        "source": ("#ef4444", "#fee2e2" if is_light else "#2b121b", "#991b1b" if is_light else "#fca5a5"),
        "destination": ("#8b5cf6", "#ede9fe" if is_light else "#1d1638", "#5b21b6" if is_light else "#c4b5fd"),
        "mitre": ("#10b981", "#d1fae5" if is_light else "#0c2724", "#065f46" if is_light else "#6ee7b7"),
    }

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 {h}" style="width:100%;height:auto;max-height:{h}px;background:{bg};border-radius:8px;font-family:system-ui,-apple-system,sans-serif">'
        '<defs><marker id="v-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        f'<path d="M 0 1 L 10 5 L 0 9 z" fill="{edge_col}"/></marker></defs>'
    ]

    for ck, title in col_titles:
        cx = col_x[ck] + node_w / 2
        parts.append(f'<text x="{cx}" y="22" text-anchor="middle" fill="{hdr_fill}" font-size="10.5" font-weight="700" letter-spacing="0.8">{title}</text>')
        items = cols[ck]
        total_col_h = len(items) * row_h
        y0 = top_pad + max(0, ((max_rows * row_h) - total_col_h) / 2)
        for idx, nd in enumerate(items):
            nx = col_x[ck]
            ny = y0 + idx * row_h
            pos[nd["id"]] = (nx, ny, ck)

    # Edges
    for ed in edges:
        src = pos.get(ed.get("from"))
        dst = pos.get(ed.get("to"))
        if not src or not dst:
            continue
        x1 = src[0] + node_w
        y1 = src[1] + node_h / 2
        x2 = dst[0] - 4
        y2 = dst[1] + node_h / 2
        mx = (x1 + x2) / 2
        cnt = int(ed.get("count") or 1)
        sw = min(3.5, 1.1 + cnt * 0.2)
        parts.append(
            f'<path d="M {x1:.1f} {y1:.1f} C {mx:.1f} {y1:.1f}, {mx:.1f} {y2:.1f}, {x2:.1f} {y2:.1f}" '
            f'fill="none" stroke="{edge_col}" stroke-width="{sw:.1f}" stroke-opacity="0.78" marker-end="url(#v-arrow)"/>'
        )
        if cnt > 1:
            parts.append(
                f'<text x="{mx:.1f}" y="{((y1+y2)/2 - 4):.1f}" text-anchor="middle" fill="{edge_lbl_fill}" font-size="9.5" font-weight="600">{cnt}x</text>'
            )

    # Nodes
    for nd in nodes:
        p = pos.get(nd["id"])
        if not p:
            continue
        nx, ny, ck = p
        stroke, fill, text_col = palette.get(ck, palette["source"])
        lbl = html.escape(str(nd.get("label") or nd["id"])[:24])
        sub = html.escape(str(nd.get("sublabel") or "")[:28])
        parts.append(
            f'<g><rect x="{nx:.1f}" y="{ny:.1f}" width="{node_w}" height="{node_h}" rx="7" fill="{fill}" stroke="{stroke}" stroke-width="1.4"/>'
            f'<text x="{(nx+10):.1f}" y="{(ny+18):.1f}" fill="{text_col}" font-size="11.5" font-weight="700">{lbl}</text>'
            f'<text x="{(nx+10):.1f}" y="{(ny+34):.1f}" fill="{hdr_fill}" font-size="9.8">{sub}</text></g>'
        )

    parts.append("</svg>")
    return "".join(parts)


def evaluate_compliance_posture(ch_query, mitre_data, audit_info, cfg, tenant_id="virtus-hq"):
    """Compute live compliance posture across ISO 27001:2022, NIST CSF 2.0, and UU PDP / BSSN."""
    try:
        a_stats = (ch_query("SELECT count() AS total, uniqExact(source_ip) AS sensors FROM virtus_siem.alerts").get("data") or [{}])[0]
    except Exception:
        a_stats = {"total": 0, "sensors": 0}
    try:
        case_cnt = int((ch_query("SELECT count() AS c FROM virtus_siem.cases FINAL").get("data") or [{}])[0].get("c") or 0)
    except Exception:
        case_cnt = 0
    try:
        ioc_cnt = int((ch_query("SELECT count() AS c FROM virtus_siem.ioc_watchlist FINAL").get("data") or [{}])[0].get("c") or 0)
    except Exception:
        ioc_cnt = 0
    try:
        corr_cnt = int((ch_query("SELECT count() AS c FROM virtus_siem.correlated_incidents FINAL").get("data") or [{}])[0].get("c") or 0)
    except Exception:
        corr_cnt = 0

    total_alerts = int(a_stats.get("total") or 0)
    sensors = int(a_stats.get("sensors") or 0)
    mitre_summary = (mitre_data or {}).get("summary") or {}
    active_tactics = int(mitre_summary.get("active_tactics") or 0)
    audit_valid = bool((audit_info or {}).get("valid", False))
    audit_checked = int((audit_info or {}).get("checked") or 0)
    ti_cfg = cfg.get("threat_intel") or {}
    notif_cfg = cfg.get("notifications") or {}
    auto_cfg = cfg.get("automation") or {}
    has_ti_ext = any(ti_cfg.get(k) for k in ("virustotal_api_key", "abuseipdb_api_key", "otx_api_key"))

    controls = [
        # ISO/IEC 27001:2022
        {
            "framework": "ISO/IEC 27001:2022",
            "control_id": "A.8.15 Logging",
            "title": "Centralized Event Logging & Integrity",
            "status": "PASS" if (total_alerts > 0 and audit_valid) else "WARN",
            "evidence": f"{total_alerts} telemetry events in ClickHouse; SHA-256 ledger verified ({audit_checked} entries)",
        },
        {
            "framework": "ISO/IEC 27001:2022",
            "control_id": "A.8.16 Monitoring",
            "title": "Continuous Network & Endpoint Monitoring",
            "status": "PASS" if sensors >= 2 else ("WARN" if sensors == 1 else "GAP"),
            "evidence": f"{sensors} active telemetry sensor IPs reporting; heartbeat watchdog active",
        },
        {
            "framework": "ISO/IEC 27001:2022",
            "control_id": "A.5.7 Threat Intel",
            "title": "Threat Intelligence Collection & IOC Sweeping",
            "status": "PASS" if (ioc_cnt > 0 or has_ti_ext) else "WARN",
            "evidence": f"{ioc_cnt} IOCs tracked in watchlist; external feeds={'configured' if has_ti_ext else 'on-demand local cache'}",
        },
        {
            "framework": "ISO/IEC 27001:2022",
            "control_id": "A.5.24/A.5.26 Incident Mgmt",
            "title": "Security Incident Correlation & Case Response",
            "status": "PASS" if (corr_cnt > 0 and case_cnt > 0) else ("WARN" if corr_cnt > 0 else "GAP"),
            "evidence": f"{corr_cnt} correlated stories; {case_cnt} tracked incident cases with MTTA/MTTR",
        },
        # NIST CSF 2.0
        {
            "framework": "NIST CSF 2.0",
            "control_id": "DE.CM Continuous Monitoring",
            "title": "NDR & Host Sensor Telemetry Visibility",
            "status": "PASS" if total_alerts > 0 and active_tactics >= 3 else "WARN",
            "evidence": f"{active_tactics}/14 MITRE ATT&CK tactics observed across live telemetry",
        },
        {
            "framework": "NIST CSF 2.0",
            "control_id": "DE.AE Adverse Event Analysis",
            "title": "Multi-Source Correlation & Retrospection",
            "status": "PASS" if corr_cnt > 0 else "WARN",
            "evidence": f"Real-time rules (101060-101068) + ClickHouse retrospection ({corr_cnt} stories)",
        },
        {
            "framework": "NIST CSF 2.0",
            "control_id": "RS.AN/RS.MI Response",
            "title": "Human-in-the-Loop Containment & Policy Gate",
            "status": "PASS" if cfg.get("policy", {}).get("phase_mode") in ("phase2_pilot", "phase3_production") else "WARN",
            "evidence": f"Mode={cfg.get('policy', {}).get('phase_mode')}; Safe-Stop={'ON' if cfg.get('policy', {}).get('safe_stop') else 'OFF'}",
        },
        # UU PDP 27/2022 & BSSN
        {
            "framework": "UU PDP 27/2022 & BSSN",
            "control_id": "Pasal 35 Keamanan Data",
            "title": "Deteksi Akses Tidak Sah & Perlindungan Jaringan",
            "status": "PASS" if sensors >= 2 and total_alerts > 0 else "WARN",
            "evidence": f"NDR ExtraHop + Endpoint sensors aktif dengan audit trail berantai",
        },
        {
            "framework": "UU PDP 27/2022 & BSSN",
            "control_id": "Pasal 46 Notifikasi 3x24j",
            "title": "Case SLA Tracking & Alert Escalation Notification",
            "status": "PASS" if (case_cnt > 0 or notif_cfg.get("enabled") or auto_cfg.get("auto_retrospect_enabled")) else "WARN",
            "evidence": f"Case SLA tracker active ({case_cnt} cases); Auto-retrospect={'ON' if auto_cfg.get('auto_retrospect_enabled') else 'Manual'}",
        },
        {
            "framework": "UU PDP 27/2022 & BSSN",
            "control_id": "Perban BSSN Audit Trail",
            "title": "Tamper-Evident Time-Stamped WIB Forensic Logs",
            "status": "PASS" if audit_valid else "GAP",
            "evidence": f"Hash chain valid={audit_valid}; timezone WIB (UTC+7)",
        },
    ]

    summary = {}
    for fw in ("ISO/IEC 27001:2022", "NIST CSF 2.0", "UU PDP 27/2022 & BSSN"):
        fc = [c for c in controls if c["framework"] == fw]
        passed = sum(1 for c in fc if c["status"] == "PASS")
        warned = sum(1 for c in fc if c["status"] == "WARN")
        score = round(((passed + 0.5 * warned) / max(1, len(fc))) * 100, 1)
        summary[fw] = {"total": len(fc), "pass": passed, "warn": warned, "gap": len(fc) - passed - warned, "score_pct": score}

    return {"tenant_id": tenant_id, "generated_wib": now_wib_str(), "frameworks": summary, "controls": controls}


_REPORT_CSS = """
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 24px; background: #eef2f7; color: #0f172a;
    font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; line-height: 1.5; font-size: 13.5px;
  }
  .sheet {
    max-width: 1020px; margin: 0 auto; background: #ffffff;
    border-radius: 12px; box-shadow: 0 12px 32px rgba(15, 23, 42, 0.12); overflow: hidden;
  }
  .toolbar {
    background: #0a1426; color: #fff; padding: 10px 24px;
    display: flex; justify-content: space-between; align-items: center;
  }
  .toolbar button {
    background: #1a7fd4; color: #fff; border: none; border-radius: 6px;
    padding: 7px 14px; font-weight: 600; cursor: pointer; font-size: 12.5px;
  }
  .hdr {
    display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px;
    padding: 22px 28px; border-bottom: 3px solid #1a7fd4;
    background: linear-gradient(135deg, #f8fbff 0%, #edf4fc 100%);
  }
  .hdr-brand { display: flex; align-items: center; gap: 14px; }
  .hdr-brand img { height: 42px; width: auto; }
  .hdr-title { font-size: 20px; font-weight: 800; color: #0b2447; margin: 0; }
  .hdr-sub { font-size: 12px; color: #475569; margin-top: 2px; }
  .hdr-meta { text-align: right; font-size: 12px; color: #334155; }
  .body { padding: 24px 28px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 22px; }
  .kpi {
    background: #f8fafc; border: 1px solid #dbe3ee; border-radius: 8px; padding: 12px 14px;
  }
  .kpi .lbl { font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: 700; letter-spacing: 0.4px; }
  .kpi .val { font-size: 22px; font-weight: 800; color: #0b2447; margin-top: 4px; }
  .sec { margin-bottom: 24px; }
  .sec-title {
    font-size: 14px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.6px;
    color: #0b2447; border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; margin: 0 0 12px;
  }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; margin-bottom: 8px; }
  th, td { padding: 8px 10px; border-bottom: 1px solid #e2e8f0; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; color: #334155; font-size: 11px; text-transform: uppercase; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700;
  }
  .b-crit { background: #fee2e2; color: #991b1b; }
  .b-high { background: #fef3c7; color: #92400e; }
  .b-med { background: #dbeafe; color: #1e40af; }
  .b-pass { background: #d1fae5; color: #065f46; }
  .b-warn { background: #fef3c7; color: #92400e; }
  .b-gap { background: #fee2e2; color: #991b1b; }
  .narrative {
    background: #f8fafc; border: 1px solid #dbe3ee; border-left: 4px solid #1a7fd4;
    border-radius: 8px; padding: 14px 18px;
  }
  .narrative h1, .narrative h2, .narrative h3 { color: #0b2447; margin: 12px 0 6px; }
  .narrative h1 { font-size: 16px; } .narrative h2 { font-size: 14.5px; } .narrative h3 { font-size: 13.5px; }
  .narrative p { margin: 6px 0; }
  .narrative ul, .narrative ol { margin: 6px 0; padding-left: 20px; }
  .narrative code { background: #e2e8f0; padding: 1px 5px; border-radius: 4px; font-size: 12px; }
  .narrative .code-blk { background: #0f172a; color: #e2e8f0; padding: 10px 12px; border-radius: 6px; overflow-x: auto; }
  .narrative .code-blk code { background: transparent; color: inherit; }
  .md-tbl th { background: #e2e8f0; }
  .footer {
    padding: 14px 28px; background: #f8fafc; border-top: 1px solid #dbe3ee;
    display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;
    font-size: 11.5px; color: #64748b;
  }
  @media print {
    body { padding: 0; background: #fff; }
    .sheet { box-shadow: none; max-width: 100%; border-radius: 0; }
    .toolbar { display: none !important; }
    .sec { page-break-inside: avoid; }
  }
"""


def _sev_badge(sev):
    s = str(sev or "medium").lower()
    cls = "b-crit" if s in ("critical", "crit") else ("b-high" if s == "high" else "b-med")
    return f'<span class="badge {cls}">{html.escape(s.upper())}</span>'


def _status_badge(st):
    s = str(st or "").upper()
    cls = "b-pass" if s in ("PASS", "RESOLVED", "CLOSED") else ("b-warn" if s in ("WARN", "INVESTIGATING", "CONTAINED") else "b-gap")
    return f'<span class="badge {cls}">{html.escape(s)}</span>'


def _render_mini_timeline_svg(timeline):
    if not timeline:
        return ""
    w, h = 920, 120
    pad_l, pad_r, pad_t, pad_b = 34, 12, 10, 24
    pw = w - pad_l - pad_r
    ph = h - pad_t - pad_b
    max_v = max(4, *(int(b.get("total") or 0) for b in timeline))
    n = len(timeline)
    step = pw / max(1, n)
    bw = max(4, min(32, step - 4))
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" style="width:100%;height:120px;background:#f8fafc;border:1px solid #dbe3ee;border-radius:8px">']
    for frac in (0, 0.5, 1):
        y = pad_t + ph * (1 - frac)
        parts.append(f'<line x1="{pad_l}" y1="{y:.1f}" x2="{w-pad_r}" y2="{y:.1f}" stroke="#cbd5e1" stroke-dasharray="3,3"/>')
        parts.append(f'<text x="{pad_l-5}" y="{y+3:.1f}" text-anchor="end" fill="#64748b" font-size="9.5">{round(max_v*frac)}</text>')
    lbl_every = max(1, n // 8)
    for i, b in enumerate(timeline):
        x = pad_l + i * step + (step - bw) / 2
        cy = pad_t + ph
        segs = [(b.get("low", 0), "#94a3b8"), (b.get("medium", 0), "#3b82f6"), (b.get("high", 0), "#f59e0b"), (b.get("critical", 0), "#ef4444")]
        if int(b.get("total") or 0) == 0:
            parts.append(f'<rect x="{x:.1f}" y="{cy-2:.1f}" width="{bw:.1f}" height="2" fill="#cbd5e1"/>')
        else:
            for val, col in segs:
                if int(val or 0) > 0:
                    sh = max(2, (int(val) / max_v) * ph)
                    cy -= sh
                    parts.append(f'<rect x="{x:.1f}" y="{cy:.1f}" width="{bw:.1f}" height="{sh:.1f}" fill="{col}"/>')
        if i % lbl_every == 0 or i == n - 1:
            parts.append(f'<text x="{(pad_l + i*step + step/2):.1f}" y="{h-6}" text-anchor="middle" fill="#64748b" font-size="9.5">{html.escape(str(b.get("label","")))}</text>')
    parts.append("</svg>")
    return "".join(parts)


def _clean_brand(val):
    return re.sub(r"\bwazuh\b", "Virtus", str(val or ""), flags=re.IGNORECASE)


def render_executive_html_report(stats, top_det, top_src, timeline, mitre_data, compliance, ai_md, usage, time_range, tenant_name="Virtus HQ"):
    """Build standalone printable Virtus SIEM Executive Security Report HTML5 document."""
    logo = load_virtus_logo_b64()
    logo_tag = f'<img src="{logo}" alt="Virtus SIEM"/>' if logo else ""
    gen_wib = now_wib_str()

    det_rows = "".join(
        f"<tr><td>{html.escape(_clean_brand(d.get('title','')))}</td><td class='mono'>Level {int(d.get('max_lvl') or 0)}</td><td><b>{int(d.get('cnt') or 0)}</b></td></tr>"
        for d in (top_det or [])
    ) or "<tr><td colspan='3'>No detections in window</td></tr>"

    src_rows = "".join(
        f"<tr><td class='mono'><b>{html.escape(str(s.get('src_ip','')))}</b></td><td>{int(s.get('cnt') or 0)}</td></tr>"
        for s in (top_src or [])
    ) or "<tr><td colspan='2'>No source IP traffic</td></tr>"

    fw_cards = ""
    if compliance and compliance.get("frameworks"):
        fw_cards = "".join(
            f"<div class='kpi'><div class='lbl'>{html.escape(fw)}</div><div class='val'>{info['score_pct']}%</div>"
            f"<div style='font-size:11px;color:#475569'>{info['pass']} Pass · {info['warn']} Warn · {info['gap']} Gap</div></div>"
            for fw, info in compliance["frameworks"].items()
        )

    m_sum = (mitre_data or {}).get("summary") or {}
    u = usage or {}
    fin_note = (
        f"AI Engine: {html.escape(str(u.get('model') or 'Virtus Deterministic'))} · "
        f"Tokens: {int(u.get('total_tokens') or 0)} · Est Cost: ${float(u.get('cost_usd') or 0):.6f}"
    )

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>Virtus SIEM — Executive Security Report ({html.escape(time_range)})</title>
  <style>{_REPORT_CSS}</style>
</head>
<body>
  <div class="sheet">
    <div class="toolbar">
      <span>Virtus SIEM · Printable Executive Security Report</span>
      <button onclick="window.print()">Print / Save as PDF</button>
    </div>
    <div class="hdr">
      <div class="hdr-brand">
        {logo_tag}
        <div>
          <h1 class="hdr-title">Executive Security Operations Briefing</h1>
          <div class="hdr-sub">Tenant: <b>{html.escape(tenant_name)}</b> · Observation Window: <b>{html.escape(time_range)}</b></div>
        </div>
      </div>
      <div class="hdr-meta">
        <div><b>Generated:</b> {html.escape(gen_wib)}</div>
        <div><b>Classification:</b> CONFIDENTIAL — SOC</div>
      </div>
    </div>
    <div class="body">
      <div class="kpis">
        <div class="kpi"><div class="lbl">Total Telemetry</div><div class="val">{int(stats.get('total') or 0)}</div></div>
        <div class="kpi"><div class="lbl">Critical Alerts</div><div class="val" style="color:#dc2626">{int(stats.get('crit') or 0)}</div></div>
        <div class="kpi"><div class="lbl">High Severity</div><div class="val" style="color:#d97706">{int(stats.get('high') or 0)}</div></div>
        <div class="kpi"><div class="lbl">NDR Detections</div><div class="val" style="color:#1a7fd4">{int(stats.get('extrahop') or 0)}</div></div>
        <div class="kpi"><div class="lbl">MITRE Tactics</div><div class="val">{int(m_sum.get('active_tactics') or 0)} / 14</div></div>
      </div>

      <div class="sec">
        <h2 class="sec-title">1. Alert Volume Timeline (WIB, UTC+7)</h2>
        {_render_mini_timeline_svg(timeline)}
      </div>

      <div class="sec">
        <h2 class="sec-title">2. Executive AI Analysis &amp; Strategic Recommendations</h2>
        <div class="narrative">{md_to_html(ai_md)}</div>
      </div>

      <div class="sec">
        <h2 class="sec-title">3. Top Detections &amp; Active Source IPs</h2>
        <div style="display:grid;grid-template-columns:2fr 1fr;gap:16px">
          <table><thead><tr><th>Detection / Rule</th><th>Max Level</th><th>Count</th></tr></thead><tbody>{det_rows}</tbody></table>
          <table><thead><tr><th>Source IP</th><th>Events</th></tr></thead><tbody>{src_rows}</tbody></table>
        </div>
      </div>

      <div class="sec">
        <h2 class="sec-title">4. Governance &amp; Compliance Posture (ISO 27001 / NIST CSF 2.0 / UU PDP)</h2>
        <div class="kpis">{fw_cards}</div>
      </div>
    </div>
    <div class="footer">
      <span>Virtus Enterprise SIEM &amp; Agentic SOC Platform · All times in WIB (UTC+7)</span>
      <span class="mono">{fin_note}</span>
    </div>
  </div>
</body>
</html>"""


def render_case_html_report(case_obj, graph_svg, timeline_events, compliance=None):
    """Build standalone printable Virtus Incident Case Forensic Report HTML5 document."""
    logo = load_virtus_logo_b64()
    logo_tag = f'<img src="{logo}" alt="Virtus SIEM"/>' if logo else ""
    gen_wib = now_wib_str()

    tl_rows = "".join(
        f"<tr><td class='mono'>{html.escape(str(e.get('ts_wib') or e.get('ts','')))}</td>"
        f"<td><b>{html.escape(str(e.get('source','')).upper())}</b></td>"
        f"<td class='mono'>L{int(e.get('rule_level') or 0)}</td>"
        f"<td>{html.escape(_clean_brand(e.get('title','')))}</td>"
        f"<td class='mono'>{html.escape(_clean_brand(e.get('entity_ip') or e.get('src_ip') or '-'))}</td>"
        f"<td class='mono'>{html.escape(','.join(e.get('mitre_ids') or []))}</td></tr>"
        for e in (timeline_events or [])
    ) or "<tr><td colspan='6'>No linked events</td></tr>"

    notes = case_obj.get("notes") or []
    notes_html = "".join(
        f"<li><span class='mono'>[{html.escape(str(n.get('ts_wib','')))}] <b>{html.escape(str(n.get('author','analyst')))}</b></span>: {html.escape(str(n.get('note','')))}</li>"
        for n in notes
    ) or "<li style='color:#64748b'>No analyst investigation notes recorded yet.</li>"

    mtta = case_obj.get("mtta_minutes")
    mttr = case_obj.get("mttr_minutes")
    ai_html = md_to_html(case_obj.get("ai_report_md") or case_obj.get("summary") or "")

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>Virtus SIEM Case Report — {html.escape(str(case_obj.get('case_id','')))}</title>
  <style>{_REPORT_CSS}</style>
</head>
<body>
  <div class="sheet">
    <div class="toolbar">
      <span>Virtus SIEM · Incident Case Forensic Report</span>
      <button onclick="window.print()">Print / Save as PDF</button>
    </div>
    <div class="hdr">
      <div class="hdr-brand">
        {logo_tag}
        <div>
          <h1 class="hdr-title">{html.escape(str(case_obj.get('title','Incident Case')))}</h1>
          <div class="hdr-sub">Case ID: <span class="mono"><b>{html.escape(str(case_obj.get('case_id','')))}</b></span> · Entity: <span class="mono"><b>{html.escape(str(case_obj.get('entity_ip','-')))}</b></span> · Assignee: <b>{html.escape(str(case_obj.get('assignee','unassigned')))}</b></div>
        </div>
      </div>
      <div class="hdr-meta">
        <div>{_sev_badge(case_obj.get('severity'))} {_status_badge(case_obj.get('status'))}</div>
        <div style="margin-top:4px"><b>Opened:</b> {html.escape(str(case_obj.get('created_at_wib','-')))}</div>
        <div><b>Exported:</b> {html.escape(gen_wib)}</div>
      </div>
    </div>
    <div class="body">
      <div class="kpis">
        <div class="kpi"><div class="lbl">SLA Target</div><div class="val">{int(case_obj.get('sla_minutes') or 60)}m</div></div>
        <div class="kpi"><div class="lbl">MTTA</div><div class="val">{f'{mtta}m' if mtta is not None else 'Pending'}</div></div>
        <div class="kpi"><div class="lbl">MTTR</div><div class="val">{f'{mttr}m' if mttr is not None else 'Open'}</div></div>
        <div class="kpi"><div class="lbl">SLA Status</div><div class="val" style="font-size:17px">{html.escape(str(case_obj.get('sla_status','ON_TRACK')))}</div></div>
      </div>

      <div class="sec">
        <h2 class="sec-title">1. Visual Attack Path &amp; Entity Relationship</h2>
        {graph_svg}
      </div>

      <div class="sec">
        <h2 class="sec-title">2. AI Root-Cause Synthesis &amp; Case Narrative</h2>
        <div class="narrative">{ai_html}</div>
      </div>

      <div class="sec">
        <h2 class="sec-title">3. Chronological Evidence Timeline (WIB, UTC+7)</h2>
        <table>
          <thead><tr><th>Time (WIB)</th><th>Source</th><th>Lvl</th><th>Event</th><th>Entity IP</th><th>MITRE</th></tr></thead>
          <tbody>{tl_rows}</tbody>
        </table>
      </div>

      <div class="sec">
        <h2 class="sec-title">4. Analyst Investigation Log</h2>
        <ul>{notes_html}</ul>
      </div>
    </div>
    <div class="footer">
      <span>Virtus Enterprise SIEM · Case ID {html.escape(str(case_obj.get('case_id','')))}</span>
      <span>Tenant: {html.escape(str(case_obj.get('tenant_id','virtus-hq')))} · Generated {html.escape(gen_wib)}</span>
    </div>
  </div>
</body>
</html>"""
