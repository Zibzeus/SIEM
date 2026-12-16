#!/usr/bin/env python3
"""RastroSOC: Branded HTML5 Report Generator, Markdown->HTML Renderer, SVG Attack Graph & Compliance Engine."""
import base64
import html
import os
import re
from datetime import datetime, timedelta, timezone

WIB_TZ = timezone(timedelta(hours=7))
_LOGO_B64_CACHE = None


def now_wib_str():
    return datetime.now(WIB_TZ).strftime("%Y-%m-%d %H:%M:%S WIB")


def load_rastro_logo_b64():
    """Load Rastro logo PNG as a base64 data URI for standalone offline HTML/PDF reports."""
    global _LOGO_B64_CACHE
    if _LOGO_B64_CACHE is not None:
        return _LOGO_B64_CACHE
    for path in ("/var/www/rastro-assets/rastro-report.png", "/var/www/rastro-assets/rastro-header.png"):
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


def evaluate_compliance_posture(ch_query, mitre_data, audit_info, cfg, tenant_id="rastro-hq"):
    """Compute live compliance posture across ISO 27001:2022, NIST CSF 2.0, and UU PDP / BSSN."""
    try:
        a_stats = (ch_query("SELECT count() AS total, uniqExact(source_ip) AS sensors FROM rastrosoc.alerts").get("data") or [{}])[0]
    except Exception:
        a_stats = {"total": 0, "sensors": 0}
    try:
        case_cnt = int((ch_query("SELECT count() AS c FROM rastrosoc.cases FINAL").get("data") or [{}])[0].get("c") or 0)
    except Exception:
        case_cnt = 0
    try:
        ioc_cnt = int((ch_query("SELECT count() AS c FROM rastrosoc.ioc_watchlist FINAL").get("data") or [{}])[0].get("c") or 0)
    except Exception:
        ioc_cnt = 0
    try:
        corr_cnt = int((ch_query("SELECT count() AS c FROM rastrosoc.correlated_incidents FINAL").get("data") or [{}])[0].get("c") or 0)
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
    background: #0D9488; color: #fff; border: none; border-radius: 6px;
    padding: 7px 14px; font-weight: 600; cursor: pointer; font-size: 12.5px;
  }
  .hdr {
    display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px;
    padding: 22px 28px; border-bottom: 3px solid #0D9488;
    background: linear-gradient(135deg, #f8fbff 0%, #edf4fc 100%);
  }
  .hdr-brand { display: flex; align-items: center; gap: 14px; }
  .hdr-brand img { height: 42px; width: auto; }
  .hdr-title { font-size: 20px; font-weight: 800; color: #134E4A; margin: 0; }
  .hdr-sub { font-size: 12px; color: #475569; margin-top: 2px; }
  .hdr-meta { text-align: right; font-size: 12px; color: #334155; }
  .body { padding: 24px 28px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 22px; }
  .kpi {
    background: #f8fafc; border: 1px solid #dbe3ee; border-radius: 8px; padding: 12px 14px;
  }
  .kpi .lbl { font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: 700; letter-spacing: 0.4px; }
  .kpi .val { font-size: 22px; font-weight: 800; color: #134E4A; margin-top: 4px; }
  .sec { margin-bottom: 24px; }
  .sec-title {
    font-size: 14px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.6px;
    color: #134E4A; border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; margin: 0 0 12px;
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
    background: #f8fafc; border: 1px solid #dbe3ee; border-left: 4px solid #0D9488;
    border-radius: 8px; padding: 14px 18px;
  }
  .narrative h1, .narrative h2, .narrative h3 { color: #134E4A; margin: 12px 0 6px; }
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
    s = re.sub(r"\bwazuh\b", "Rastro", str(val or ""), flags=re.IGNORECASE)
    return re.sub(r"\bvirtus\b", "Rastro", s, flags=re.IGNORECASE)


def render_executive_html_report(stats, top_det, top_src, timeline, mitre_data, compliance, ai_md, usage, time_range, tenant_name="Rastro HQ"):
    """Build standalone printable RastroSOC Executive Security Report HTML5 document."""
    logo = load_rastro_logo_b64()
    logo_tag = f'<img src="{logo}" alt="RastroSOC"/>' if logo else ""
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
        f"AI Engine: {html.escape(str(u.get('model') or 'Rastro Deterministic'))} · "
        f"Tokens: {int(u.get('total_tokens') or 0)} · Est Cost: ${float(u.get('cost_usd') or 0):.6f}"
    )

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>RastroSOC — Executive Security Report ({html.escape(time_range)})</title>
  <style>{_REPORT_CSS}</style>
</head>
<body>
  <div class="sheet">
    <div class="toolbar">
      <span>RastroSOC · Printable Executive Security Report</span>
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
        <div class="kpi"><div class="lbl">NDR Detections</div><div class="val" style="color:#0D9488">{int(stats.get('extrahop') or 0)}</div></div>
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
      <span>Rastro Enterprise SIEM &amp; Agentic SOC Platform · All times in WIB (UTC+7)</span>
      <span class="mono">{fin_note}</span>
    </div>
  </div>
</body>
</html>"""


def render_case_html_report(case_obj, graph_svg, timeline_events, compliance=None):
    """Build standalone printable Rastro Incident Case Forensic Report HTML5 document."""
    logo = load_rastro_logo_b64()
    logo_tag = f'<img src="{logo}" alt="RastroSOC"/>' if logo else ""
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
  <title>RastroSOC Case Report — {html.escape(str(case_obj.get('case_id','')))}</title>
  <style>{_REPORT_CSS}</style>
</head>
<body>
  <div class="sheet">
    <div class="toolbar">
      <span>RastroSOC · Incident Case Forensic Report</span>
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
      <span>Rastro Enterprise SIEM · Case ID {html.escape(str(case_obj.get('case_id','')))}</span>
      <span>Tenant: {html.escape(str(case_obj.get('tenant_id','rastro-hq')))} · Generated {html.escape(gen_wib)}</span>
    </div>
  </div>
</body>
</html>"""


def _pqc_grade_badge(grade):
    g = str(grade or "").strip()
    gl = g.lower()
    if "hybrid" in gl or "ready" in gl:
        return f'<span class="badge b-pass">{html.escape(g)}</span>'
    if "agile" in gl:
        return f'<span class="badge b-warn">{html.escape(g)}</span>'
    if "deprecated" in gl or "critical" in gl:
        return f'<span class="badge b-crit">{html.escape(g)}</span>'
    return f'<span class="badge b-gap">{html.escape(g or "HNDL High Risk")}</span>'


def _kev_or_cat_cell(finding):
    if int(finding.get("is_kev") or 0) == 1:
        return '<span class="badge b-crit">KEV</span>'
    return html.escape(str(finding.get("category") or "vuln").upper())


def render_unified_html_report(report_data):
    """Build standalone printable Unified Multi-Module RastroSOC Security Report HTML5 document."""
    logo = load_rastro_logo_b64()
    logo_tag = f'<img src="{logo}" alt="RastroSOC"/>' if logo else ""

    meta = report_data.get("meta") or {}
    kpis = report_data.get("executive_kpis") or {}
    enabled = set(meta.get("sections") or ["siem", "edr", "exposure", "pqc", "cwpp", "mitre_soar", "governance"])
    tenant_name = _clean_brand(meta.get("tenant_name") or meta.get("tenant_id") or "Rastro HQ")
    window_label = str(meta.get("window_label") or f"Last {int(meta.get('days') or 7)} Days")
    window_start_wib = str(meta.get("window_start_wib") or "-")
    window_end_wib = str(meta.get("window_end_wib") or now_wib_str())
    gen_wib = str(meta.get("generated_wib") or now_wib_str())

    sec_num = 0
    sections_html = []

    ai_md = (report_data.get("ai_narrative_md") or "").strip()
    ai_usage = report_data.get("ai_usage") or {}
    if ai_md:
        ai_html = md_to_html(strip_raw_model_footer(_clean_brand(ai_md)))
        usage_note = ""
        if ai_usage:
            usage_note = (
                f"<div style='font-size:11px;color:#64748b;margin-top:8px;font-family:ui-monospace,monospace'>"
                f"AI Synthesis Model: {html.escape(str(ai_usage.get('model','')))} · "
                f"Tokens: {int(ai_usage.get('total_tokens') or 0):,} · "
                f"Est Cost: ${float(ai_usage.get('cost_usd') or 0):.6f}</div>"
            )
        sections_html.append(
            f'<div class="sec"><h2 class="sec-title">Executive AI Security Synthesis ({html.escape(window_label)})</h2>'
            f'<div class="narrative">{ai_html}{usage_note}</div></div>'
        )

    if "siem" in enabled:
        sec_num += 1
        siem = report_data.get("siem") or {}
        s_stats = siem.get("stats") or {}
        tl_svg = _render_mini_timeline_svg(siem.get("timeline") or [])
        det_rows = "".join(
            f"<tr><td>{html.escape(_clean_brand(d.get('title') or ''))}</td>"
            f"<td class='mono'>Lvl {int(d.get('max_lvl') or 0)}</td>"
            f"<td class='mono'><b>{int(d.get('cnt') or 0):,}</b></td></tr>"
            for d in (siem.get("top_detections") or [])[:15]
        ) or "<tr><td colspan='3'>No detections recorded in this window.</td></tr>"
        src_rows = "".join(
            f"<tr><td class='mono'><b>{html.escape(_clean_brand(s.get('entity_ip') or '-'))}</b></td>"
            f"<td>{html.escape(_clean_brand(', '.join(s.get('sources') or [])))}</td>"
            f"<td class='mono'>{int(s.get('crit_cnt') or 0)} / {int(s.get('high_cnt') or 0)}</td>"
            f"<td class='mono'><b>{int(s.get('alert_count') or 0):,}</b></td></tr>"
            for s in (siem.get("top_sources") or [])[:12]
        ) or "<tr><td colspan='4'>No active source entities in this window.</td></tr>"
        by_src_badges = " ".join(
            f"<span class='badge b-med' style='margin-right:4px'>{html.escape(_clean_brand(str(b.get('source') or 'unknown')).upper())}: {int(b.get('cnt') or 0):,}</span>"
            for b in (siem.get("source_breakdown") or [])
        ) or "<span style='color:#64748b;font-size:12px'>No telemetry breakdown available.</span>"

        sections_html.append(f"""
      <div class="sec">
        <h2 class="sec-title">{sec_num}. SIEM &amp; NDR Telemetry Overview ({html.escape(window_label)})</h2>
        <div style="margin-bottom:10px;display:flex;flex-wrap:wrap;gap:6px;align-items:center">
          <span style="font-size:11.5px;color:#475569;font-weight:700">Sources:</span> {by_src_badges}
          <span style="margin-left:auto;font-size:11.5px;color:#475569;font-family:ui-monospace,monospace">
            Total: <b>{int(s_stats.get('total') or 0):,}</b> · Crit: <b>{int(s_stats.get('crit') or 0):,}</b> · High: <b>{int(s_stats.get('high') or 0):,}</b> · NDR: <b>{int(s_stats.get('ndr_total') or 0):,}</b>
          </span>
        </div>
        {tl_svg}
        <div class="two-col" style="margin-top:12px">
          <div>
            <h3 style="font-size:12.5px;color:#334155;margin:0 0 6px">Top Detections</h3>
            <table><thead><tr><th>Detection / Rule</th><th>Peak Lvl</th><th>Events</th></tr></thead><tbody>{det_rows}</tbody></table>
          </div>
          <div>
            <h3 style="font-size:12.5px;color:#334155;margin:0 0 6px">Top Active Source IPs &amp; Entities</h3>
            <table><thead><tr><th>Entity / IP</th><th>Sources</th><th>Crit/High</th><th>Events</th></tr></thead><tbody>{src_rows}</tbody></table>
          </div>
        </div>
      </div>""")

    if "edr" in enabled:
        sec_num += 1
        edr = report_data.get("edr") or {}
        ef = edr.get("fleet") or {}
        sensor_rows = "".join(
            f"<tr><td class='mono'><b>{html.escape(_clean_brand(a.get('name') or a.get('id') or '-'))}</b></td>"
            f"<td class='mono'>{html.escape(str(a.get('ip') or '-'))}</td>"
            f"<td>{html.escape(_clean_brand(a.get('os') or a.get('platform') or '-'))}</td>"
            f"<td class='mono'>{html.escape(_clean_brand(a.get('version') or '-'))}</td>"
            f"<td>{_status_badge('PASS' if str(a.get('status','')).lower()=='active' else 'WARN')}</td>"
            f"<td class='mono'>{html.escape(str(a.get('last_keepalive_wib') or '-'))}</td></tr>"
            for a in (edr.get("sensors") or [])[:20]
        ) or "<tr><td colspan='6'>No EDR sensors registered.</td></tr>"
        ioa_rows = "".join(
            f"<tr><td class='mono'><b>{html.escape(str(i.get('id') or '-'))}</b></td>"
            f"<td>{html.escape(_clean_brand(i.get('name') or ''))}</td>"
            f"<td class='mono'>{html.escape(str(i.get('mitre_id') or '-'))}</td>"
            f"<td>{_sev_badge(i.get('severity'))}</td>"
            f"<td class='mono'><b>{int(i.get('hits') or 0)}</b></td></tr>"
            for i in (edr.get("ioa_hits") or [])[:15]
        ) or "<tr><td colspan='5'>No behavioral IOA rule hits in this window.</td></tr>"
        rtr_rows = "".join(
            f"<tr><td class='mono'>{html.escape(str(r.get('ts_wib') or '-'))}</td>"
            f"<td class='mono'>{html.escape(_clean_brand(r.get('sensor_name') or r.get('sensor_id') or '-'))}</td>"
            f"<td class='mono'>{html.escape(str(r.get('operator') or '-'))}</td>"
            f"<td class='mono'>{html.escape(_clean_brand(str(r.get('command') or '')[:90]))}</td>"
            f"<td>{_status_badge('PASS' if int(r.get('exit_code') or 0) == 0 else 'WARN')}</td></tr>"
            for r in (edr.get("rtr_history") or [])[:12]
        ) or "<tr><td colspan='5'>No RTR remote shell executions recorded in this window.</td></tr>"

        sections_html.append(f"""
      <div class="sec">
        <h2 class="sec-title">{sec_num}. EDR Fleet, Kernel Telemetry, Behavioral IOA &amp; RTR</h2>
        <div class="kpis" style="grid-template-columns:repeat(4,1fr);margin-bottom:12px">
          <div class="kpi"><div class="lbl">Total Sensors</div><div class="val">{int(ef.get('total') or 0)}</div><div class="sub">Active: {int(ef.get('active') or 0)} · Offline: {int(ef.get('disconnected') or 0)}</div></div>
          <div class="kpi"><div class="lbl">Process / Kernel Events</div><div class="val">{int(edr.get('process_events_count') or 0):,}</div><div class="sub">Window: {html.escape(window_label)}</div></div>
          <div class="kpi"><div class="lbl">Behavioral IOA Hits</div><div class="val" style="color:#dc2626">{int(edr.get('ioa_total_hits') or 0):,}</div><div class="sub">{len(edr.get('ioa_hits') or [])} triggered rules</div></div>
          <div class="kpi"><div class="lbl">RTR Commands</div><div class="val">{int(edr.get('rtr_count') or 0)}</div><div class="sub">Live response audit trail</div></div>
        </div>
        <h3 style="font-size:12.5px;color:#334155;margin:6px 0">Enrolled EDR Sensor Fleet</h3>
        <table><thead><tr><th>Sensor</th><th>IP Address</th><th>OS / Platform</th><th>Agent Version</th><th>State</th><th>Last Seen (WIB)</th></tr></thead><tbody>{sensor_rows}</tbody></table>
        <div class="two-col" style="margin-top:12px">
          <div>
            <h3 style="font-size:12.5px;color:#334155;margin:0 0 6px">Behavioral IOA Hits</h3>
            <table><thead><tr><th>IOA ID</th><th>Behavior</th><th>MITRE</th><th>Sev</th><th>Hits</th></tr></thead><tbody>{ioa_rows}</tbody></table>
          </div>
          <div>
            <h3 style="font-size:12.5px;color:#334155;margin:0 0 6px">RTR Remote Shell Audit</h3>
            <table><thead><tr><th>Time (WIB)</th><th>Host</th><th>Operator</th><th>Command</th><th>Exit</th></tr></thead><tbody>{rtr_rows}</tbody></table>
          </div>
        </div>
      </div>""")

    if "exposure" in enabled:
        sec_num += 1
        exp = report_data.get("exposure") or {}
        es = exp.get("summary") or {}
        f_rows = "".join(
            f"<tr><td class='mono'><b>{html.escape(str(f.get('cve_id') or f.get('finding_id') or '-'))}</b></td>"
            f"<td>{html.escape(_clean_brand(str(f.get('title') or ''))[:90])}</td>"
            f"<td class='mono'>{html.escape(_clean_brand(str(f.get('hostname') or f.get('ip') or '-')))}</td>"
            f"<td>{_sev_badge(f.get('severity'))}</td>"
            f"<td class='mono'>{float(f.get('cvss_score') or 0):.1f}</td>"
            f"<td>{_kev_or_cat_cell(f)}</td></tr>"
            for f in (exp.get("findings") or [])[:20]
        ) or "<tr><td colspan='6'>No open exposure findings in this window.</td></tr>"
        drift_rows = "".join(
            f"<tr><td class='mono'>{html.escape(str(d.get('ts_wib') or '-'))}</td>"
            f"<td class='mono'>{html.escape(_clean_brand(str(d.get('hostname') or d.get('ip') or '-')))}</td>"
            f"<td>{html.escape(str(d.get('drift_type') or '-'))}</td>"
            f"<td>{_sev_badge(d.get('severity'))}</td>"
            f"<td>{html.escape(_clean_brand(str(d.get('title') or ''))[:110])}</td></tr>"
            for d in (exp.get("drifts") or [])[:12]
        ) or "<tr><td colspan='5'>No configuration or port drifts detected in this window.</td></tr>"

        sections_html.append(f"""
      <div class="sec">
        <h2 class="sec-title">{sec_num}. Exposure Management, Vulnerabilities (CVE/KEV), CIS &amp; Drift</h2>
        <div class="kpis" style="grid-template-columns:repeat(4,1fr);margin-bottom:12px">
          <div class="kpi"><div class="lbl">Scanned Assets</div><div class="val">{int(es.get('assets_total') or 0)}</div><div class="sub">Exposure: {float(es.get('avg_exposure_score') or 0):.1f} · CIS: {float(es.get('avg_posture_score') or 100):.1f}%</div></div>
          <div class="kpi"><div class="lbl">Open Findings</div><div class="val" style="color:#dc2626">{int(es.get('findings_open') or 0)}</div><div class="sub">Crit: {int(es.get('critical_open') or 0)} · High: {int(es.get('high_open') or 0)}</div></div>
          <div class="kpi"><div class="lbl">CISA KEV / Exploitable</div><div class="val" style="color:#b45309">{int(es.get('kev_open') or 0)}</div><div class="sub">Active exploit templates</div></div>
          <div class="kpi"><div class="lbl">Drifts in Window</div><div class="val">{int(exp.get('drift_count') or 0)}</div><div class="sub">Port / package / CIS deltas</div></div>
        </div>
        <h3 style="font-size:12.5px;color:#334155;margin:6px 0">Top Open Exposure &amp; Vulnerability Findings</h3>
        <table><thead><tr><th>CVE / Finding</th><th>Title</th><th>Asset</th><th>Severity</th><th>CVSS</th><th>Type</th></tr></thead><tbody>{f_rows}</tbody></table>
        <h3 style="font-size:12.5px;color:#334155;margin:12px 0 6px">Attack Surface &amp; Configuration Drifts ({html.escape(window_label)})</h3>
        <table><thead><tr><th>Detected (WIB)</th><th>Asset</th><th>Drift Type</th><th>Severity</th><th>Detail</th></tr></thead><tbody>{drift_rows}</tbody></table>
      </div>""")

    if "pqc" in enabled:
        sec_num += 1
        pqc = report_data.get("pqc") or {}
        ps = pqc.get("summary") or {}
        p_tot_raw = int(ps.get("total_items") or 0)
        p_tot = max(1, p_tot_raw)
        p_ready = int(ps.get("hybrid_pqc_ready") or 0)
        p_hyb = int(ps.get("crypto_agile") or 0)
        p_vuln = int(ps.get("hndl_high_risk") or 0)
        p_weak = int(ps.get("deprecated_critical") or 0)
        w_r = round(p_ready * 100.0 / p_tot, 1) if p_tot_raw else 0
        w_h = round(p_hyb * 100.0 / p_tot, 1) if p_tot_raw else 0
        w_v = round(p_vuln * 100.0 / p_tot, 1) if p_tot_raw else 0
        w_w = round(p_weak * 100.0 / p_tot, 1) if p_tot_raw else 0

        pqc_rows = "".join(
            f"<tr><td class='mono'><b>{html.escape(_clean_brand(str(a.get('hostname') or a.get('ip') or a.get('target_key') or '-')))}</b></td>"
            f"<td class='mono'>{html.escape(str(a.get('protocol') or 'TLS'))}:{int(a.get('port') or 0)}</td>"
            f"<td class='mono'>{html.escape(str(a.get('kex_algorithm') or a.get('cipher_suite') or '-')[:36])}</td>"
            f"<td class='mono'>{html.escape(str(a.get('public_key_algo') or '-'))} {int(a.get('public_key_bits') or 0) or ''}</td>"
            f"<td>{_pqc_grade_badge(a.get('quantum_grade'))}</td>"
            f"<td class='mono'><b>{int(a.get('readiness_score') or 0)}</b></td></tr>"
            for a in (pqc.get("audits") or [])[:20]
        ) or "<tr><td colspan='6'>No cryptographic endpoints audited in CBOM yet.</td></tr>"

        sections_html.append(f"""
      <div class="sec">
        <h2 class="sec-title">{sec_num}. Post-Quantum Cryptography (PQC) Readiness &amp; CycloneDX 1.6 CBOM</h2>
        <div class="kpis" style="grid-template-columns:repeat(4,1fr);margin-bottom:10px">
          <div class="kpi"><div class="lbl">PQC Readiness Score</div><div class="val" style="color:#0d9488">{float(ps.get('avg_readiness_score') or 0):.1f}%</div><div class="sub">NIST FIPS 203/204/205 · CNSA 2.0</div></div>
          <div class="kpi"><div class="lbl">Audited Endpoints</div><div class="val">{p_tot_raw}</div><div class="sub">Hybrid-PQC: {p_ready} · Agile: {p_hyb}</div></div>
          <div class="kpi"><div class="lbl">HNDL High Risk</div><div class="val" style="color:#dc2626">{p_vuln}</div><div class="sub">Shor-vulnerable RSA/ECDSA/ECDH</div></div>
          <div class="kpi"><div class="lbl">Deprecated / Critical</div><div class="val" style="color:#991b1b">{p_weak}</div><div class="sub">TLS &lt;1.2 / SHA-1 / RC4 / &lt;2048b</div></div>
        </div>
        <div style="margin:8px 0 12px">
          <div style="display:flex;height:12px;width:100%;background:#e2e8f0;border-radius:6px;overflow:hidden">
            <div style="width:{w_r}%;background:#10b981" title="Hybrid-PQC Ready {p_ready}"></div>
            <div style="width:{w_h}%;background:#f59e0b" title="Crypto-Agile {p_hyb}"></div>
            <div style="width:{w_v}%;background:#ef4444" title="HNDL High Risk {p_vuln}"></div>
            <div style="width:{w_w}%;background:#991b1b" title="Deprecated / Critical {p_weak}"></div>
          </div>
          <div style="display:flex;gap:14px;font-size:11px;color:#475569;margin-top:5px;font-family:ui-monospace,monospace">
            <span><b style="color:#10b981">■</b> Hybrid-PQC Ready: {p_ready} ({w_r}%)</span>
            <span><b style="color:#f59e0b">■</b> Crypto-Agile: {p_hyb} ({w_h}%)</span>
            <span><b style="color:#ef4444">■</b> HNDL High Risk: {p_vuln} ({w_v}%)</span>
            <span><b style="color:#991b1b">■</b> Deprecated/Crit: {p_weak} ({w_w}%)</span>
          </div>
        </div>
        <table><thead><tr><th>Target Asset</th><th>Proto:Port</th><th>KEX / Cipher</th><th>Key Alg</th><th>Quantum Grade</th><th>Score</th></tr></thead><tbody>{pqc_rows}</tbody></table>
      </div>""")

    if "cwpp" in enabled:
        sec_num += 1
        cwpp = report_data.get("cwpp") or {}
        cs = cwpp.get("summary") or {}
        w_rows = "".join(
            f"<tr><td class='mono'><b>{html.escape(_clean_brand(str(w.get('pod_name') or w.get('container_name') or w.get('container_id') or '-')))}</b></td>"
            f"<td class='mono'>{html.escape(_clean_brand(str(w.get('hostname') or w.get('ip') or '-')))}</td>"
            f"<td>{html.escape(str(w.get('runtime') or '-').upper())}</td>"
            f"<td class='mono'>{html.escape(str(w.get('namespace') or 'default'))}</td>"
            f"<td class='mono'>{html.escape(str(w.get('image') or '-')[:38])}</td>"
            f"<td class='mono'><b>{int(w.get('risk_score') or 0)}</b></td>"
            f"<td class='mono'>{html.escape(str(w.get('scanned_wib') or '-'))}</td></tr>"
            for w in (cwpp.get("workloads") or [])[:20]
        ) or "<tr><td colspan='7'>No cloud, Kubernetes, or serverless workloads reported yet.</td></tr>"

        sections_html.append(f"""
      <div class="sec">
        <h2 class="sec-title">{sec_num}. Cloud Workload Protection (CWPP — Kubernetes, Serverless &amp; Cloud)</h2>
        <div class="kpis" style="grid-template-columns:repeat(4,1fr);margin-bottom:12px">
          <div class="kpi"><div class="lbl">Container Workloads</div><div class="val">{int(cs.get('total') or 0)}</div><div class="sub">Hosts: {int(cs.get('hosts') or 0)} · Cloud Alerts: {int(cwpp.get('cloud_k8s_alerts_count') or 0)}</div></div>
          <div class="kpi"><div class="lbl">Privileged Pods</div><div class="val" style="color:#dc2626">{int(cs.get('privileged') or 0)}</div><div class="sub">CAP_SYS_ADMIN / privileged</div></div>
          <div class="kpi"><div class="lbl">Host Escape Risks</div><div class="val" style="color:#b45309">{int(cs.get('host_escape') or 0)}</div><div class="sub">hostPID / hostNetwork / docker.sock</div></div>
          <div class="kpi"><div class="lbl">Run As Root</div><div class="val">{int(cs.get('run_as_root') or 0)}</div><div class="sub">UID 0 workload containers</div></div>
        </div>
        <table><thead><tr><th>Workload / Pod</th><th>Node / Host</th><th>Runtime</th><th>Namespace</th><th>Image</th><th>Risk</th><th>Scanned (WIB)</th></tr></thead><tbody>{w_rows}</tbody></table>
      </div>""")

    if "mitre_soar" in enabled:
        sec_num += 1
        ms = report_data.get("mitre_soar") or {}
        m_sum = (ms.get("mitre") or {}).get("summary") or {}
        mitre_rows = "".join(
            f"<tr><td class='mono'>{html.escape(str(t.get('tactic_id') or ''))}</td>"
            f"<td><b>{html.escape(str(t.get('tactic_name') or ''))}</b></td>"
            f"<td class='mono'>{int(t.get('hit_techniques') or 0)} / {len(t.get('techniques') or [])}</td>"
            f"<td class='mono'><b>{int(t.get('total_hits') or 0):,}</b></td></tr>"
            for t in ((ms.get("mitre") or {}).get("tactics") or [])
            if int(t.get("total_hits") or 0) > 0
        ) or "<tr><td colspan='4'>No MITRE ATT&amp;CK technique hits in this window.</td></tr>"
        case_rows = "".join(
            f"<tr><td class='mono'><b>{html.escape(str(c.get('case_id') or '-'))}</b></td>"
            f"<td>{html.escape(_clean_brand(str(c.get('title') or ''))[:75])}</td>"
            f"<td>{_sev_badge(c.get('severity'))}</td>"
            f"<td>{_status_badge(c.get('status'))}</td>"
            f"<td class='mono'>{html.escape(str(c.get('created_at_wib') or '-'))}</td></tr>"
            for c in (ms.get("cases") or [])[:12]
        ) or "<tr><td colspan='5'>No incident cases created in this window.</td></tr>"
        soar_rows = "".join(
            f"<tr><td class='mono'>{html.escape(str(r.get('ts_wib') or '-'))}</td>"
            f"<td><b>{html.escape(_clean_brand(str(r.get('playbook_name') or r.get('playbook_id') or '-')))}</b></td>"
            f"<td class='mono'>{html.escape(str(r.get('trigger_source') or r.get('actor') or '-'))}</td>"
            f"<td>{_status_badge('PASS' if str(r.get('status','')).lower() in ('completed','ok','success','dry_run') else 'WARN')}</td></tr>"
            for r in (ms.get("soar_runs") or [])[:10]
        ) or "<tr><td colspan='4'>No SOAR playbook runs recorded in this window.</td></tr>"

        sections_html.append(f"""
      <div class="sec">
        <h2 class="sec-title">{sec_num}. MITRE ATT&amp;CK, Threat Intel IOCs, Incident Cases &amp; SOAR</h2>
        <div class="kpis" style="grid-template-columns:repeat(4,1fr);margin-bottom:12px">
          <div class="kpi"><div class="lbl">Active MITRE Tactics</div><div class="val">{int(m_sum.get('active_tactics') or 0)} / 14</div><div class="sub">{int(m_sum.get('active_techniques') or 0)} unique techniques</div></div>
          <div class="kpi"><div class="lbl">Correlated Incidents</div><div class="val">{int(ms.get('correlated_count') or 0)}</div><div class="sub">Multi-stage kill chains</div></div>
          <div class="kpi"><div class="lbl">Incident Cases</div><div class="val">{int(ms.get('cases_count') or 0)}</div><div class="sub">Open: {int(ms.get('cases_open') or 0)}</div></div>
          <div class="kpi"><div class="lbl">IOC Watchlist / SOAR</div><div class="val">{int(ms.get('iocs_count') or 0)}</div><div class="sub">SOAR Runs: {int(ms.get('soar_runs_count') or 0)}</div></div>
        </div>
        <div class="two-col">
          <div>
            <h3 style="font-size:12.5px;color:#334155;margin:0 0 6px">MITRE ATT&amp;CK Tactic Hits ({html.escape(window_label)})</h3>
            <table><thead><tr><th>Tactic ID</th><th>Tactic</th><th>Techs</th><th>Hits</th></tr></thead><tbody>{mitre_rows}</tbody></table>
          </div>
          <div>
            <h3 style="font-size:12.5px;color:#334155;margin:0 0 6px">SOAR Playbook Executions</h3>
            <table><thead><tr><th>Time (WIB)</th><th>Playbook</th><th>Trigger</th><th>Status</th></tr></thead><tbody>{soar_rows}</tbody></table>
          </div>
        </div>
        <h3 style="font-size:12.5px;color:#334155;margin:12px 0 6px">Incident Cases ({html.escape(window_label)})</h3>
        <table><thead><tr><th>Case ID</th><th>Title</th><th>Severity</th><th>Status</th><th>Opened (WIB)</th></tr></thead><tbody>{case_rows}</tbody></table>
      </div>""")

    if "governance" in enabled:
        sec_num += 1
        gov = report_data.get("governance") or {}
        comp = gov.get("compliance") or {}
        fin = gov.get("finops") or {}
        hitl = gov.get("hitl") or {}
        aud = gov.get("audit_ledger") or {}
        comp_rows = "".join(
            f"<tr><td><b>{html.escape(str(c.get('framework') or ''))}</b></td>"
            f"<td class='mono'>{html.escape(str(c.get('control_id') or ''))}</td>"
            f"<td>{html.escape(_clean_brand(str(c.get('title') or '')))}</td>"
            f"<td>{_status_badge(c.get('status'))}</td>"
            f"<td>{html.escape(_clean_brand(str(c.get('evidence') or '')))}</td></tr>"
            for c in (comp.get("controls") or [])
        ) or "<tr><td colspan='5'>No compliance controls evaluated.</td></tr>"

        sections_html.append(f"""
      <div class="sec">
        <h2 class="sec-title">{sec_num}. Governance, Compliance Posture, HITL, AI FinOps &amp; Audit Ledger</h2>
        <div class="kpis" style="grid-template-columns:repeat(4,1fr);margin-bottom:12px">
          <div class="kpi"><div class="lbl">Compliance Score</div><div class="val" style="color:#0d9488">{int(comp.get('score_pct') or 0)}%</div><div class="sub">Pass {int(comp.get('pass') or 0)} · Warn {int(comp.get('warn') or 0)} · Gap {int(comp.get('gap') or 0)}</div></div>
          <div class="kpi"><div class="lbl">HITL Approvals</div><div class="val">{int(hitl.get('total') or 0)}</div><div class="sub">Pending: {int(hitl.get('pending') or 0)} · Approved: {int(hitl.get('approved') or 0)}</div></div>
          <div class="kpi"><div class="lbl">AI FinOps ({html.escape(window_label)})</div><div class="val">${float(fin.get('cost_usd') or 0):.4f}</div><div class="sub">{int(fin.get('total_tokens') or 0):,} tokens · {int(fin.get('calls') or 0)} calls</div></div>
          <div class="kpi"><div class="lbl">Audit Hash Chain</div><div class="val" style="font-size:17px">{'VERIFIED' if aud.get('valid') else 'CHECK'}</div><div class="sub">{int(aud.get('checked') or 0):,} immutable entries</div></div>
        </div>
        <table><thead><tr><th>Framework</th><th>Control</th><th>Requirement</th><th>Status</th><th>Live Evidence</th></tr></thead><tbody>{comp_rows}</tbody></table>
      </div>""")

    body_sections = "\n".join(sections_html) or "<div class='sec'><p>No report modules selected.</p></div>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>RastroSOC Unified Security Report — {html.escape(window_label)}</title>
<style>{_REPORT_CSS}
  .kpis-6 {{ display: grid; grid-template-columns: repeat(6, 1fr); gap: 10px; margin-bottom: 18px; }}
  @media (max-width: 960px) {{ .kpis-6 {{ grid-template-columns: repeat(3, 1fr); }} }}
  @media print {{ .kpis-6 {{ grid-template-columns: repeat(6, 1fr); }} }}
</style>
</head>
<body>
  <div class="toolbar">
    <button onclick="window.print()">Print / Save as PDF</button>
    <span style="font-size:12px;color:#64748b">Unified Multi-Module Security Report · Window: <b>{html.escape(window_label)}</b> · Timezone: <b>WIB (UTC+7)</b></span>
  </div>
  <div class="sheet">
    <div class="hdr">
      <div class="hdr-left">
        {logo_tag}
        <div>
          <h1 class="hdr-title">RastroSOC — Unified Platform Security Report</h1>
          <div class="hdr-sub">SIEM · NDR · EDR · Exposure · PQC (CBOM) · CWPP · Agentic SOC &amp; Governance</div>
        </div>
      </div>
      <div class="hdr-meta">
        <div><b>Tenant:</b> {html.escape(tenant_name)}</div>
        <div><b>Period:</b> {html.escape(window_label)} ({html.escape(window_start_wib)} → {html.escape(window_end_wib)})</div>
        <div><b>Generated:</b> {html.escape(gen_wib)}</div>
      </div>
    </div>
    <div class="body">
      <div class="kpis-6">
        <div class="kpi"><div class="lbl">Alerts ({html.escape(window_label)})</div><div class="val">{int(kpis.get('total_alerts') or 0):,}</div><div class="sub">Crit: {int(kpis.get('crit_alerts') or 0):,} · High: {int(kpis.get('high_alerts') or 0):,}</div></div>
        <div class="kpi"><div class="lbl">EDR Sensors</div><div class="val">{int(kpis.get('edr_active') or 0)}/{int(kpis.get('edr_total') or 0)}</div><div class="sub">IOA Hits: {int(kpis.get('ioa_hits') or 0)}</div></div>
        <div class="kpi"><div class="lbl">Open Exposure</div><div class="val" style="color:#dc2626">{int(kpis.get('open_exposure') or 0)}</div><div class="sub">Crit/High: {int(kpis.get('crit_high_exposure') or 0)}</div></div>
        <div class="kpi"><div class="lbl">PQC Readiness</div><div class="val" style="color:#0d9488">{float(kpis.get('pqc_readiness_pct') or 0):.1f}%</div><div class="sub">HNDL Risk: {int(kpis.get('pqc_quantum_vuln') or 0)}</div></div>
        <div class="kpi"><div class="lbl">CWPP Workloads</div><div class="val">{int(kpis.get('cwpp_workloads') or 0)}</div><div class="sub">Privileged: {int(kpis.get('cwpp_privileged') or 0)}</div></div>
        <div class="kpi"><div class="lbl">Compliance</div><div class="val">{int(kpis.get('compliance_pct') or 0)}%</div><div class="sub">Audit: {'VERIFIED' if kpis.get('audit_valid') else 'CHECK'}</div></div>
      </div>
      {body_sections}
    </div>
    <div class="footer">
      <span>RastroSOC Unified 6-in-1 Security Platform · Report Scope: {html.escape(window_label)}</span>
      <span>Confidential — Generated {html.escape(gen_wib)}</span>
    </div>
  </div>
</body>
</html>"""
