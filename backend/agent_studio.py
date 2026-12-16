#!/usr/bin/env python3
"""Virtus Agent Studio & Per-Company Governance Engine: Custom SKILL.md, Custom AI Agents, and Multi-Tenant Policy Profiles."""
import json
from datetime import datetime, timedelta, timezone

from reports_engine import md_to_html, now_wib_str

WIB_TZ = timezone(timedelta(hours=7))

ALL_FRAMEWORKS = [
    "ISO/IEC 27001:2022",
    "NIST CSF 2.0",
    "UU PDP 27/2022 & BSSN",
    "OJK POJK 11/2022",
    "PCI-DSS 4.0",
    "SOC 2 Type II",
    "HIPAA",
]

SKILL_TEMPLATES = {
    "triage": """# Alert Triage Playbook

## Scope
Evaluate incoming NDR, EDR, and Syslog alerts for true malicious intent vs false positive.

## Procedure
1. Cite exact alert IDs, timestamps in **WIB (UTC+7)**, source/destination IPs, MACs, and executed commands.
2. Pull live endpoint & threat-intel context before recommending containment.
3. Map confirmed behaviors to **MITRE ATT&CK** tactics and techniques.
4. Provide prioritized containment steps respecting Protected Assets and HITL approval rules.
""",
    "edr_hunt": """# EDR Process & Behavioral IOA Hunt SOP

## Objective
Investigate suspicious command lines (PowerShell, LOLBins, Sysmon, Linux auditd execve) and Behavioral IOAs.

## Steps
1. Inspect parent-child process lineage (`proc_parent -> proc_name`) and user context (`proc_user`).
2. Decode obfuscated arguments or base64 payloads without executing untrusted binaries.
3. Correlate host activity with ExtraHop NDR detections in the same WIB time window.
4. Recommend host isolation via HITL Approval Gate if credential dumping, ransomware prep, or C2 persists.
""",
    "ransomware_ir": """# Ransomware Containment & Recovery SOP

## Trigger Conditions
IOA-003 (Volume Shadow Copy deletion), mass encryption activity, LSASS credential dumping, or lateral movement bursts.

## Actions
1. Immediately request **Host Isolation** (Tier 2 HITL Approval) for affected endpoints.
2. Block C2 / exfiltration IPs at firewall connectors after human approval.
3. Preserve forensic timeline in **WIB** and escalate to a Virtus Incident Case for UU PDP 3x24h SLA tracking.
""",
    "compliance_audit": """# Enterprise Compliance & Audit Verification SOP

## Objective
Assess telemetry completeness, SHA-256 audit ledger integrity, SLA adherence, and regulatory control posture.

## Reporting Rules
1. Tailor recommendations to the active tenant's enabled regulatory frameworks (ISO 27001, OJK, PCI-DSS, UU PDP/BSSN, HIPAA, SOC 2).
2. Highlight every `WARN` or `GAP` control with concrete remediation owners and deadlines.
3. Present executive summaries in clear, scannable HTML-ready Markdown.
""",
}

DEFAULT_AGENTS = [
    {
        "id": "agent-triage-l1",
        "name": "Tier-1 Alert Triage Agent",
        "description": "Fast first-pass triage combining ClickHouse alerts with Pull Seam NDR/EDR/TI context.",
        "model_slot": "triage",
        "model_override": "",
        "system_prompt": "You are a Tier-1 SOC Triage Agent. Quickly separate false positives from real threats and cite exact WIB timestamps and IPs.",
        "skills": ["extrahop-triage"],
        "tools": ["search_alerts", "pull_seam_context"],
        "tenant_id": "*",
        "trigger_mode": "manual_and_alert",
        "enabled": True,
    },
    {
        "id": "agent-edr-hunter",
        "name": "EDR & IOA Command Hunter",
        "description": "Hunts executed endpoint commands, PowerShell/Sysmon/auditd telemetry, and Behavioral IOAs.",
        "model_slot": "investigation",
        "model_override": "",
        "system_prompt": "You are an Elite CrowdStrike-style EDR Threat Hunter. Analyze executed command lines, parent processes, and Behavioral IOAs chronologically in WIB.",
        "skills": ["lateral-movement-hunt"],
        "tools": ["list_edr_agents", "search_process_commands", "scan_behavioral_ioas"],
        "tenant_id": "*",
        "trigger_mode": "manual",
        "enabled": True,
    },
    {
        "id": "agent-incident-story",
        "name": "Correlation Story & RBA Analyst",
        "description": "Reconstructs multi-stage cross-source kill chains using Retrospection, RBA scores, and IOC sweeps.",
        "model_slot": "investigation",
        "model_override": "",
        "system_prompt": "You are a Tier-3 Incident Reconstruction Analyst. Correlate NDR and Endpoint stories into root-cause narratives and containment playbooks.",
        "skills": ["extrahop-triage"],
        "tools": ["run_retrospection", "get_entity_risk_scores", "run_ioc_sweep"],
        "tenant_id": "*",
        "trigger_mode": "manual_and_scheduled",
        "enabled": True,
    },
    {
        "id": "agent-exec-brief",
        "name": "Executive & Compliance Advisor",
        "description": "Synthesizes board-level security posture, MITRE coverage, SLA KPIs, and regulatory compliance.",
        "model_slot": "triage",
        "model_override": "",
        "system_prompt": "You are Virtus CISO Advisor. Write crisp executive briefings citing real compliance scores, open cases, and MITRE coverage.",
        "skills": ["executive-briefing"],
        "tools": ["get_compliance_posture", "get_mitre_matrix", "list_cases"],
        "tenant_id": "*",
        "trigger_mode": "manual",
        "enabled": True,
    },
]

INDUSTRY_PRESETS = {
    "fsi_banking": {
        "label": "Banking & FSI (OJK POJK 11 + PCI-DSS + ISO 27001 + UU PDP)",
        "policy": {
            "phase_mode": "phase2_pilot",
            "safe_stop": False,
            "response_execution_mode": "dry_run",
            "max_containment_per_hour": 2,
            "tier2_approval_ttl_minutes": 15,
            "auto_approve_tier1": False,
            "require_dual_approval_tier2": True,
            "sla_critical_minutes": 15,
            "sla_high_minutes": 30,
            "daily_budget_usd": 10.0,
            "daily_token_limit": 800000,
            "data_residency": "local_only",
        },
        "governance": {
            "industry_preset": "fsi_banking",
            "enabled_frameworks": ["OJK POJK 11/2022", "PCI-DSS 4.0", "ISO/IEC 27001:2022", "UU PDP 27/2022 & BSSN"],
            "custom_controls": [
                {"id": "OJK-POJK11-01", "framework": "OJK POJK 11/2022", "title": "Incident Notification & Critical SLA <= 15m", "check_type": "mtta_under_sla"},
                {"id": "PCI-REQ-10", "framework": "PCI-DSS 4.0", "title": "Tamper-Evident Audit Logs & CDE Sensor Visibility", "check_type": "audit_valid"},
            ],
        },
    },
    "government_bssn": {
        "label": "Government & Critical Infra (BSSN / UU PDP + ISO 27001 + NIST CSF)",
        "policy": {
            "phase_mode": "phase2_pilot",
            "safe_stop": False,
            "response_execution_mode": "dry_run",
            "max_containment_per_hour": 3,
            "tier2_approval_ttl_minutes": 30,
            "auto_approve_tier1": False,
            "require_dual_approval_tier2": True,
            "sla_critical_minutes": 30,
            "sla_high_minutes": 60,
            "daily_budget_usd": 5.0,
            "daily_token_limit": 500000,
            "data_residency": "local_only",
        },
        "governance": {
            "industry_preset": "government_bssn",
            "enabled_frameworks": ["UU PDP 27/2022 & BSSN", "ISO/IEC 27001:2022", "NIST CSF 2.0"],
            "custom_controls": [
                {"id": "BSSN-CSIRT-01", "framework": "UU PDP 27/2022 & BSSN", "title": "WIB Forensic Telemetry & Behavioral IOA Active", "check_type": "ioa_enabled"},
            ],
        },
    },
    "healthcare": {
        "label": "Healthcare & Hospital (UU PDP + HIPAA + ISO 27001)",
        "policy": {
            "phase_mode": "phase2_pilot",
            "safe_stop": False,
            "response_execution_mode": "dry_run",
            "max_containment_per_hour": 3,
            "tier2_approval_ttl_minutes": 30,
            "auto_approve_tier1": False,
            "require_dual_approval_tier2": False,
            "sla_critical_minutes": 30,
            "sla_high_minutes": 60,
            "daily_budget_usd": 5.0,
            "daily_token_limit": 500000,
            "data_residency": "local_only",
        },
        "governance": {
            "industry_preset": "healthcare",
            "enabled_frameworks": ["UU PDP 27/2022 & BSSN", "HIPAA", "ISO/IEC 27001:2022"],
            "custom_controls": [
                {"id": "HIPAA-164.312", "framework": "HIPAA", "title": "ePHI Endpoint Audit & Ransomware IOA Protection", "check_type": "ioa_enabled"},
            ],
        },
    },
    "enterprise_saas": {
        "label": "Enterprise / SaaS Tech (NIST CSF 2.0 + SOC 2 Type II + ISO 27001)",
        "policy": {
            "phase_mode": "phase3_production",
            "safe_stop": False,
            "response_execution_mode": "dry_run",
            "max_containment_per_hour": 5,
            "tier2_approval_ttl_minutes": 30,
            "auto_approve_tier1": True,
            "require_dual_approval_tier2": False,
            "sla_critical_minutes": 60,
            "sla_high_minutes": 120,
            "daily_budget_usd": 8.0,
            "daily_token_limit": 750000,
            "data_residency": "cloud_allowed",
        },
        "governance": {
            "industry_preset": "enterprise_saas",
            "enabled_frameworks": ["NIST CSF 2.0", "SOC 2 Type II", "ISO/IEC 27001:2022"],
            "custom_controls": [
                {"id": "SOC2-CC7.2", "framework": "SOC 2 Type II", "title": "Continuous Anomaly & IOC Monitoring", "check_type": "min_sensors"},
            ],
        },
    },
}


def resolve_tenant_governance(tenant_id, cfg):
    """Merge per-company policy & governance overrides onto global defaults."""
    tid = str(tenant_id or "virtus-hq").strip() or "virtus-hq"
    tenants = cfg.get("tenants") or [{"id": "virtus-hq", "name": "Virtus HQ (Default)", "cidrs": ["10.100.0.0/16"], "sla_minutes": 60}]
    ten_obj = next((t for t in tenants if t.get("id") == tid), tenants[0])

    g_pol = cfg.get("policy") or {}
    g_fin = cfg.get("finops") or {}
    override = (cfg.get("tenant_policies") or {}).get(tid) or {}
    ov_pol = override.get("policy") or {}
    ov_gov = override.get("governance") or {}

    base_prot = list(g_pol.get("protected_assets") or [])
    ov_prot = ov_pol.get("protected_assets")
    eff_prot = sorted(set(base_prot + list(ov_prot))) if isinstance(ov_prot, list) and ov_prot else base_prot

    policy = {
        "phase_mode": ov_pol.get("phase_mode") or g_pol.get("phase_mode", "phase2_pilot"),
        "safe_stop": bool(ov_pol["safe_stop"]) if "safe_stop" in ov_pol else bool(g_pol.get("safe_stop", False)),
        "response_execution_mode": ov_pol.get("response_execution_mode") or g_pol.get("response_execution_mode", "dry_run"),
        "protected_assets": eff_prot,
        "max_containment_per_hour": int(ov_pol.get("max_containment_per_hour") or g_pol.get("max_containment_per_hour") or 3),
        "tier2_approval_ttl_minutes": int(ov_pol.get("tier2_approval_ttl_minutes") or g_pol.get("tier2_approval_ttl_minutes") or 30),
        "auto_approve_tier1": bool(ov_pol["auto_approve_tier1"]) if "auto_approve_tier1" in ov_pol else bool(g_pol.get("auto_approve_tier1_in_phase3", False)),
        "require_dual_approval_tier2": bool(ov_pol.get("require_dual_approval_tier2", False)),
        "sla_critical_minutes": int(ov_pol.get("sla_critical_minutes") or ten_obj.get("sla_minutes") or 60),
        "sla_high_minutes": int(ov_pol.get("sla_high_minutes") or max(60, int(ten_obj.get("sla_minutes") or 60) * 2)),
        "daily_budget_usd": float(ov_pol.get("daily_budget_usd") or g_fin.get("daily_budget_usd") or 5.0),
        "daily_token_limit": int(ov_pol.get("daily_token_limit") or g_fin.get("daily_token_limit") or 500000),
        "data_residency": ov_pol.get("data_residency") or "cloud_allowed",
    }

    default_fws = ["ISO/IEC 27001:2022", "NIST CSF 2.0", "UU PDP 27/2022 & BSSN"]
    enabled_fws = list(ov_gov.get("enabled_frameworks") or default_fws)
    custom_ctrls = list(ov_gov.get("custom_controls") or [])

    governance = {
        "industry_preset": ov_gov.get("industry_preset") or "custom",
        "enabled_frameworks": enabled_fws,
        "custom_controls": custom_ctrls,
        "available_frameworks": ALL_FRAMEWORKS,
    }
    return {
        "tenant_id": tid,
        "tenant_name": ten_obj.get("name", tid),
        "policy": policy,
        "governance": governance,
        "has_custom_override": tid in (cfg.get("tenant_policies") or {}),
    }


def evaluate_tenant_compliance(ch_query, mitre_data, audit_info, cfg, tenant_id="virtus-hq"):
    """Evaluate dynamic per-company compliance frameworks + custom company controls."""
    profile = resolve_tenant_governance(tenant_id, cfg)
    pol = profile["policy"]
    gov = profile["governance"]
    enabled_fws = gov["enabled_frameworks"]

    try:
        a_stats = (ch_query("SELECT count() AS total, uniqExact(source_ip) AS sensors FROM virtus_siem.alerts").get("data") or [{}])[0]
    except Exception:
        a_stats = {"total": 0, "sensors": 0}
    try:
        case_rows = ch_query("SELECT status, sla_minutes FROM virtus_siem.cases FINAL").get("data") or []
    except Exception:
        case_rows = []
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
    case_cnt = len(case_rows)
    mitre_sum = (mitre_data or {}).get("summary") or {}
    active_tactics = int(mitre_sum.get("active_tactics") or 0)
    audit_valid = bool((audit_info or {}).get("valid", False))
    audit_checked = int((audit_info or {}).get("checked") or 0)
    ioa_cnt = len([r for r in (cfg.get("ioa_rules") or []) if r.get("enabled", True)])
    has_ti_ext = any((cfg.get("threat_intel") or {}).get(k) for k in ("virustotal_api_key", "abuseipdb_api_key", "otx_api_key"))

    catalog = [
        ("ISO/IEC 27001:2022", "A.8.15 Logging", "Centralized Event Logging & Audit Integrity", "PASS" if (total_alerts > 0 and audit_valid) else "WARN", f"{total_alerts} alerts; SHA-256 ledger valid={audit_valid} ({audit_checked} entries)"),
        ("ISO/IEC 27001:2022", "A.8.16 Monitoring", "Continuous NDR & Endpoint Telemetry", "PASS" if sensors >= 2 else "WARN", f"{sensors} active sensor IPs reporting"),
        ("ISO/IEC 27001:2022", "A.5.7 Threat Intel", "Threat Intelligence & Retroactive IOC Sweep", "PASS" if (ioc_cnt > 0 or has_ti_ext) else "WARN", f"{ioc_cnt} watchlist IOCs; TI feeds={'active' if has_ti_ext else 'on-demand cache'}"),
        ("ISO/IEC 27001:2022", "A.5.24/26 Response", "Incident Correlation & Case SLA", "PASS" if (corr_cnt > 0 and case_cnt > 0) else "WARN", f"{corr_cnt} correlated stories; {case_cnt} cases (Crit SLA {pol['sla_critical_minutes']}m)"),
        ("NIST CSF 2.0", "DE.CM Monitoring", "NDR, Endpoint Command Capture & IOA Visibility", "PASS" if (total_alerts > 0 and active_tactics >= 3) else "WARN", f"{active_tactics}/14 MITRE tactics covered; {ioa_cnt} active IOAs"),
        ("NIST CSF 2.0", "DE.AE Analysis", "Multi-Source Event Correlation & Retrospection", "PASS" if corr_cnt > 0 else "WARN", f"{corr_cnt} cross-source / kill-chain incident stories"),
        ("NIST CSF 2.0", "RS.MI Mitigation", "HITL Containment Gate & Policy Guardrails", "PASS" if not pol["auto_approve_tier1"] or pol["phase_mode"] in ("phase2_pilot", "phase3_production") else "WARN", f"Mode={pol['phase_mode']}; Protected={len(pol['protected_assets'])}; DualT2={pol['require_dual_approval_tier2']}"),
        ("UU PDP 27/2022 & BSSN", "Pasal 35 Keamanan Data", "Deteksi Akses Ilegal, IOA & Pelindungan Endpoint", "PASS" if (sensors >= 2 and ioa_cnt > 0) else "WARN", f"{sensors} sensor aktif; {ioa_cnt} rule Behavioral IOA"),
        ("UU PDP 27/2022 & BSSN", "Pasal 46 Notifikasi 3x24j", "Pelacakan SLA Kasus & Eskalasi Manajemen", "PASS" if (case_cnt > 0 or cfg.get("automation", {}).get("auto_retrospect_enabled")) else "WARN", f"Target SLA kritis {pol['sla_critical_minutes']}m; {case_cnt} case"),
        ("UU PDP 27/2022 & BSSN", "Perban BSSN Log Audit", "Tamper-Evident Time-Stamped WIB Forensic Trail", "PASS" if audit_valid else "GAP", f"Hash chain valid={audit_valid}; Zona waktu WIB (UTC+7)"),
        ("OJK POJK 11/2022", "POJK-11 Tata Kelola Siber", "Manajemen Risiko Siber & Dual Approval Containment", "PASS" if pol["require_dual_approval_tier2"] else "WARN", f"Dual Tier-2 Approval={'ON' if pol['require_dual_approval_tier2'] else 'OFF'}; Max/Hr={pol['max_containment_per_hour']}"),
        ("OJK POJK 11/2022", "POJK-11 Pelaporan Insiden", "Pemantauan Real-Time & SLA Eskalasi Kritis", "PASS" if pol["sla_critical_minutes"] <= 30 and corr_cnt > 0 else "WARN", f"SLA Kritis={pol['sla_critical_minutes']}m; Residensi Data={pol['data_residency']}"),
        ("PCI-DSS 4.0", "PCI Req 10 Log & Audit", "Immutable Forensic Audit Logs & Clock Sync (WIB)", "PASS" if audit_valid and total_alerts > 0 else "GAP", f"Audit chain={audit_valid}; {total_alerts} immutable log events"),
        ("PCI-DSS 4.0", "PCI Req 11.5 Detection", "Intrusion & Behavioral IOA Detection on Assets", "PASS" if ioa_cnt >= 5 and sensors >= 2 else "WARN", f"{ioa_cnt} Behavioral IOAs & ExtraHop NDR active"),
        ("SOC 2 Type II", "CC7.2 System Monitoring", "Continuous Security Event & Command Monitoring", "PASS" if total_alerts > 0 and ioa_cnt > 0 else "WARN", f"{total_alerts} monitored events; FinOps cap ${pol['daily_budget_usd']}/day"),
        ("SOC 2 Type II", "CC7.4 Incident Response", "Human-in-the-Loop Incident Handling & Cases", "PASS" if case_cnt > 0 or corr_cnt > 0 else "WARN", f"{case_cnt} managed cases; Protected assets={len(pol['protected_assets'])}"),
        ("HIPAA", "164.312(b) Audit Controls", "ePHI Access & Process Execution Audit Trail", "PASS" if audit_valid and ioa_cnt > 0 else "WARN", f"Audit ledger valid={audit_valid}; Residency={pol['data_residency']}"),
        ("HIPAA", "164.308(a)(6) Security Incidents", "Ransomware Shadow-Copy IOA & Response Workflow", "PASS" if ioa_cnt >= 5 else "WARN", "IOA-003 Ransomware Inhibit & HITL Containment Gate active"),
    ]

    controls = [
        {"framework": fw, "control_id": cid, "title": title, "status": st, "evidence": ev}
        for fw, cid, title, st, ev in catalog
        if fw in enabled_fws
    ]

    check_evals = {
        "audit_valid": ("PASS" if audit_valid else "GAP", f"SHA-256 ledger valid={audit_valid} ({audit_checked} rows)"),
        "min_sensors": ("PASS" if sensors >= 2 else "WARN", f"{sensors} active telemetry sensors"),
        "ioa_enabled": ("PASS" if ioa_cnt >= 5 else "WARN", f"{ioa_cnt} active Behavioral IOA rules"),
        "ioc_active": ("PASS" if ioc_cnt > 0 else "WARN", f"{ioc_cnt} tracked IOC indicators"),
        "hitl_enforced": ("PASS" if not pol["auto_approve_tier1"] else "WARN", f"HITL enforced; Protected assets={len(pol['protected_assets'])}"),
        "mtta_under_sla": ("PASS" if pol["sla_critical_minutes"] <= 60 else "WARN", f"Target Critical SLA={pol['sla_critical_minutes']}m"),
        "manual_pass": ("PASS", "Attested PASS by company governance administrator"),
        "manual_warn": ("WARN", "Marked for remediation review by company admin"),
    }

    for cc in gov["custom_controls"]:
        ctype = cc.get("check_type") or "manual_pass"
        st, ev = check_evals.get(ctype, ("PASS", "Custom governance control active"))
        fw = cc.get("framework") or (enabled_fws[0] if enabled_fws else "Custom Policy")
        controls.append(
            {
                "framework": fw,
                "control_id": cc.get("id") or "CUSTOM-CTRL",
                "title": cc.get("title") or "Custom Company Governance Control",
                "status": st,
                "evidence": ev,
                "custom": True,
            }
        )

    summary = {}
    for fw in sorted({c["framework"] for c in controls}):
        fc = [c for c in controls if c["framework"] == fw]
        passed = sum(1 for c in fc if c["status"] == "PASS")
        warned = sum(1 for c in fc if c["status"] == "WARN")
        score = round(((passed + 0.5 * warned) / max(1, len(fc))) * 100, 1)
        summary[fw] = {"total": len(fc), "pass": passed, "warn": warned, "gap": len(fc) - passed - warned, "score_pct": score}

    return {
        "tenant_id": profile["tenant_id"],
        "tenant_name": profile["tenant_name"],
        "industry_preset": gov["industry_preset"],
        "policy_summary": pol,
        "generated_wib": now_wib_str(),
        "frameworks": summary,
        "controls": controls,
    }


def run_custom_agent(agent_def, prompt, tenant_id, cfg, tool_map, read_skill_fn, call_llm_fn, actor="admin"):
    """Execute a custom AI Agent using its bound SKILL.md playbooks, read-only tools, and company policy."""
    profile = resolve_tenant_governance(tenant_id, cfg)
    pol = profile["policy"]
    gov = profile["governance"]

    tool_outputs = {}
    tools_used = []
    for tname in (agent_def.get("tools") or [])[:5]:
        fn = tool_map.get(tname)
        if fn:
            try:
                res = fn(tenant_id)
                raw_s = json.dumps(res, ensure_ascii=False)
                tool_outputs[tname] = res if len(raw_s) <= 2200 else {"truncated_preview": raw_s[:2200]}
            except Exception as e:
                tool_outputs[tname] = {"error": str(e)}
            tools_used.append(tname)

    skill_blocks = []
    skills_loaded = []
    for sname in (agent_def.get("skills") or [])[:4]:
        txt = read_skill_fn(sname)
        if txt:
            skill_blocks.append(f"### SKILL: {sname}\n{txt[:1800]}")
            skills_loaded.append(sname)

    ai_cfg = cfg.get("ai") or {}
    if not ai_cfg.get("enabled"):
        summary_lines = [
            f"## {agent_def['name']} — Execution Report ({profile['tenant_name']})",
            f"- **Tenant Policy:** Phase `{pol['phase_mode']}` · Residency `{pol['data_residency']}` · Critical SLA `{pol['sla_critical_minutes']}m`",
            f"- **Bound Skills:** {', '.join(skills_loaded) or 'None'} | **Tools Queried:** {', '.join(tools_used) or 'None'}",
            "",
            "### Live Telemetry & Tool Context Snapshot (WIB)",
        ]
        for tk, tv in tool_outputs.items():
            summary_lines.append(f"- **`{tk}`**: `{json.dumps(tv, ensure_ascii=False)[:350]}`")
        summary_lines.append("\n*(Enable AI Advisor in Settings for full LLM synthesis using these bound skills & tools.)*")
        reply = "\n".join(summary_lines)
        return {
            "ok": True,
            "ai_generated": False,
            "agent_id": agent_def["id"],
            "agent_name": agent_def["name"],
            "tenant_id": profile["tenant_id"],
            "tools_used": tools_used,
            "skills_loaded": skills_loaded,
            "reply": reply,
            "reply_html": md_to_html(reply),
        }

    lang_note = (
        "Respond in Indonesian (Bahasa Indonesia). Cite exact timestamps in WIB (Asia/Jakarta, UTC+7)."
        if ai_cfg.get("language", "id") == "id"
        else "Respond in English. Cite exact timestamps in WIB (Asia/Jakarta, UTC+7)."
    )
    sys_msg = (
        f"Agent Role: {agent_def['name']}\n"
        f"{agent_def.get('system_prompt', '')}\n\n"
        f"Active Company / Tenant Governance ({profile['tenant_name']}):\n"
        f"- Enabled Compliance Frameworks: {', '.join(gov['enabled_frameworks'])}\n"
        f"- Containment Mode: {pol['phase_mode']} | Dual Tier-2 Approval: {pol['require_dual_approval_tier2']} | Protected Assets: {', '.join(pol['protected_assets'])}\n"
        f"- Critical SLA: {pol['sla_critical_minutes']}m\n\n"
        + "\n\n".join(skill_blocks)
        + "\n\n"
        + lang_note
    )
    user_content = (
        f"Task: {prompt}\n\n"
        f"Live Tool Context:\n{json.dumps(tool_outputs, ensure_ascii=False)[:5500]}"
    )

    slot = agent_def.get("model_slot") or "investigation"
    if slot not in ("triage", "investigation", "local_private"):
        slot = "investigation"
    has_sensitive = pol.get("data_residency") == "local_only" or slot == "local_private"

    reply, latency_ms, model_used, usage = call_llm_fn(
        "triage" if slot == "local_private" else slot,
        agent_def["id"],
        [{"role": "system", "content": sys_msg}, {"role": "user", "content": user_content}],
        cfg,
        json_mode=False,
        has_sensitive=has_sensitive,
        actor=actor,
    )
    return {
        "ok": True,
        "ai_generated": True,
        "agent_id": agent_def["id"],
        "agent_name": agent_def["name"],
        "tenant_id": profile["tenant_id"],
        "tools_used": tools_used,
        "skills_loaded": skills_loaded,
        "reply": reply,
        "reply_html": md_to_html(reply),
        "model": model_used,
        "latency_ms": latency_ms,
        "usage": usage,
    }
