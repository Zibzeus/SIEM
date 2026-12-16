#!/usr/bin/env python3
"""Rastro Agent Studio & Per-Company Governance Engine: Custom SKILL.md, Custom AI Agents, and Multi-Tenant Policy Profiles."""
import json
from datetime import datetime, timedelta, timezone

from rag_web_engine import (
    call_remote_mcp_tool,
    resolve_allowed_tools_for_scopes,
    should_trigger_web_fallback,
)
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
3. Preserve forensic timeline in **WIB** and escalate to a Rastro Incident Case for UU PDP 3x24h SLA tracking.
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

DEFAULT_POLICY_RULES = [
    {"id": "PG-01", "action_type": "search_alerts", "tier": 0, "decision": "AUTO_ALLOW", "allowed_agent_tiers": ["L1", "L2", "L3", "MANAGER"], "allowed_roles": ["*"], "description": "Read-only SIEM & NDR telemetry search", "enabled": True},
    {"id": "PG-02", "action_type": "pull_seam_context", "tier": 0, "decision": "AUTO_ALLOW", "allowed_agent_tiers": ["L1", "L2", "L3", "MANAGER"], "allowed_roles": ["*"], "description": "Pull read-only context from NDR/EDR/ITDR seams", "enabled": True},
    {"id": "PG-03", "action_type": "search_rag_docs", "tier": 0, "decision": "AUTO_ALLOW", "allowed_agent_tiers": ["L1", "L2", "L3", "MANAGER"], "allowed_roles": ["*"], "description": "Retrieve indexed RAG SOPs, runbooks & advisories", "enabled": True},
    {"id": "PG-04", "action_type": "web_search_intel", "tier": 0, "decision": "AUTO_ALLOW", "allowed_agent_tiers": ["L2", "L3", "MANAGER"], "allowed_roles": ["*"], "description": "Live public Internet advisory & CVE fallback lookup", "enabled": True},
    {"id": "PG-05", "action_type": "open_case", "tier": 1, "decision": "REQUIRE_HITL", "allowed_agent_tiers": ["L1", "L2", "L3", "MANAGER"], "allowed_roles": ["containment_approver", "escalation_investigator"], "description": "Open new security investigation case", "enabled": True},
    {"id": "PG-06", "action_type": "annotate_case", "tier": 1, "decision": "AUTO_ALLOW", "allowed_agent_tiers": ["L2", "L3", "MANAGER"], "allowed_roles": ["*"], "description": "Append structured evidence note to investigation", "enabled": True},
    {"id": "PG-07", "action_type": "send_notification", "tier": 1, "decision": "AUTO_ALLOW", "allowed_agent_tiers": ["L2", "L3", "MANAGER"], "allowed_roles": ["*"], "description": "Dispatch analyst alert to Telegram/Slack/Teams", "enabled": True},
    {"id": "PG-08", "action_type": "block_ip", "tier": 2, "decision": "REQUIRE_HITL", "allowed_agent_tiers": ["L2", "L3", "MANAGER"], "allowed_roles": ["containment_approver"], "description": "Firewall / NGFW IP block containment", "enabled": True},
    {"id": "PG-09", "action_type": "isolate_host", "tier": 2, "decision": "REQUIRE_DUAL_HITL", "allowed_agent_tiers": ["L3", "MANAGER"], "allowed_roles": ["containment_approver"], "description": "EDR network host isolation (critical blast radius)", "enabled": True},
    {"id": "PG-10", "action_type": "rtr_write_command", "tier": 2, "decision": "REQUIRE_HITL", "allowed_agent_tiers": ["L2", "L3", "MANAGER"], "allowed_roles": ["containment_approver"], "description": "RTR remote live shell state-changing command", "enabled": True},
    {"id": "PG-11", "action_type": "kill_process", "tier": 2, "decision": "REQUIRE_HITL", "allowed_agent_tiers": ["L2", "L3", "MANAGER"], "allowed_roles": ["containment_approver"], "description": "Terminate active process via EDR sensor", "enabled": True},
    {"id": "PG-12", "action_type": "revoke_identity_session", "tier": 2, "decision": "REQUIRE_HITL", "allowed_agent_tiers": ["L2", "L3", "MANAGER"], "allowed_roles": ["containment_approver"], "description": "Revoke compromised Entra ID / IdP user sessions", "enabled": True},
]

DEFAULT_AGENTS = [
    {
        "id": "agent-triage-l1",
        "name": "L1 Alert Triage Agent",
        "description": "Fast, low-cost L1 first-pass triage across SIEM & NDR telemetry.",
        "agent_tier": "L1",
        "model_slot": "triage",
        "model_override": "",
        "base_url_override": "",
        "allowed_mcp_servers": ["siem", "ndr"],
        "allow_rag": True,
        "allow_web_search": False,
        "system_prompt": "You are a Tier-1 SOC Triage Agent. Quickly separate false positives from real threats and cite exact WIB timestamps and IPs.",
        "skills": ["extrahop-triage"],
        "tools": ["search_alerts", "pull_seam_context"],
        "tenant_id": "*",
        "trigger_mode": "manual_and_alert",
        "enabled": True,
    },
    {
        "id": "agent-net-extrahop",
        "name": "Network Engineer (ExtraHop NDR Only)",
        "description": "Scoped strictly to ExtraHop Reveal(x) NDR MCP tools for L2/Network traffic analysis.",
        "agent_tier": "L2",
        "model_slot": "triage",
        "model_override": "",
        "base_url_override": "",
        "allowed_mcp_servers": ["ndr"],
        "allow_rag": True,
        "allow_web_search": True,
        "system_prompt": "You are a Network Security Engineer. Analyze ExtraHop Reveal(x) NDR detections, east-west lateral flows, DNS/TLS beacons, and network evidence chronologically in WIB.",
        "skills": ["extrahop-triage"],
        "tools": ["list_extrahop_detections", "get_host_timeline", "pull_seam_context"],
        "tenant_id": "*",
        "trigger_mode": "manual",
        "enabled": True,
    },
    {
        "id": "agent-edr-hunter",
        "name": "L2 EDR & Kernel Specialist",
        "description": "Scoped to EDR MCP tools: sensor fleet, executed commands, kernel syscalls, and Behavioral IOAs.",
        "agent_tier": "L2",
        "model_slot": "investigation",
        "model_override": "",
        "base_url_override": "",
        "allowed_mcp_servers": ["edr"],
        "allow_rag": True,
        "allow_web_search": True,
        "system_prompt": "You are a Tier-2 EDR & Kernel Threat Hunter. Analyze executed command lines, parent processes, and Behavioral IOAs chronologically in WIB.",
        "skills": ["lateral-movement-hunt"],
        "tools": ["list_edr_agents", "search_process_commands", "scan_behavioral_ioas"],
        "tenant_id": "*",
        "trigger_mode": "manual",
        "enabled": True,
    },
    {
        "id": "agent-itdr-identity",
        "name": "L2 ITDR & Cloud Identity Specialist",
        "description": "Scoped to ITDR MCP tools: Entra/Google Workspace identity risk, entity RBA, and threat intel.",
        "agent_tier": "L2",
        "model_slot": "investigation",
        "model_override": "",
        "base_url_override": "",
        "allowed_mcp_servers": ["itdr"],
        "allow_rag": True,
        "allow_web_search": True,
        "system_prompt": "You are a Tier-2 Identity & Cloud Threat Analyst (ITDR). Investigate risky sign-ins, privilege escalation, and entity risk scores in WIB.",
        "skills": ["extrahop-triage"],
        "tools": ["list_cloud_k8s_alerts", "get_entity_risk_scores", "lookup_threat_intel"],
        "tenant_id": "*",
        "trigger_mode": "manual",
        "enabled": True,
    },
    {
        "id": "agent-l3-hunter",
        "name": "L3 Threat Hunter & Story Reconstruction",
        "description": "Frontier reasoning across all 5 MCP domains, Retrospection kill-chains, Exposure/PQC & Web Intel.",
        "agent_tier": "L3",
        "model_slot": "frontier",
        "model_override": "",
        "base_url_override": "",
        "allowed_mcp_servers": ["siem", "ndr", "edr", "itdr", "exposure"],
        "allow_rag": True,
        "allow_web_search": True,
        "system_prompt": "You are a Tier-3 Threat Hunter. Reconstruct cross-source kill chains from SIEM, NDR, EDR, ITDR, Exposure, RAG docs, and latest CVEs into actionable containment plans.",
        "skills": ["extrahop-triage", "lateral-movement-hunt"],
        "tools": ["run_retrospection", "get_entity_risk_scores", "run_ioc_sweep", "list_exposure_findings", "get_pqc_audit_summary"],
        "tenant_id": "*",
        "trigger_mode": "manual_and_scheduled",
        "enabled": True,
    },
    {
        "id": "agent-soc-manager",
        "name": "SOC Manager Orchestrator",
        "description": "Frontier model supervising L1-L3 verdicts, compliance posture, Policy Gate checks, and executive synthesis.",
        "agent_tier": "MANAGER",
        "model_slot": "frontier",
        "model_override": "",
        "base_url_override": "",
        "allowed_mcp_servers": ["siem", "ndr", "edr", "itdr", "exposure"],
        "allow_rag": True,
        "allow_web_search": True,
        "system_prompt": "You are the SOC Manager AI Orchestrator. Synthesize L1 triage, L2 NDR/EDR/ITDR specialist findings, internal RAG SOPs, and live CVE advisories into prioritized HITL decisions.",
        "skills": ["executive-briefing"],
        "tools": ["get_compliance_posture", "get_mitre_matrix", "list_cases", "get_unified_platform_report"],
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
    tid = str(tenant_id or "rastro-hq").strip() or "rastro-hq"
    tenants = cfg.get("tenants") or [{"id": "rastro-hq", "name": "Rastro HQ (Default)", "cidrs": ["10.100.0.0/16"], "sla_minutes": 60}]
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


def evaluate_tenant_compliance(ch_query, mitre_data, audit_info, cfg, tenant_id="rastro-hq"):
    """Evaluate dynamic per-company compliance frameworks + custom company controls."""
    profile = resolve_tenant_governance(tenant_id, cfg)
    pol = profile["policy"]
    gov = profile["governance"]
    enabled_fws = gov["enabled_frameworks"]

    try:
        a_stats = (ch_query("SELECT count() AS total, uniqExact(source_ip) AS sensors FROM rastrosoc.alerts").get("data") or [{}])[0]
    except Exception:
        a_stats = {"total": 0, "sensors": 0}
    try:
        case_rows = ch_query("SELECT status, sla_minutes FROM rastrosoc.cases FINAL").get("data") or []
    except Exception:
        case_rows = []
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


def run_custom_agent(
    agent_def,
    prompt,
    tenant_id,
    cfg,
    tool_map,
    read_skill_fn,
    call_llm_fn,
    actor="admin",
    search_rag_fn=None,
    web_search_fn=None,
    web_mode="auto",
):
    """Execute a custom AI Agent using its scoped MCP servers, tools, RAG docs, web fallback, and SKILL.md playbooks."""
    profile = resolve_tenant_governance(tenant_id, cfg)
    pol = profile["policy"]
    gov = profile["governance"]

    mcp_scopes = [str(x).strip().lower() for x in (agent_def.get("allowed_mcp_servers") or []) if str(x).strip()]
    if not mcp_scopes:
        mcp_scopes = ["siem", "ndr", "edr", "itdr", "exposure"]

    scoped_tools = resolve_allowed_tools_for_scopes(mcp_scopes, agent_def.get("tools") or [])
    tool_outputs = {}
    tools_used = []
    for tname in scoped_tools[:6]:
        fn = tool_map.get(tname)
        if fn:
            try:
                res = fn(tenant_id)
                raw_s = json.dumps(res, ensure_ascii=False)
                tool_outputs[tname] = res if len(raw_s) <= 2000 else {"truncated_preview": raw_s[:2000]}
            except Exception as e:
                tool_outputs[tname] = {"error": str(e)}
            tools_used.append(tname)

    # Also invoke any external remote MCP server explicitly listed in allowed_mcp_servers
    remote_servers = [s for s in (cfg.get("mcp_servers") or []) if s.get("enabled", True) and s.get("id") in mcp_scopes]
    for srv in remote_servers[:3]:
        first_tool = (srv.get("cached_tools") or [{}])[0].get("name")
        if first_tool:
            r_out = call_remote_mcp_tool(srv, first_tool, {"query": prompt[:180]})
            tool_outputs[f"mcp:{srv['id']}:{first_tool}"] = r_out
            tools_used.append(f"{srv['id']}/{first_tool}")

    # RAG Document Knowledge Base lookup
    rag_hits = []
    rag_res = {"hits": [], "best_score": 0.0}
    if agent_def.get("allow_rag", True) and search_rag_fn:
        try:
            rag_res = search_rag_fn(prompt, tenant_id=tenant_id, domain_tags=mcp_scopes, top_k=4) or rag_res
            rag_hits = rag_res.get("hits") or []
        except Exception:
            rag_hits = []

    # Live Internet Fallback if RAG + static knowledge lack recent info (or forced)
    web_results = []
    web_reason = "skipped"
    eff_web_mode = "off" if not agent_def.get("allow_web_search", True) else web_mode
    if web_search_fn and eff_web_mode != "off":
        do_web, web_reason = should_trigger_web_fallback(prompt, rag_res, mode=eff_web_mode)
        if do_web:
            try:
                wres = web_search_fn(prompt, cfg=cfg, max_results=4) or {}
                web_results = wres.get("results") or []
            except Exception:
                web_results = []

    skill_blocks = []
    skills_loaded = []
    for sname in (agent_def.get("skills") or [])[:4]:
        txt = read_skill_fn(sname)
        if txt:
            skill_blocks.append(f"### SKILL: {sname}\n{txt[:1600]}")
            skills_loaded.append(sname)

    slot = agent_def.get("model_slot") or "investigation"
    if slot not in ("triage", "investigation", "frontier", "local_private"):
        slot = "investigation"
    model_override = str(agent_def.get("model_override") or "").strip()
    base_url_override = str(agent_def.get("base_url_override") or "").strip()

    ai_cfg = cfg.get("ai") or {}
    if not ai_cfg.get("enabled") and not base_url_override:
        summary_lines = [
            f"## {agent_def['name']} (`{agent_def.get('agent_tier', 'L2')}`) — Scoped Execution Report ({profile['tenant_name']})",
            f"- **Allowed MCP Scopes:** `{', '.join(mcp_scopes)}` | **Model Tier:** `{slot}`" + (f" (`{model_override}`)" if model_override else ""),
            f"- **Tenant Policy:** Phase `{pol['phase_mode']}` · Residency `{pol['data_residency']}` · Critical SLA `{pol['sla_critical_minutes']}m`",
            f"- **Bound Skills:** {', '.join(skills_loaded) or 'None'} | **Tools Executed:** {', '.join(tools_used) or 'None'}",
            "",
            "### 1. Live Scoped MCP Tool Telemetry (WIB)",
        ]
        for tk, tv in tool_outputs.items():
            summary_lines.append(f"- **`{tk}`**: `{json.dumps(tv, ensure_ascii=False)[:320]}`")
        if rag_hits:
            summary_lines.append("\n### 2. RAG Knowledge Base Matches")
            for h in rag_hits:
                summary_lines.append(f"- **{h.get('doc_title')}** (score {h.get('score')}): {str(h.get('snippet') or '')[:220]}")
        if web_results:
            summary_lines.append(f"\n### 3. Live Internet Threat Intel Fallback (`{web_reason}`)")
            for w in web_results:
                summary_lines.append(f"- **[{w.get('source')}] [{w.get('title')}]({w.get('url')})**: {str(w.get('snippet') or '')[:200]}")
        summary_lines.append("\n*(Enable AI Endpoint in Settings for LLM reasoning over this exact scoped telemetry, RAG docs & web intel.)*")
        reply = "\n".join(summary_lines)
        return {
            "ok": True,
            "ai_generated": False,
            "agent_id": agent_def["id"],
            "agent_name": agent_def["name"],
            "agent_tier": agent_def.get("agent_tier") or "L2",
            "model_slot": slot,
            "model": model_override or slot,
            "mcp_scopes_used": mcp_scopes,
            "tenant_id": profile["tenant_id"],
            "tools_used": tools_used,
            "skills_loaded": skills_loaded,
            "rag_hits": rag_hits,
            "web_results": web_results,
            "web_triggered_reason": web_reason,
            "reply": reply,
            "reply_html": md_to_html(reply),
            "usage": {"total_tokens": 0, "cost_usd": 0.0},
        }

    lang_note = (
        "Respond in Indonesian (Bahasa Indonesia). Cite exact timestamps in WIB (Asia/Jakarta, UTC+7) and cite any RAG/Web URLs used."
        if ai_cfg.get("language", "id") == "id"
        else "Respond in English. Cite exact timestamps in WIB (Asia/Jakarta, UTC+7) and cite any RAG/Web URLs used."
    )
    sys_msg = (
        f"Agent Role: {agent_def['name']} (Tier: {agent_def.get('agent_tier', 'L2')})\n"
        f"Scoped MCP Domains: {', '.join(mcp_scopes)}\n"
        f"{agent_def.get('system_prompt', '')}\n\n"
        f"Active Company / Tenant Governance ({profile['tenant_name']}):\n"
        f"- Enabled Compliance Frameworks: {', '.join(gov['enabled_frameworks'])}\n"
        f"- Containment Mode: {pol['phase_mode']} | Dual Tier-2 Approval: {pol['require_dual_approval_tier2']} | Protected Assets: {', '.join(pol['protected_assets'])}\n"
        f"- Critical SLA: {pol['sla_critical_minutes']}m\n\n"
        + "\n\n".join(skill_blocks)
        + "\n\n"
        + lang_note
    )
    user_parts = [f"Task: {prompt}", f"Live Scoped MCP Tool Context:\n{json.dumps(tool_outputs, ensure_ascii=False)[:4800]}"]
    if rag_hits:
        user_parts.append("Internal RAG Knowledge Base Documents:\n" + json.dumps(rag_hits, ensure_ascii=False)[:2200])
    if web_results:
        user_parts.append(f"Live Internet Advisories & Search Fallback ({web_reason}):\n" + json.dumps(web_results, ensure_ascii=False)[:2200])

    has_sensitive = pol.get("data_residency") == "local_only" or slot == "local_private"
    reply, latency_ms, model_used, usage = call_llm_fn(
        "triage" if slot == "local_private" else slot,
        agent_def["id"],
        [{"role": "system", "content": sys_msg}, {"role": "user", "content": "\n\n".join(user_parts)}],
        cfg,
        json_mode=False,
        has_sensitive=has_sensitive,
        actor=actor,
        model_override=model_override,
        base_url_override=base_url_override,
    )
    return {
        "ok": True,
        "ai_generated": True,
        "agent_id": agent_def["id"],
        "agent_name": agent_def["name"],
        "agent_tier": agent_def.get("agent_tier") or "L2",
        "model_slot": slot,
        "mcp_scopes_used": mcp_scopes,
        "tenant_id": profile["tenant_id"],
        "tools_used": tools_used,
        "skills_loaded": skills_loaded,
        "rag_hits": rag_hits,
        "web_results": web_results,
        "web_triggered_reason": web_reason,
        "reply": reply,
        "reply_html": md_to_html(reply),
        "model": model_used,
        "latency_ms": latency_ms,
        "usage": usage,
    }


def run_tiered_orchestration(
    prompt,
    tenant_id,
    cfg,
    tool_map,
    read_skill_fn,
    call_llm_fn,
    search_rag_fn,
    web_search_fn,
    evaluate_policy_fn,
    actor="admin",
    web_mode="auto",
    specialist_ids=None,
):
    """Execute tiered L1 -> L2 Scoped Specialists -> RAG/Web -> L3/SOC Manager Frontier Orchestration + Policy Gate."""
    agents = list(cfg.get("agents") or DEFAULT_AGENTS)
    by_id = {a["id"]: a for a in agents if a.get("enabled", True)}

    l1_agent = next((a for a in agents if a.get("enabled", True) and a.get("agent_tier") == "L1"), None) or DEFAULT_AGENTS[0]
    if specialist_ids:
        l2_agents = [by_id[i] for i in specialist_ids if i in by_id]
    else:
        l2_agents = [a for a in agents if a.get("enabled", True) and a.get("agent_tier") == "L2"][:3]
    mgr_agent = (
        next((a for a in agents if a.get("enabled", True) and a.get("agent_tier") == "MANAGER"), None)
        or next((a for a in agents if a.get("enabled", True) and a.get("agent_tier") == "L3"), None)
        or DEFAULT_AGENTS[-1]
    )

    stages = []
    tot_tokens = 0
    tot_cost = 0.0
    tot_latency = 0

    def _rec_stage(stage_label, res):
        nonlocal tot_tokens, tot_cost, tot_latency
        u = res.get("usage") or {}
        tot_tokens += int(u.get("total_tokens") or 0)
        tot_cost += float(u.get("cost_usd") or 0.0)
        tot_latency += int(res.get("latency_ms") or 0)
        stages.append({
            "stage": stage_label,
            "agent_id": res.get("agent_id"),
            "agent_name": res.get("agent_name"),
            "agent_tier": res.get("agent_tier"),
            "model_slot": res.get("model_slot"),
            "model": res.get("model"),
            "mcp_scopes": res.get("mcp_scopes_used") or [],
            "tools_used": res.get("tools_used") or [],
            "usage": u,
            "summary": str(res.get("reply") or "")[:650],
        })

    # Stage 1: L1 Cheap Fast Triage
    l1_res = run_custom_agent(
        l1_agent, prompt, tenant_id, cfg, tool_map, read_skill_fn, call_llm_fn,
        actor=actor, search_rag_fn=search_rag_fn, web_search_fn=None, web_mode="off",
    )
    _rec_stage("Stage 1 · L1 Triage (Fast/Cheap)", l1_res)

    # Stage 2: L2 Domain Specialists (Strict Scoped MCP per Domain: NDR / EDR / ITDR)
    l2_briefs = []
    for sp in l2_agents:
        sp_prompt = f"Analyze domain telemetry relevant to task: {prompt}\nL1 Summary: {str(l1_res.get('reply') or '')[:450]}"
        sp_res = run_custom_agent(
            sp, sp_prompt, tenant_id, cfg, tool_map, read_skill_fn, call_llm_fn,
            actor=actor, search_rag_fn=None, web_search_fn=None, web_mode="off",
        )
        _rec_stage(f"Stage 2 · {sp.get('agent_tier','L2')} Scoped MCP ({','.join(sp.get('allowed_mcp_servers') or [])})", sp_res)
        l2_briefs.append(f"[{sp['name']} | scopes={sp_res.get('mcp_scopes_used')} | tools={sp_res.get('tools_used')}]: {str(sp_res.get('reply') or '')[:600]}")

    # Stage 3: RAG Document Context + Live Internet Fallback
    rag_res = {"hits": [], "best_score": 0.0}
    if search_rag_fn:
        try:
            rag_res = search_rag_fn(prompt, tenant_id=tenant_id, top_k=5) or rag_res
        except Exception:
            pass
    rag_hits = rag_res.get("hits") or []
    web_results = []
    web_reason = "skipped"
    if web_search_fn:
        do_web, web_reason = should_trigger_web_fallback(prompt, rag_res, mode=web_mode)
        if do_web:
            try:
                web_results = (web_search_fn(prompt, cfg=cfg, max_results=5) or {}).get("results") or []
            except Exception:
                web_results = []

    # Stage 4: SOC Manager / L3 Frontier Synthesis
    mgr_prompt = (
        f"Original Analyst Request: {prompt}\n\n"
        f"Stage 1 L1 Triage Output:\n{str(l1_res.get('reply') or '')[:900]}\n\n"
        f"Stage 2 L2 Scoped Specialist Outputs:\n" + "\n".join(l2_briefs)
    )
    if rag_hits:
        mgr_prompt += "\n\nRAG Knowledge Base Context:\n" + json.dumps(rag_hits, ensure_ascii=False)[:1800]
    if web_results:
        mgr_prompt += f"\n\nLive Internet Intel Fallback ({web_reason}):\n" + json.dumps(web_results, ensure_ascii=False)[:1800]

    # Avoid double-calling RAG/Web inside mgr_agent since Stage 3 already fetched & injected them
    mgr_def = dict(mgr_agent)
    mgr_res = run_custom_agent(
        mgr_def, mgr_prompt, tenant_id, cfg, tool_map, read_skill_fn, call_llm_fn,
        actor=actor, search_rag_fn=None, web_search_fn=None, web_mode="off",
    )
    _rec_stage(f"Stage 3/4 · {mgr_agent.get('agent_tier','MANAGER')} Orchestrator ({mgr_agent.get('model_slot','frontier')})", mgr_res)

    # Stage 5: Policy Gate Audit on Common Response Actions
    ip_hits = []
    try:
        import re as _re
        ip_hits = _re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", prompt)
    except Exception:
        pass
    target_ip = ip_hits[0] if ip_hits else "10.100.31.110"
    policy_decisions = []
    for act, tier in [("open_case", 1), ("block_ip", 2), ("isolate_host", 2)]:
        dec, rsn = evaluate_policy_fn(act, tier, target_ip, cfg, tenant_id=tenant_id, agent_tier=mgr_agent.get("agent_tier", "MANAGER"), actor_role="containment_approver")
        policy_decisions.append({"action": act, "tier": tier, "target": target_ip, "decision": dec, "reason": rsn})

    return {
        "ok": True,
        "orchestrated": True,
        "tenant_id": tenant_id,
        "stages": stages,
        "rag_hits": rag_hits,
        "web_results": web_results,
        "web_triggered_reason": web_reason,
        "policy_decisions": policy_decisions,
        "reply": mgr_res.get("reply") or "",
        "reply_html": mgr_res.get("reply_html") or md_to_html(mgr_res.get("reply") or ""),
        "ai_generated": bool(mgr_res.get("ai_generated")),
        "model": mgr_res.get("model") or mgr_agent.get("model_slot"),
        "latency_ms": tot_latency,
        "usage": {"total_tokens": tot_tokens, "cost_usd": round(tot_cost, 6)},
    }
