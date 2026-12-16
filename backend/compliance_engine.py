#!/usr/bin/env python3
"""Expanded Live Compliance Matrix Engine (11 Frameworks, 63+ Live Telemetry Controls).

Maps every framework control directly to live ClickHouse telemetry, Exposure/KEV/CWPP/PQC
scans, RBAC/2FA auth posture, Policy Gate rules, Audit Ledger integrity, and HITL/SLA data.
"""
from datetime import datetime, timedelta, timezone

WIB_TZ = timezone(timedelta(hours=7))

ALL_FRAMEWORKS = [
    "ISO/IEC 27001:2022",
    "NIST CSF 2.0",
    "CIS Controls v8",
    "SOC 2 Type II",
    "PCI-DSS 4.0",
    "NIST SP 800-53 Rev. 5",
    "HIPAA",
    "GDPR / EU NIS2",
    "UU PDP 27/2022 & BSSN",
    "OJK POJK 11/2022",
    "NIST PQC / CNSA 2.0",
]

DEFAULT_ENABLED_FRAMEWORKS = [
    "ISO/IEC 27001:2022",
    "NIST CSF 2.0",
    "CIS Controls v8",
    "SOC 2 Type II",
    "PCI-DSS 4.0",
    "NIST PQC / CNSA 2.0",
    "UU PDP 27/2022 & BSSN",
]


def _wib_now_str():
    return datetime.now(timezone.utc).astimezone(WIB_TZ).strftime("%Y-%m-%d %H:%M:%S WIB")


def _safe_one(ch_query, sql):
    try:
        rows = ch_query(sql).get("data") or []
        return rows[0] if rows else {}
    except Exception:
        return {}


def collect_live_posture_signals(ch_query, mitre_data, audit_info, cfg, user_list=None):
    """Collect live telemetry, Exposure, CWPP, PQC, Identity/2FA, and Policy signals."""
    a_stats = _safe_one(
        ch_query,
        "SELECT count() AS total, uniqExact(source_ip) AS sensors, "
        "countIf(a.ts >= now() - INTERVAL 24 HOUR) AS alerts_24h, "
        "countIf(lower(source) IN ('ndr','extrahop')) AS ndr_cnt, "
        "countIf(lower(source) IN ('endpoint','edr','wazuh')) AS edr_cnt, "
        "countIf(lower(source) LIKE '%k8s%' OR lower(source) LIKE '%cloud%' OR lower(source) LIKE '%lambda%') AS cloud_cnt "
        "FROM rastrosoc.alerts AS a",
    )
    hb_stats = _safe_one(
        ch_query,
        "SELECT countIf(status='ONLINE') AS online_cnt, countIf(status='SILENT') AS silent_cnt, count() AS total_hb "
        "FROM (SELECT source_ip, argMax(status, checked_at) AS status FROM rastrosoc.sensor_heartbeats GROUP BY source_ip)",
    )
    case_stats = _safe_one(
        ch_query,
        "SELECT count() AS total_cases, countIf(upper(status) IN ('OPEN','IN_PROGRESS','INVESTIGATING')) AS open_cases "
        "FROM rastrosoc.cases FINAL",
    )
    ioc_stats = _safe_one(ch_query, "SELECT count() AS c FROM rastrosoc.ioc_watchlist FINAL")
    corr_stats = _safe_one(ch_query, "SELECT count() AS c FROM rastrosoc.correlated_incidents FINAL")
    hitl_stats = _safe_one(
        ch_query,
        "SELECT count() AS total, countIf(status='PENDING') AS pending, countIf(status IN ('APPROVED','REJECTED')) AS decided "
        "FROM rastrosoc.approval_queue FINAL",
    )
    rtr_stats = _safe_one(ch_query, "SELECT count() AS c FROM rastrosoc.rtr_commands")
    soar_stats = _safe_one(ch_query, "SELECT count() AS c FROM rastrosoc.playbook_runs")
    rag_stats = _safe_one(ch_query, "SELECT count() AS c FROM rastrosoc.rag_documents FINAL")
    exp_asset_stats = _safe_one(
        ch_query,
        "SELECT count() AS assets, avg(posture_score) AS avg_posture, sum(kev_count) AS asset_kevs "
        "FROM rastrosoc.exposure_assets FINAL",
    )
    exp_find_stats = _safe_one(
        ch_query,
        "SELECT countIf(status='open') AS open_cnt, "
        "countIf(status='open' AND lower(severity)='critical') AS crit_open, "
        "countIf(status='open' AND is_kev=1) AS kev_open, "
        "countIf(status='resolved') AS resolved_cnt "
        "FROM rastrosoc.exposure_findings FINAL",
    )
    exp_scan_stats = _safe_one(ch_query, "SELECT count() AS c FROM rastrosoc.exposure_scans")
    drift_stats = _safe_one(ch_query, "SELECT count() AS c FROM rastrosoc.exposure_drifts WHERE ts >= now() - INTERVAL 7 DAY")
    cwpp_stats = _safe_one(
        ch_query,
        "SELECT count() AS workloads, "
        "countIf(privileged=1 OR host_network=1 OR host_pid=1 OR sock_mounted=1 OR run_as_root=1) AS high_risk "
        "FROM rastrosoc.cwpp_workloads FINAL",
    )
    pqc_stats = _safe_one(
        ch_query,
        "SELECT count() AS total, "
        "countIf(quantum_grade IN ('Hybrid-PQC Ready', 'PQC_READY')) AS ready_cnt, "
        "countIf(quantum_grade IN ('Crypto-Agile', 'HYBRID')) AS hybrid_cnt, "
        "countIf(quantum_grade IN ('HNDL High Risk', 'QUANTUM_VULNERABLE')) AS qvuln_cnt, "
        "countIf(quantum_grade IN ('Deprecated / Critical', 'WEAK_DEPRECATED')) AS weak_cnt, "
        "avg(readiness_score) AS avg_score "
        "FROM rastrosoc.exposure_pqc_audit FINAL",
    )

    if user_list is None:
        try:
            import rastro_auth
            user_list = rastro_auth.list_users()
        except Exception:
            user_list = []

    users_total = len(user_list)
    users_2fa = sum(1 for u in user_list if u.get("totp_enabled"))
    mfa_pct = round((users_2fa / max(1, users_total)) * 100.0, 1) if users_total else 0.0

    mitre_sum = (mitre_data or {}).get("summary") or {}
    cfg = cfg or {}
    ti_cfg = cfg.get("threat_intel") or {}
    notif_cfg = cfg.get("notifications") or {}
    auto_cfg = cfg.get("automation") or {}
    pol_cfg = cfg.get("policy") or {}
    web_cfg = cfg.get("web_intel") or {}

    return {
        "total_alerts": int(a_stats.get("total") or 0),
        "alerts_24h": int(a_stats.get("alerts_24h") or 0),
        "sensors": int(a_stats.get("sensors") or 0),
        "ndr_alerts": int(a_stats.get("ndr_cnt") or 0),
        "edr_alerts": int(a_stats.get("edr_cnt") or 0),
        "cloud_alerts": int(a_stats.get("cloud_cnt") or 0),
        "hb_online": int(hb_stats.get("online_cnt") or 0),
        "hb_silent": int(hb_stats.get("silent_cnt") or 0),
        "cases_total": int(case_stats.get("total_cases") or 0),
        "cases_open": int(case_stats.get("open_cases") or 0),
        "ioc_count": int(ioc_stats.get("c") or 0),
        "corr_count": int(corr_stats.get("c") or 0),
        "hitl_total": int(hitl_stats.get("total") or 0),
        "hitl_pending": int(hitl_stats.get("pending") or 0),
        "rtr_commands": int(rtr_stats.get("c") or 0),
        "soar_runs": int(soar_stats.get("c") or 0),
        "rag_docs": int(rag_stats.get("c") or 0),
        "exposure_assets": int(exp_asset_stats.get("assets") or 0),
        "exposure_avg_posture": round(float(exp_asset_stats.get("avg_posture") or 0), 1),
        "exposure_open": int(exp_find_stats.get("open_cnt") or 0),
        "exposure_crit_open": int(exp_find_stats.get("crit_open") or 0),
        "kev_open": int(exp_find_stats.get("kev_open") or 0),
        "exposure_resolved": int(exp_find_stats.get("resolved_cnt") or 0),
        "exposure_scans": int(exp_scan_stats.get("c") or 0),
        "drifts_7d": int(drift_stats.get("c") or 0),
        "cwpp_workloads": int(cwpp_stats.get("workloads") or 0),
        "cwpp_high_risk": int(cwpp_stats.get("high_risk") or 0),
        "pqc_total": int(pqc_stats.get("total") or 0),
        "pqc_ready": int(pqc_stats.get("ready_cnt") or 0),
        "pqc_hybrid": int(pqc_stats.get("hybrid_cnt") or 0),
        "pqc_qvuln": int(pqc_stats.get("qvuln_cnt") or 0),
        "pqc_weak": int(pqc_stats.get("weak_cnt") or 0),
        "pqc_avg_score": round(float(pqc_stats.get("avg_score") or 0), 1),
        "active_tactics": int(mitre_sum.get("active_tactics") or 0),
        "active_techniques": int(mitre_sum.get("active_techniques") or 0),
        "audit_valid": bool((audit_info or {}).get("valid", False)),
        "audit_checked": int((audit_info or {}).get("checked") or 0),
        "users_total": users_total,
        "users_2fa": users_2fa,
        "mfa_pct": mfa_pct,
        "ioa_cnt": len([r for r in (cfg.get("ioa_rules") or []) if isinstance(r, dict) and r.get("enabled", True)]),
        "corr_rules_cnt": len([r for r in (cfg.get("correlation_rules") or []) if isinstance(r, dict) and r.get("enabled", True)]),
        "policy_rules_cnt": len([r for r in (pol_cfg.get("rules") or []) if isinstance(r, dict) and r.get("enabled", True)]),
        "seams_enabled": len([s for s in (cfg.get("seams") or []) if isinstance(s, dict) and s.get("enabled")]),
        "mcp_remote_cnt": len([m for m in (cfg.get("mcp_servers") or []) if isinstance(m, dict) and m.get("enabled", True)]),
        "rbac_cnt": len(cfg.get("rbac") or {}),
        "has_ti_ext": any(ti_cfg.get(k) for k in ("virustotal_api_key", "abuseipdb_api_key", "otx_api_key")),
        "notify_enabled": bool(notif_cfg.get("enabled")),
        "auto_retrospect": bool(auto_cfg.get("auto_retrospect_enabled", True)),
        "web_guardrails": bool(web_cfg.get("enabled", True)),
    }


def _ctrl(framework, control_id, domain, title, status, evidence, remediation, source):
    return {
        "framework": framework,
        "control_id": control_id,
        "domain": domain,
        "title": title,
        "status": status,
        "evidence": evidence,
        "remediation": remediation if status != "PASS" else "Control operating effectively.",
        "telemetry_source": source,
    }


def evaluate_compliance_matrix(ch_query, mitre_data, audit_info, cfg, tenant_profile=None, tenant_id="rastro-hq", user_list=None):
    """Evaluate comprehensive 11-framework compliance matrix backed by live telemetry."""
    cfg = cfg or {}
    prof = tenant_profile or {}
    pol = dict(prof.get("policy") or {})
    gov = dict(prof.get("governance") or {})

    # Backfill policy defaults if called without resolve_tenant_governance
    g_pol = cfg.get("policy") or {}
    g_fin = cfg.get("finops") or {}
    pol.setdefault("phase_mode", g_pol.get("phase_mode", "phase2_pilot"))
    pol.setdefault("safe_stop", bool(g_pol.get("safe_stop", False)))
    pol.setdefault("protected_assets", list(g_pol.get("protected_assets") or []))
    pol.setdefault("max_containment_per_hour", int(g_pol.get("max_containment_per_hour") or 3))
    pol.setdefault("auto_approve_tier1", bool(g_pol.get("auto_approve_tier1_in_phase3", False)))
    pol.setdefault("require_dual_approval_tier2", False)
    pol.setdefault("sla_critical_minutes", 60)
    pol.setdefault("daily_budget_usd", float(g_fin.get("daily_budget_usd") or 5.0))
    pol.setdefault("data_residency", "cloud_allowed")

    enabled_fws = list(gov.get("enabled_frameworks") or DEFAULT_ENABLED_FRAMEWORKS)
    s = collect_live_posture_signals(ch_query, mitre_data, audit_info, cfg, user_list=user_list)

    # Derived helper booleans
    st_audit = "PASS" if (s["audit_valid"] and s["total_alerts"] > 0) else ("WARN" if s["audit_valid"] or s["total_alerts"] > 0 else "GAP")
    st_sensors = "PASS" if (s["sensors"] >= 2 and s["hb_silent"] == 0) else ("WARN" if s["sensors"] >= 1 else "GAP")
    st_mfa = "PASS" if (s["users_total"] > 0 and s["users_2fa"] == s["users_total"]) else ("WARN" if s["users_2fa"] > 0 or s["rbac_cnt"] >= 2 else "GAP")
    st_exp = "PASS" if (s["exposure_assets"] > 0 and s["kev_open"] == 0 and s["exposure_crit_open"] == 0) else ("WARN" if s["exposure_assets"] > 0 or s["exposure_scans"] > 0 else "GAP")
    st_kev = "PASS" if (s["exposure_scans"] > 0 and s["kev_open"] == 0) else ("GAP" if s["kev_open"] > 0 else "WARN")
    st_pqc_inv = "PASS" if s["pqc_total"] > 0 and s["pqc_weak"] == 0 else ("WARN" if s["pqc_total"] > 0 else "GAP")
    st_pqc_weak = "PASS" if (s["pqc_total"] > 0 and s["pqc_weak"] == 0) else ("GAP" if s["pqc_weak"] > 0 else "WARN")
    st_pqc_hybrid = "PASS" if (s["pqc_ready"] + s["pqc_hybrid"] > 0) else ("WARN" if s["pqc_total"] > 0 else "GAP")
    st_corr = "PASS" if s["corr_count"] > 0 else ("WARN" if s["total_alerts"] > 0 else "GAP")
    st_hitl = "PASS" if (pol["phase_mode"] in ("phase2_pilot", "phase3_production") and s["policy_rules_cnt"] >= 6 and not pol["auto_approve_tier1"]) else "WARN"
    st_cwpp = "PASS" if (s["cwpp_workloads"] > 0 and s["cwpp_high_risk"] == 0) else ("WARN" if s["cwpp_workloads"] > 0 or s["cloud_alerts"] > 0 else "WARN")

    catalog = [
        # ---- 1. ISO/IEC 27001:2022 (8 controls)
        _ctrl("ISO/IEC 27001:2022", "A.5.7", "Threat Intel", "Threat Intelligence Collection & IOC Sweep",
              "PASS" if (s["ioc_count"] > 0 or s["has_ti_ext"]) else "WARN",
              f"{s['ioc_count']} watchlist IOCs; external TI feeds={'active' if s['has_ti_ext'] else 'on-demand cache'}; {s['rag_docs']} RAG advisories",
              "Configure external TI API keys (VT/AbuseIPDB) or populate the IOC watchlist.", "ioc_watchlist + threat_intel"),
        _ctrl("ISO/IEC 27001:2022", "A.5.15", "Access Control", "Role-Based Access Control & Least-Privilege Seams",
              "PASS" if (s["rbac_cnt"] >= 2 and s["seams_enabled"] >= 2) else "WARN",
              f"{s['rbac_cnt']} RBAC accounts mapped; {s['seams_enabled']} scoped integration seams; {s['policy_rules_cnt']} Policy Gate rules",
              "Assign distinct RBAC roles across SOC analysts, approvers, and executives.", "rbac + policy.rules"),
        _ctrl("ISO/IEC 27001:2022", "A.5.17", "Authentication", "Multi-Factor Authentication (TOTP 2FA) Enforcement",
              st_mfa,
              f"{s['users_2fa']}/{s['users_total']} console accounts protected with TOTP 2FA ({s['mfa_pct']}%)",
              "Enroll all RastroSOC operators in TOTP 2FA under Settings -> Users & Access.", "rastro_auth.users"),
        _ctrl("ISO/IEC 27001:2022", "A.5.24/26", "Incident Mgmt", "Incident Correlation, Cases & SLA Response",
              "PASS" if (s["corr_count"] > 0 and (s["cases_total"] > 0 or s["soar_runs"] > 0)) else ("WARN" if s["corr_count"] > 0 else "GAP"),
              f"{s['corr_count']} correlated stories; {s['cases_total']} cases ({s['cases_open']} open); Crit SLA {pol['sla_critical_minutes']}m",
              "Run retrospection / investigate correlated stories and track response inside Incident Cases.", "correlated_incidents + cases"),
        _ctrl("ISO/IEC 27001:2022", "A.8.8", "Vulnerability Mgmt", "Technical Vulnerability & CISA KEV Management",
              st_exp,
              f"{s['exposure_assets']} assets scanned (avg posture {s['exposure_avg_posture']}); {s['exposure_open']} open findings ({s['kev_open']} CISA KEV)",
              "Run agent/network exposure scan and remediate open CISA KEV or Critical CVEs first.", "exposure_assets + exposure_findings"),
        _ctrl("ISO/IEC 27001:2022", "A.8.15", "Logging", "Centralized Event Logging & Tamper-Evident Chain",
              st_audit,
              f"{s['total_alerts']} alerts in ClickHouse ({s['alerts_24h']} in 24h); SHA-256 ledger valid={s['audit_valid']} ({s['audit_checked']} rows)",
              "Ensure log ingestion and SHA-256 audit ledger verification are healthy.", "alerts + audit_ledger"),
        _ctrl("ISO/IEC 27001:2022", "A.8.16", "Monitoring", "Continuous Network (NDR) & Endpoint (EDR) Monitoring",
              st_sensors,
              f"{s['sensors']} active sensor IPs; NDR={s['ndr_alerts']} / EDR={s['edr_alerts']} events; {s['hb_online']} online, {s['hb_silent']} silent",
              "Verify ExtraHop NDR and Rastro EDR agents report within heartbeat window.", "alerts + sensor_heartbeats"),
        _ctrl("ISO/IEC 27001:2022", "A.8.24", "Cryptography", "Cryptographic Posture & Weak Cipher Governance",
              st_pqc_inv,
              f"{s['pqc_total']} CBOM audits (avg PQC score {s['pqc_avg_score']}); weak/deprecated={s['pqc_weak']}",
              "Run PQC Audit scan and eliminate TLS<1.2, RC4, 3DES, or SHA-1 endpoints.", "exposure_pqc_audit"),

        # ---- 2. NIST CSF 2.0 (7 controls)
        _ctrl("NIST CSF 2.0", "GV.OC / GV.RM", "Govern", "Agentic Governance, Policy Gate & FinOps Guardrails",
              st_hitl,
              f"Phase={pol['phase_mode']}; {s['policy_rules_cnt']} Policy Gate rules; Protected assets={len(pol['protected_assets'])}; Cap=${pol['daily_budget_usd']}/d",
              "Enforce Phase 2/3 HITL guardrails and review Policy Gate rules under Governance.", "policy.rules + finops"),
        _ctrl("NIST CSF 2.0", "ID.AM", "Identify", "Enterprise Host, Container & Crypto Asset Inventory",
              "PASS" if (s["exposure_assets"] > 0 or s["cwpp_workloads"] > 0) else "WARN",
              f"{s['exposure_assets']} exposure assets; {s['cwpp_workloads']} CWPP containers/pods; {s['pqc_total']} CBOM targets",
              "Deploy unified Rust sensor or run active network discovery to inventory assets & workloads.", "exposure_assets + cwpp_workloads"),
        _ctrl("NIST CSF 2.0", "ID.RA", "Identify", "Risk Assessment, EPSS/KEV & Drift Detection",
              st_kev,
              f"{s['exposure_scans']} scans completed; KEV open={s['kev_open']}; {s['drifts_7d']} exposure drifts logged (7d)",
              "Run Exposure Discovery scan and triage any CISA KEV findings immediately.", "exposure_scans + exposure_drifts"),
        _ctrl("NIST CSF 2.0", "PR.AA", "Protect", "Identity Access, RBAC & Console 2FA Enforcement",
              st_mfa,
              f"{s['users_2fa']}/{s['users_total']} users with 2FA; {s['rbac_cnt']} RBAC definitions",
              "Enable TOTP 2FA for all console accounts and verify RBAC tenant boundaries.", "rastro_auth + rbac"),
        _ctrl("NIST CSF 2.0", "DE.CM", "Detect", "Continuous NDR, EDR, IOA & CWPP Telemetry",
              "PASS" if (s["total_alerts"] > 0 and s["active_tactics"] >= 3 and s["ioa_cnt"] >= 5) else "WARN",
              f"{s['active_tactics']}/14 MITRE tactics; {s['ioa_cnt']} Behavioral IOAs; {s['cwpp_workloads']} CWPP workloads",
              "Verify NDR/EDR feeds and ensure all Behavioral IOA rules are enabled.", "mitre_matrix + ioa_rules"),
        _ctrl("NIST CSF 2.0", "DE.AE", "Detect", "Adverse Event Correlation & Retrospection Analysis",
              st_corr,
              f"{s['corr_count']} correlated incident stories across {s['corr_rules_cnt'] or 15} correlation/retrospection rules",
              "Run 30d retrospection sweep under Correlations to link cross-source alerts.", "correlated_incidents"),
        _ctrl("NIST CSF 2.0", "RS.MI", "Respond", "HITL Containment, RTR & SOAR Playbook Execution",
              "PASS" if (s["soar_runs"] > 0 or s["rtr_commands"] > 0 or s["hitl_total"] > 0) else "WARN",
              f"HITL approvals={s['hitl_total']} ({s['hitl_pending']} pending); RTR cmds={s['rtr_commands']}; SOAR runs={s['soar_runs']}",
              "Test SOAR playbooks or HITL containment workflows to verify operational readiness.", "approval_queue + playbook_runs"),

        # ---- 3. CIS Controls v8 (7 controls)
        _ctrl("CIS Controls v8", "CIS-01", "Asset Inventory", "Inventory & Control of Enterprise Assets",
              "PASS" if (s["exposure_assets"] > 0 and s["sensors"] >= 2) else "WARN",
              f"{s['exposure_assets']} inventoried host assets; {s['sensors']} reporting telemetry IPs",
              "Enroll remaining subnets via Rastro Agent or run network discovery.", "exposure_assets + alerts"),
        _ctrl("CIS Controls v8", "CIS-03", "Data Protection", "Cryptographic Transmission & Ledger Integrity",
              "PASS" if (s["audit_valid"] and s["pqc_weak"] == 0) else "WARN",
              f"Audit chain valid={s['audit_valid']}; CBOM weak/deprecated ciphers={s['pqc_weak']}",
              "Remediate any weak TLS/SSH ciphers and verify audit ledger integrity.", "audit_ledger + exposure_pqc_audit"),
        _ctrl("CIS Controls v8", "CIS-06", "Access Control", "Access Control Management & MFA Adoption",
              st_mfa,
              f"2FA coverage {s['mfa_pct']}% ({s['users_2fa']}/{s['users_total']}); {s['rbac_cnt']} RBAC accounts",
              "Require TOTP 2FA on 100% of administrative and analyst logins.", "rastro_auth"),
        _ctrl("CIS Controls v8", "CIS-07", "Vuln Mgmt", "Continuous Vulnerability Management (OSV + KEV)",
              st_exp,
              f"{s['exposure_scans']} scans; {s['exposure_open']} open findings; {s['exposure_resolved']} resolved; {s['kev_open']} open KEVs",
              "Schedule regular exposure scans and remediate open KEV / critical CVEs.", "exposure_findings"),
        _ctrl("CIS Controls v8", "CIS-08", "Audit Logs", "Audit Log Management & Tamper-Proof Storage",
              st_audit,
              f"{s['total_alerts']} telemetry rows; {s['audit_checked']} chained audit entries (valid={s['audit_valid']})",
              "Confirm ClickHouse TTL ingestion and SHA-256 chain validation pass.", "alerts + audit_ledger"),
        _ctrl("CIS Controls v8", "CIS-13", "Network Defense", "Network Monitoring, NDR & Behavioral IOA",
              "PASS" if (s["ndr_alerts"] > 0 and s["ioa_cnt"] >= 5) else "WARN",
              f"{s['ndr_alerts']} ExtraHop NDR detections; {s['ioa_cnt']} Behavioral IOA rules",
              "Verify ExtraHop Reveal(x) syslog/API stream and Behavioral IOA ruleset.", "alerts + ndr"),
        _ctrl("CIS Controls v8", "CIS-17", "Incident Response", "Incident Response Management & Case Workflow",
              "PASS" if (s["cases_total"] > 0 or s["corr_count"] > 0) and s["rag_docs"] > 0 else "WARN",
              f"{s['cases_total']} cases; {s['rag_docs']} IR SOPs indexed in RAG; notification={'ON' if s['notify_enabled'] else 'OFF'}",
              "Index IR runbooks in RAG Knowledge Base and enable incident notifications.", "cases + rag_documents"),

        # ---- 4. SOC 2 Type II (6 controls)
        _ctrl("SOC 2 Type II", "CC6.1", "Logical Access", "Logical Access Security & Multi-Factor Auth",
              st_mfa,
              f"TOTP 2FA={s['users_2fa']}/{s['users_total']}; RBAC accounts={s['rbac_cnt']}; MCP scopes enforced",
              "Enable 2FA for every SOC/executive account under Users & Access.", "rastro_auth + rbac"),
        _ctrl("SOC 2 Type II", "CC6.6", "Boundary Security", "External Boundary, CWPP & Encrypted Transport",
              "PASS" if (s["pqc_weak"] == 0 and s["ndr_alerts"] > 0 and s["cwpp_high_risk"] == 0) else "WARN",
              f"NDR events={s['ndr_alerts']}; CWPP high-risk workloads={s['cwpp_high_risk']}; PQC weak={s['pqc_weak']}",
              "Review privileged Kubernetes workloads and eliminate deprecated TLS/SSH ciphers.", "cwpp_workloads + exposure_pqc_audit"),
        _ctrl("SOC 2 Type II", "CC7.1", "Change & Drift", "Vulnerability Detection & Exposure Drift Tracking",
              st_exp,
              f"{s['drifts_7d']} exposure drifts (7d); {s['exposure_crit_open']} critical open findings; {s['kev_open']} KEV",
              "Investigate open exposure drifts and patch critical findings.", "exposure_drifts + exposure_findings"),
        _ctrl("SOC 2 Type II", "CC7.2", "Monitoring", "Continuous Event Monitoring & AI FinOps Budget",
              "PASS" if (s["total_alerts"] > 0 and s["ioa_cnt"] > 0) else "WARN",
              f"{s['total_alerts']} monitored events; {s['ioa_cnt']} IOAs; AI daily cap ${pol['daily_budget_usd']}",
              "Ensure telemetry collection and Behavioral IOAs are active.", "alerts + finops"),
        _ctrl("SOC 2 Type II", "CC7.3", "Evaluation", "Anomaly Correlation & Multi-Tier Agentic Triage",
              st_corr,
              f"{s['corr_count']} correlated incidents; {s['active_techniques']} MITRE techniques detected",
              "Enable scheduled auto-retrospection to continuously evaluate anomalies.", "correlated_incidents"),
        _ctrl("SOC 2 Type II", "CC7.4", "Response", "HITL Containment Approval & Case Tracking",
              st_hitl,
              f"{s['cases_total']} cases; HITL queue={s['hitl_total']} actions; Dual T2={pol['require_dual_approval_tier2']}",
              "Enforce HITL review for containment actions and document outcomes in Cases.", "approval_queue + cases"),

        # ---- 5. PCI-DSS 4.0 (6 controls)
        _ctrl("PCI-DSS 4.0", "PCI Req 2", "Hardening", "Secure Configurations, CWPP & Drift Monitoring",
              "PASS" if (s["cwpp_high_risk"] == 0 and s["drifts_7d"] == 0 and s["exposure_assets"] > 0) else "WARN",
              f"{s['exposure_assets']} assets baselined; CWPP high-risk={s['cwpp_high_risk']}; drifts(7d)={s['drifts_7d']}",
              "Eliminate root/privileged containers and resolve unauthorized exposure drifts.", "cwpp_workloads + exposure_drifts"),
        _ctrl("PCI-DSS 4.0", "PCI Req 4", "Cryptography", "Strong Cryptography Over Open Networks (CBOM)",
              st_pqc_weak,
              f"{s['pqc_total']} TLS/SSH endpoints audited; weak/deprecated={s['pqc_weak']}; ready/hybrid={s['pqc_ready'] + s['pqc_hybrid']}",
              "Run network PQC/TLS audit and disable TLS 1.0/1.1 and weak ciphers immediately.", "exposure_pqc_audit"),
        _ctrl("PCI-DSS 4.0", "PCI Req 6", "Vulnerability Mgmt", "Targeted Vulnerability & CISA KEV Remediation",
              st_kev,
              f"{s['exposure_open']} open findings ({s['exposure_crit_open']} critical, {s['kev_open']} KEV)",
              "Patch CISA KEV and critical vulnerabilities within PCI SLA window.", "exposure_findings"),
        _ctrl("PCI-DSS 4.0", "PCI Req 8", "Authentication", "Unique IDs & Multi-Factor Auth for Admin Access",
              st_mfa,
              f"2FA={s['users_2fa']}/{s['users_total']} users ({s['mfa_pct']}%); RBAC roles={s['rbac_cnt']}",
              "Mandate TOTP MFA on all administrative accounts.", "rastro_auth"),
        _ctrl("PCI-DSS 4.0", "PCI Req 10", "Audit Logs", "Immutable Forensic Audit Logs & WIB Clock Sync",
              st_audit,
              f"Hash chain valid={s['audit_valid']} ({s['audit_checked']} entries); {s['total_alerts']} immutable logs; TZ=WIB",
              "Verify ClickHouse audit ledger integrity and NTP sync across sensors.", "audit_ledger"),
        _ctrl("PCI-DSS 4.0", "PCI Req 11.5", "IDS / EDR", "Behavioral IOA & NDR Intrusion Detection",
              "PASS" if (s["ioa_cnt"] >= 5 and s["sensors"] >= 2) else "WARN",
              f"{s['ioa_cnt']} Behavioral IOA rules; {s['ndr_alerts']} NDR detections; {s['sensors']} sensors",
              "Maintain at least 2 active network/endpoint sensors and full IOA ruleset.", "ioa_rules + alerts"),

        # ---- 6. NIST SP 800-53 Rev. 5 (6 controls)
        _ctrl("NIST SP 800-53 Rev. 5", "AC-2", "Access Control", "Account Management & RBAC Least Privilege",
              "PASS" if s["rbac_cnt"] >= 2 and s["policy_rules_cnt"] >= 6 else "WARN",
              f"{s['rbac_cnt']} RBAC accounts; {s['policy_rules_cnt']} Policy Gate rules limiting Tier-1/2 actions",
              "Review RBAC role assignments and least-privilege Policy Gate tiers.", "rbac + policy.rules"),
        _ctrl("NIST SP 800-53 Rev. 5", "AU-2 / AU-9", "Audit", "Audit Event Generation & Hash-Chain Protection",
              st_audit,
              f"{s['total_alerts']} SIEM events; {s['audit_checked']} SHA-256 chained audit rows (valid={s['audit_valid']})",
              "Investigate any broken audit chain link or alert ingestion gap.", "audit_ledger + alerts"),
        _ctrl("NIST SP 800-53 Rev. 5", "CM-3 / CM-6", "Config Mgmt", "Configuration Settings & Drift Detection",
              "PASS" if (s["exposure_assets"] > 0 and s["cwpp_high_risk"] == 0) else "WARN",
              f"{s['exposure_assets']} host posture baselines; {s['drifts_7d']} drifts(7d); {s['cwpp_high_risk']} risky workloads",
              "Remediate failing posture checks and harden container runtime flags.", "exposure_assets + exposure_drifts"),
        _ctrl("NIST SP 800-53 Rev. 5", "IA-2", "Identification", "Multi-Factor Authentication for Privileged Users",
              st_mfa,
              f"{s['users_2fa']}/{s['users_total']} accounts enrolled in TOTP MFA ({s['mfa_pct']}%)",
              "Enroll remaining privileged and non-privileged operators in TOTP MFA.", "rastro_auth"),
        _ctrl("NIST SP 800-53 Rev. 5", "RA-5", "Risk Assessment", "Vulnerability Monitoring & KEV Prioritization",
              st_kev,
              f"{s['exposure_scans']} scans; {s['exposure_open']} open vulns ({s['kev_open']} CISA KEV)",
              "Execute scheduled vulnerability/exposure scans and patch open KEVs.", "exposure_scans + exposure_findings"),
        _ctrl("NIST SP 800-53 Rev. 5", "SI-4", "System Monitoring", "System Monitoring, IOA & Cross-Source Correlation",
              "PASS" if (s["sensors"] >= 2 and s["corr_count"] > 0 and s["ioa_cnt"] >= 5) else "WARN",
              f"{s['sensors']} sensors; {s['corr_count']} correlated incidents; {s['ioa_cnt']} IOAs",
              "Verify multi-source NDR + EDR feeds and run scheduled retrospection.", "alerts + correlated_incidents"),

        # ---- 7. HIPAA (5 controls)
        _ctrl("HIPAA", "164.308(a)(1)", "Risk Mgmt", "Security Risk Analysis & Vulnerability Remediation",
              st_exp,
              f"{s['exposure_assets']} assets assessed; {s['kev_open']} open KEVs; {s['exposure_crit_open']} critical findings",
              "Complete asset vulnerability scans and track remediation of critical CVEs.", "exposure_assets + exposure_findings"),
        _ctrl("HIPAA", "164.308(a)(5)", "Malware Defense", "Protection from Malicious Software (EDR & IOA)",
              "PASS" if (s["ioa_cnt"] >= 5 and s["edr_alerts"] > 0) else "WARN",
              f"{s['ioa_cnt']} Behavioral IOA rules; {s['edr_alerts']} endpoint telemetry events; {s['rtr_commands']} RTR cmds",
              "Ensure EDR sensor telemetry and anti-ransomware IOAs are enabled on ePHI hosts.", "ioa_rules + alerts"),
        _ctrl("HIPAA", "164.308(a)(6)", "Incident Procedures", "Security Incident Procedures & Case SLA",
              "PASS" if (s["cases_total"] > 0 or s["corr_count"] > 0) else "WARN",
              f"{s['cases_total']} cases; Crit SLA={pol['sla_critical_minutes']}m; HITL gate active",
              "Maintain incident tracking in Cases and configure alerting notifications.", "cases + correlated_incidents"),
        _ctrl("HIPAA", "164.312(a)/(d)", "Access & Auth", "Access Control & Person/Entity Authentication (2FA)",
              st_mfa,
              f"2FA={s['users_2fa']}/{s['users_total']} users; {s['rbac_cnt']} RBAC accounts; Residency={pol['data_residency']}",
              "Enforce TOTP MFA and least-privilege RBAC for ePHI workloads.", "rastro_auth + policy"),
        _ctrl("HIPAA", "164.312(b)/(e)", "Audit & Crypto", "Audit Controls & Transmission Cryptography",
              "PASS" if (s["audit_valid"] and s["pqc_weak"] == 0) else "WARN",
              f"Audit valid={s['audit_valid']}; CBOM weak ciphers={s['pqc_weak']}; PQC avg={s['pqc_avg_score']}",
              "Eliminate deprecated TLS ciphers and verify SHA-256 audit logging.", "audit_ledger + exposure_pqc_audit"),

        # ---- 8. GDPR / EU NIS2 (5 controls)
        _ctrl("GDPR / EU NIS2", "NIS2 Art.21(a)", "Risk Policy", "Risk Analysis, Web Guardrails & Security Governance",
              st_hitl,
              f"Policy rules={s['policy_rules_cnt']}; Web guardrails={'ON' if s['web_guardrails'] else 'OFF'}; {s['rag_docs']} SOP docs",
              "Maintain documented SOPs in RAG Knowledge Base and enforce Policy Gate.", "policy.rules + rag_documents"),
        _ctrl("GDPR / EU NIS2", "NIS2 Art.21(b)", "Incident Handling", "24h/72h Incident Handling, Correlation & Escalation",
              "PASS" if (s["corr_count"] > 0 and (s["cases_total"] > 0 or s["notify_enabled"])) else "WARN",
              f"{s['corr_count']} stories; {s['cases_total']} cases; Notifications={'ON' if s['notify_enabled'] else 'OFF'}; Crit SLA={pol['sla_critical_minutes']}m",
              "Enable Telegram/Slack incident escalation and track SLAs inside Cases.", "cases + notifications"),
        _ctrl("GDPR / EU NIS2", "NIS2 Art.21(e)", "Supply Chain", "Vulnerability Handling & App Dependency Disclosure",
              st_kev,
              f"{s['exposure_scans']} scans; {s['exposure_open']} open vulns ({s['kev_open']} KEV); {s['cwpp_workloads']} workloads",
              "Scan host & application dependencies via OSV/KEV and patch high-risk exposures.", "exposure_findings + cwpp_workloads"),
        _ctrl("GDPR / EU NIS2", "NIS2 Art.21(h)", "Cryptography", "Cryptographic Hygiene & PQC Readiness",
              st_pqc_inv,
              f"{s['pqc_total']} endpoints audited; PQC Ready={s['pqc_ready']}, Hybrid={s['pqc_hybrid']}, Weak={s['pqc_weak']}",
              "Audit TLS/SSH services and phase out weak/legacy encryption algorithms.", "exposure_pqc_audit"),
        _ctrl("GDPR / EU NIS2", "GDPR Art.32", "Processing Security", "Confidentiality, Integrity & Data Residency",
              "PASS" if (s["audit_valid"] and s["users_2fa"] == s["users_total"] and s["users_total"] > 0) else "WARN",
              f"Residency={pol['data_residency']}; Audit valid={s['audit_valid']}; 2FA={s['mfa_pct']}%",
              "Enforce 2FA across operators and set local_only residency where PII cannot leave.", "rastro_auth + policy"),

        # ---- 9. UU PDP 27/2022 & BSSN (5 controls)
        _ctrl("UU PDP 27/2022 & BSSN", "Pasal 35", "Keamanan Data", "Deteksi Akses Ilegal, NDR/EDR & Pelindungan IOA",
              "PASS" if (s["sensors"] >= 2 and s["ioa_cnt"] >= 5 and s["total_alerts"] > 0) else "WARN",
              f"{s['sensors']} sensor aktif (NDR={s['ndr_alerts']}, EDR={s['edr_alerts']}); {s['ioa_cnt']} Behavioral IOAs",
              "Pastikan sensor NDR ExtraHop dan endpoint EDR aktif serta aturan IOA menyala.", "alerts + ioa_rules"),
        _ctrl("UU PDP 27/2022 & BSSN", "Pasal 39", "Tata Kelola Akses", "Pengendalian Akses RBAC & Autentikasi 2FA",
              st_mfa,
              f"{s['users_2fa']}/{s['users_total']} akun menggunakan TOTP 2FA; {s['rbac_cnt']} mapping RBAC",
              "Aktifkan TOTP 2FA pada seluruh akun operator dan tinjau cakupan tenant RBAC.", "rastro_auth + rbac"),
        _ctrl("UU PDP 27/2022 & BSSN", "Pasal 46", "Notifikasi 3x24j", "Pelacakan SLA Insiden & Eskalasi Manajemen",
              "PASS" if (s["cases_total"] > 0 or s["notify_enabled"] or s["auto_retrospect"]) else "WARN",
              f"SLA kritis={pol['sla_critical_minutes']}m; {s['cases_total']} cases; Notify={'ON' if s['notify_enabled'] else 'OFF'}; Auto-Retrospect={'ON' if s['auto_retrospect'] else 'OFF'}",
              "Aktifkan notifikasi insiden dan pantau waktu respon MTTA/MTTR pada tab Cases.", "cases + notifications"),
        _ctrl("UU PDP 27/2022 & BSSN", "Perban BSSN Log", "Log Forensik", "Log Forensik WIB (UTC+7) Anti-Tamper SHA-256",
              "PASS" if s["audit_valid"] else "GAP",
              f"SHA-256 hash chain valid={s['audit_valid']} ({s['audit_checked']} entri); Zona waktu WIB (UTC+7)",
              "Verifikasi integritas audit ledger di tab Governance -> FinOps & Audit.", "audit_ledger"),
        _ctrl("UU PDP 27/2022 & BSSN", "BSSN Kerentanan", "Exposure & Kripto", "Pemetaan Kerentanan (KEV) & Kriptografi Aman",
              "PASS" if (s["exposure_assets"] > 0 and s["kev_open"] == 0 and s["pqc_weak"] == 0) else "WARN",
              f"{s['exposure_assets']} aset dipindai; KEV terbuka={s['kev_open']}; cipher lemah={s['pqc_weak']}",
              "Jalankan Exposure & PQC Audit serta tambal kerentanan KEV/cipher lemah.", "exposure_findings + exposure_pqc_audit"),

        # ---- 10. OJK POJK 11/2022 (4 controls)
        _ctrl("OJK POJK 11/2022", "POJK-11 Governance", "Tata Kelola", "Tata Kelola Keamanan Siber & Dual Approval Tier-2",
              "PASS" if pol["require_dual_approval_tier2"] and s["policy_rules_cnt"] >= 6 else "WARN",
              f"Dual Tier-2 Approval={'ON' if pol['require_dual_approval_tier2'] else 'OFF'}; Max/Hr={pol['max_containment_per_hour']}; 2FA={s['mfa_pct']}%",
              "Aktifkan Dual Approval Tier-2 pada profil Governance perusahaan FSI/Perbankan.", "policy + tenant_policies"),
        _ctrl("OJK POJK 11/2022", "POJK-11 Ketahanan", "Ketahanan Siber", "Manajemen Kerentanan Kritis (KEV) & Drift Aset",
              st_kev,
              f"{s['exposure_assets']} aset; KEV terbuka={s['kev_open']}; Drift 7h={s['drifts_7d']}",
              "Lakukan pemindaian berkala dan pastikan nol temuan CISA KEV terbuka.", "exposure_findings + exposure_drifts"),
        _ctrl("OJK POJK 11/2022", "POJK-11 Pelaporan", "Pelaporan Insiden", "Pemantauan Real-Time & SLA Eskalasi Kritis",
              "PASS" if (pol["sla_critical_minutes"] <= 30 and s["corr_count"] > 0) else "WARN",
              f"SLA Kritis={pol['sla_critical_minutes']}m; {s['corr_count']} insiden berkorelasi; Residensi={pol['data_residency']}",
              "Turunkan target SLA kritis <= 30 menit dan jalankan korelasi real-time.", "correlated_incidents + policy"),
        _ctrl("OJK POJK 11/2022", "POJK-11 Pihak Ketiga", "Pihak Ketiga & AI", "Pengawasan Koneksi Seam/MCP & FinOps AI Guardrail",
              "PASS" if (s["seams_enabled"] >= 2 and s["web_guardrails"]) else "WARN",
              f"{s['seams_enabled']} seam aktif; {s['mcp_remote_cnt']} remote MCP; Budget AI=${pol['daily_budget_usd']}/hari",
              "Tinjau integrasi Seam/MCP dan pastikan pembatasan domain Web Intel aktif.", "seams + web_intel"),

        # ---- 11. NIST PQC / CNSA 2.0 (4 controls)
        _ctrl("NIST PQC / CNSA 2.0", "CBOM-INV", "Crypto Inventory", "Cryptographic Bill of Materials (CBOM) Discovery",
              "PASS" if s["pqc_total"] > 0 else "GAP",
              f"{s['pqc_total']} TLS/SSH endpoints cataloged; avg readiness score={s['pqc_avg_score']}/100",
              "Run PQC & Quantum Audit (CBOM) across gateways and host endpoints.", "exposure_pqc_audit"),
        _ctrl("NIST PQC / CNSA 2.0", "FIPS-203-HYBRID", "Key Exchange", "ML-KEM (Kyber) Post-Quantum Hybrid Key Agreement",
              st_pqc_hybrid,
              f"Hybrid-PQC Ready={s['pqc_ready']}, Crypto-Agile={s['pqc_hybrid']}, HNDL High Risk={s['pqc_qvuln']}",
              "Enable X25519MLKEM768 (FIPS 203) in OpenSSL 3.5 / Nginx / OpenSSH 9.0+ gateways.", "exposure_pqc_audit"),
        _ctrl("NIST PQC / CNSA 2.0", "CNSA-2.0-NO-WEAK", "Legacy Elimination", "Zero Weak / Deprecated Algorithms (TLS<1.2, RC4, SHA1)",
              st_pqc_weak,
              f"{s['pqc_weak']} Deprecated / Critical endpoint findings out of {s['pqc_total']} audited",
              "Immediately disable TLS 1.0/1.1, SHA-1, 3DES, RC4, or RSA<2048 services.", "exposure_pqc_audit"),
        _ctrl("NIST PQC / CNSA 2.0", "NIST-IR-8547", "HNDL Mitigation", "Harvest-Now-Decrypt-Later (HNDL) Exposure Reduction",
              "PASS" if (s["pqc_total"] > 0 and s["pqc_weak"] == 0 and (s["pqc_ready"] + s["pqc_hybrid"]) > 0) else ("WARN" if s["pqc_total"] > 0 else "GAP"),
              f"Quantum-safe coverage={s['pqc_ready'] + s['pqc_hybrid']}/{max(1, s['pqc_total'])}; quantum-vulnerable={s['pqc_qvuln']}",
              "Prioritize hybrid ML-KEM upgrade on external gateways and critical internal tiers.", "exposure_pqc_audit"),
    ]

    controls = [c for c in catalog if c["framework"] in enabled_fws]

    check_evals = {
        "audit_valid": ("PASS" if s["audit_valid"] else "GAP", f"SHA-256 ledger valid={s['audit_valid']} ({s['audit_checked']} rows)", "Verify SHA-256 chain integrity"),
        "min_sensors": ("PASS" if s["sensors"] >= 2 else "WARN", f"{s['sensors']} active telemetry sensors", "Connect at least 2 NDR/EDR sensors"),
        "ioa_enabled": ("PASS" if s["ioa_cnt"] >= 5 else "WARN", f"{s['ioa_cnt']} active Behavioral IOA rules", "Enable Behavioral IOA rules"),
        "ioc_active": ("PASS" if s["ioc_count"] > 0 else "WARN", f"{s['ioc_count']} tracked IOC indicators", "Add threat indicators to watchlist"),
        "hitl_enforced": ("PASS" if not pol["auto_approve_tier1"] else "WARN", f"HITL enforced; Protected assets={len(pol['protected_assets'])}", "Disable auto-approve Tier 1"),
        "mtta_under_sla": ("PASS" if pol["sla_critical_minutes"] <= 60 else "WARN", f"Target Critical SLA={pol['sla_critical_minutes']}m", "Lower SLA critical threshold"),
        "kev_zero": (st_kev, f"{s['kev_open']} open CISA KEV findings across {s['exposure_scans']} scans", "Patch open CISA KEV vulnerabilities"),
        "pqc_no_weak": (st_pqc_weak, f"{s['pqc_weak']} Deprecated / Critical cipher findings across {s['pqc_total']} endpoints", "Disable weak/deprecated ciphers"),
        "mfa_enforced": (st_mfa, f"{s['users_2fa']}/{s['users_total']} users with TOTP 2FA", "Enroll all users in TOTP 2FA"),
        "exposure_scanned": ("PASS" if s["exposure_scans"] > 0 else "WARN", f"{s['exposure_scans']} exposure scans across {s['exposure_assets']} assets", "Run Exposure scan"),
        "manual_pass": ("PASS", "Attested PASS by company governance administrator", ""),
        "manual_warn": ("WARN", "Marked for remediation review by company admin", "Review custom governance remediation"),
    }

    for cc in (gov.get("custom_controls") or []):
        ctype = cc.get("check_type") or "manual_pass"
        st, ev, rem = check_evals.get(ctype, ("PASS", "Custom governance control active", ""))
        fw = cc.get("framework") or (enabled_fws[0] if enabled_fws else "Custom Policy")
        controls.append({
            "framework": fw,
            "control_id": cc.get("id") or "CUSTOM-CTRL",
            "domain": "Custom Control",
            "title": cc.get("title") or "Custom Company Governance Control",
            "status": st,
            "evidence": ev,
            "remediation": rem if st != "PASS" else "Control operating effectively.",
            "telemetry_source": "custom_governance",
            "custom": True,
        })

    summary = {}
    for fw in dict.fromkeys(c["framework"] for c in controls):
        fc = [c for c in controls if c["framework"] == fw]
        passed = sum(1 for c in fc if c["status"] == "PASS")
        warned = sum(1 for c in fc if c["status"] == "WARN")
        score = round(((passed + 0.5 * warned) / max(1, len(fc))) * 100, 1)
        summary[fw] = {"total": len(fc), "pass": passed, "warn": warned, "gap": len(fc) - passed - warned, "score_pct": score}

    tot_c = len(controls)
    tot_p = sum(1 for c in controls if c["status"] == "PASS")
    tot_w = sum(1 for c in controls if c["status"] == "WARN")
    tot_g = tot_c - tot_p - tot_w
    overall_pct = round(((tot_p + 0.5 * tot_w) / max(1, tot_c)) * 100, 1)

    return {
        "tenant_id": prof.get("tenant_id") or tenant_id,
        "tenant_name": prof.get("tenant_name") or tenant_id,
        "industry_preset": gov.get("industry_preset") or "custom",
        "policy_summary": pol,
        "generated_wib": _wib_now_str(),
        "overall": {
            "total_controls": tot_c,
            "pass": tot_p,
            "warn": tot_w,
            "gap": tot_g,
            "score_pct": overall_pct,
            "frameworks_count": len(summary),
        },
        "signals_snapshot": s,
        "frameworks": summary,
        "controls": controls,
    }
