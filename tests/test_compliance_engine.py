import agent_studio as ag
import compliance_engine as ce
import reports_engine as re_mod


def _make_ch_query(overrides=None):
    data_map = {
        "FROM rastrosoc.alerts": [{"total": 240, "sensors": 3, "alerts_24h": 45, "ndr_cnt": 100, "edr_cnt": 110, "cloud_cnt": 30}],
        "FROM (SELECT source_ip, argMax(status": [{"online_cnt": 3, "silent_cnt": 0, "total_hb": 3}],
        "FROM rastrosoc.cases FINAL": [{"total_cases": 2, "open_cases": 1}],
        "FROM rastrosoc.ioc_watchlist FINAL": [{"c": 5}],
        "FROM rastrosoc.correlated_incidents FINAL": [{"c": 4}],
        "FROM rastrosoc.approval_queue FINAL": [{"total": 3, "pending": 0, "decided": 3}],
        "FROM rastrosoc.rtr_commands": [{"c": 4}],
        "FROM rastrosoc.playbook_runs": [{"c": 2}],
        "FROM rastrosoc.rag_documents FINAL": [{"c": 3}],
        "FROM rastrosoc.exposure_assets FINAL": [{"assets": 3, "avg_posture": 92.0, "asset_kevs": 0}],
        "FROM rastrosoc.exposure_findings FINAL": [{"open_cnt": 2, "crit_open": 0, "kev_open": 0, "resolved_cnt": 6}],
        "FROM rastrosoc.exposure_scans": [{"c": 4}],
        "FROM rastrosoc.exposure_drifts": [{"c": 0}],
        "FROM rastrosoc.cwpp_workloads FINAL": [{"workloads": 5, "high_risk": 0}],
        "FROM rastrosoc.exposure_pqc_audit FINAL": [{"total": 4, "ready_cnt": 1, "hybrid_cnt": 2, "qvuln_cnt": 1, "weak_cnt": 0, "avg_score": 82.5}],
    }
    if overrides:
        data_map.update(overrides)

    def ch_query(sql, params=None):
        for key, rows in data_map.items():
            if key in sql:
                return {"data": rows}
        return {"data": []}

    return ch_query


def _healthy_cfg():
    return {
        "ioa_rules": [{"id": f"IOA-{i}", "enabled": True} for i in range(6)],
        "correlation_rules": [{"id": f"CORR-{i}", "enabled": True} for i in range(6)],
        "policy": {
            "phase_mode": "phase2_pilot",
            "safe_stop": False,
            "protected_assets": ["10.100.31.111"],
            "rules": [{"id": f"PG-{i}", "enabled": True} for i in range(10)],
        },
        "seams": [{"id": "s1", "enabled": True}, {"id": "s2", "enabled": True}],
        "mcp_servers": [{"id": "m1", "enabled": True}],
        "rbac": {"admin": {"role": "containment_approver"}, "analyst": {"role": "tier1_analyst"}},
        "threat_intel": {"virustotal_api_key": "vt-key"},
        "notifications": {"enabled": True},
        "automation": {"auto_retrospect_enabled": True},
        "web_intel": {"enabled": True},
        "finops": {"daily_budget_usd": 10.0},
    }


def test_expanded_matrix_all_11_frameworks_healthy():
    ch = _make_ch_query()
    cfg = _healthy_cfg()
    prof = {
        "tenant_id": "bank-id",
        "tenant_name": "Bank Demo",
        "policy": {
            "phase_mode": "phase2_pilot",
            "auto_approve_tier1": False,
            "require_dual_approval_tier2": True,
            "sla_critical_minutes": 15,
            "max_containment_per_hour": 2,
            "protected_assets": ["10.100.31.111"],
            "daily_budget_usd": 10.0,
            "data_residency": "local_only",
        },
        "governance": {
            "industry_preset": "fsi_banking",
            "enabled_frameworks": list(ce.ALL_FRAMEWORKS),
            "custom_controls": [
                {"id": "CUST-KEV", "framework": "PCI-DSS 4.0", "title": "Zero Open KEV", "check_type": "kev_zero"},
                {"id": "CUST-PQC", "framework": "NIST PQC / CNSA 2.0", "title": "Zero Weak Ciphers", "check_type": "pqc_no_weak"},
            ],
        },
    }
    users = [{"username": "admin", "totp_enabled": True}, {"username": "analyst", "totp_enabled": True}]
    res = ce.evaluate_compliance_matrix(ch, {"summary": {"active_tactics": 6, "active_techniques": 14}}, {"valid": True, "checked": 42}, cfg, tenant_profile=prof, user_list=users)

    assert len(ce.ALL_FRAMEWORKS) == 11
    assert res["overall"]["frameworks_count"] == 11
    assert res["overall"]["total_controls"] == 65  # 63 built-in + 2 custom
    assert res["overall"]["gap"] == 0
    assert res["overall"]["score_pct"] == 100.0
    for ctrl in res["controls"]:
        assert ctrl["status"] == "PASS"
        assert ctrl["evidence"]


def test_degraded_kev_weak_pqc_broken_audit_and_partial_mfa():
    ch = _make_ch_query({
        "FROM rastrosoc.exposure_findings FINAL": [{"open_cnt": 5, "crit_open": 2, "kev_open": 2, "resolved_cnt": 0}],
        "FROM rastrosoc.exposure_pqc_audit FINAL": [{"total": 3, "ready_cnt": 0, "hybrid_cnt": 0, "qvuln_cnt": 1, "weak_cnt": 2, "avg_score": 32.0}],
        "FROM rastrosoc.cwpp_workloads FINAL": [{"workloads": 2, "high_risk": 2}],
    })
    cfg = _healthy_cfg()
    prof = {"policy": {"require_dual_approval_tier2": False, "sla_critical_minutes": 60}, "governance": {"enabled_frameworks": list(ce.ALL_FRAMEWORKS)}}
    users = [{"username": "admin", "totp_enabled": True}, {"username": "analyst", "totp_enabled": False}]

    res = ce.evaluate_compliance_matrix(ch, {"summary": {"active_tactics": 2}}, {"valid": False, "checked": 10}, cfg, tenant_profile=prof, user_list=users)
    by_cid = {(c["framework"], c["control_id"]): c for c in res["controls"]}

    assert by_cid[("NIST PQC / CNSA 2.0", "CNSA-2.0-NO-WEAK")]["status"] == "GAP"
    assert by_cid[("PCI-DSS 4.0", "PCI Req 4")]["status"] == "GAP"
    assert by_cid[("PCI-DSS 4.0", "PCI Req 6")]["status"] == "GAP"
    assert by_cid[("NIST CSF 2.0", "ID.RA")]["status"] == "GAP"
    assert by_cid[("UU PDP 27/2022 & BSSN", "Perban BSSN Log")]["status"] == "GAP"
    assert by_cid[("ISO/IEC 27001:2022", "A.5.17")]["status"] == "WARN"
    assert res["overall"]["gap"] >= 5
    assert "remediation" in by_cid[("PCI-DSS 4.0", "PCI Req 6")]


def test_resilience_on_db_errors_and_caller_parity():
    def broken_ch(sql, params=None):
        raise RuntimeError("ClickHouse unreachable")

    cfg = {"policy": {"phase_mode": "phase1_assist"}}
    res_ag = ag.evaluate_tenant_compliance(broken_ch, {}, {"valid": False, "checked": 0}, cfg, tenant_id="rastro-hq", user_list=[])
    res_rp = re_mod.evaluate_compliance_posture(broken_ch, {}, {"valid": False, "checked": 0}, cfg, tenant_id="rastro-hq")

    assert res_ag["frameworks"].keys() == res_rp["frameworks"].keys()
    assert len(res_ag["controls"]) > 30
    assert res_ag["overall"]["score_pct"] < 50.0
