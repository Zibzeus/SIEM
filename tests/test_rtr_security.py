import rastro_auth
import rtr_engine


def test_rtr_allowlist_and_sanitization(tmp_path, monkeypatch):
    monkeypatch.setattr(rtr_engine, "RTR_SESSIONS_DIR", str(tmp_path / "sessions"))
    monkeypatch.setattr(rtr_engine, "RTR_JOBS_DIR", str(tmp_path / "jobs"))
    monkeypatch.setattr(rtr_engine, "RTR_STATUS_PATH", str(tmp_path / "rtr_status.json"))
    monkeypatch.setenv("RASTRO_RTR_APPROVALS_DB", str(tmp_path / "approvals.db"))

    # Disallowed verb rejected upfront
    ok_bad, msg_bad = rtr_engine.sanitize_rtr_arguments("nc", "-e /bin/sh")
    assert not ok_bad
    assert "BLOCKED_BY_ALLOWLIST" in msg_bad

    # PowerShell / shell injection in structured path/IP/PID rejected
    ok_path, msg_path = rtr_engine.sanitize_rtr_arguments("cat", "/etc/passwd; id")
    assert not ok_path
    assert "BLOCKED_BY_SANITIZER" in msg_path

    ok_ip, _ = rtr_engine.sanitize_rtr_arguments("blockip", "1.2.3.4; whoami")
    assert not ok_ip
    ok_ip_good, ip_clean = rtr_engine.sanitize_rtr_arguments("blockip", "203.0.113.10")
    assert ok_ip_good and ip_clean == "203.0.113.10"

    ok_pid, _ = rtr_engine.sanitize_rtr_arguments("kill", "99999999")
    assert not ok_pid
    ok_pid_good, pid_clean = rtr_engine.sanitize_rtr_arguments("kill", "1234")
    assert ok_pid_good and pid_clean == "1234"

    # Windows PowerShell single quotes properly escaped
    ps_cmd = rtr_engine._translate_shell_command("cd", "C:\\Program Files\\O'Brien", True, {})
    assert "''" in ps_cmd


def test_rtr_four_eyes_principle_and_audit(tmp_path, monkeypatch):
    monkeypatch.setattr(rtr_engine, "RTR_SESSIONS_DIR", str(tmp_path / "sessions"))
    monkeypatch.setattr(rtr_engine, "RTR_JOBS_DIR", str(tmp_path / "jobs"))
    monkeypatch.setattr(rtr_engine, "RTR_STATUS_PATH", str(tmp_path / "rtr_status.json"))
    monkeypatch.setenv("RASTRO_RTR_APPROVALS_DB", str(tmp_path / "approvals.db"))

    monkeypatch.setattr(
        rtr_engine,
        "list_edr_agents",
        lambda _cfg: {"sensors": [{"id": "000", "name": "core", "ip": "10.100.31.111", "platform": "ubuntu", "os": "Ubuntu", "is_core": True}]},
    )

    audits = []
    cfg = {"policy": {"safe_stop": False, "require_two_person_rtr": True}}

    def ch_q(*_a, **_kw):
        return {"data": []}

    def ch_ins(*_a, **_kw):
        return True

    def pol_gate(*_a, **_kw):
        return "ALLOW", "OK"

    def audit(*args, **kwargs):
        audits.append((args, kwargs))

    # Non-allowlisted verb returns BLOCKED_BY_ALLOWLIST & writes audit log
    res_block = rtr_engine.execute_rtr_command(
        cfg, ch_q, ch_ins, pol_gate, audit, "", "000", "arbitrary_evil_verb test", "alice", {"role": "admin"}
    )
    assert res_block["result"]["policy_decision"] == "BLOCKED_BY_ALLOWLIST"
    assert len(audits) == 1

    # Destructive verb (`run`) requires second-person approval
    res_req = rtr_engine.execute_rtr_command(
        cfg, ch_q, ch_ins, pol_gate, audit, "", "000", "run whoami", "alice", {"role": "admin"}
    )
    assert res_req.get("requires_approval") is True
    assert res_req["result"]["policy_decision"] == "PENDING_SECOND_APPROVAL"
    apr_id = res_req["approval_request"]["id"]

    # Self-approval must be rejected
    ok_self, msg_self = rtr_engine.decide_rtr_approval(apr_id, "alice", "containment_approver", "approve")
    assert not ok_self
    assert "four-eyes" in msg_self.lower()

    # Tier1 analyst lacks authority to approve
    ok_t1, _ = rtr_engine.decide_rtr_approval(apr_id, "bob", "tier1_analyst", "approve")
    assert not ok_t1

    # Different containment_approver approves successfully
    ok_bob, upd = rtr_engine.decide_rtr_approval(apr_id, "bob", "containment_approver", "approve", "verified change")
    assert ok_bob and upd["status"] == "APPROVED"

    # Now alice executes with approval_id
    res_exec = rtr_engine.execute_rtr_command(
        cfg, ch_q, ch_ins, pol_gate, audit, res_req["session"]["session_id"], "000", "run whoami", "alice", {"role": "admin"}, approval_id=apr_id
    )
    assert "ALLOW_FOUR_EYES" in res_exec["result"]["policy_decision"]
    assert res_exec["result"]["exit_code"] == 0

    # Reusing already consumed approval_id fails
    res_replay = rtr_engine.execute_rtr_command(
        cfg, ch_q, ch_ins, pol_gate, audit, res_req["session"]["session_id"], "000", "run whoami", "alice", {"role": "admin"}, approval_id=apr_id
    )
    assert res_replay["result"]["policy_decision"] == "BLOCKED_FOUR_EYES"

    # Helper sanity
    ok_fe, _ = rastro_auth.can_approve_four_eyes("alice", "alice", "admin")
    assert not ok_fe
