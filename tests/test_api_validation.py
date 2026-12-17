import json

import api.deps as deps
import app as backend_app
import rastro_auth
import rtr_engine


def _setup_isolated_env(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "policy": {"safe_stop": False, "require_two_person_rtr": True},
                "rbac": {
                    "admin": {"role": "containment_approver", "tenants": ["*"]},
                    "approver2": {"role": "containment_approver", "tenants": ["*"]},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(deps, "CONFIG_PATH", str(cfg_path))
    monkeypatch.setattr(deps, "AUDIT_LOCK", str(tmp_path / "audit.lock"))
    monkeypatch.setattr(deps, "ch_query", lambda *_a, **_kw: {"data": []})
    monkeypatch.setattr(deps, "ch_insert", lambda *_a, **_kw: True)
    monkeypatch.setattr(deps, "append_audit", lambda *_a, **_kw: "hash123")
    monkeypatch.setattr(rastro_auth, "AUTH_DB_PATH", str(tmp_path / "auth.db"))
    monkeypatch.setattr(rtr_engine, "RTR_SESSIONS_DIR", str(tmp_path / "sessions"))
    monkeypatch.setattr(rtr_engine, "RTR_JOBS_DIR", str(tmp_path / "jobs"))
    monkeypatch.setattr(rtr_engine, "RTR_STATUS_PATH", str(tmp_path / "rtr_status.json"))
    monkeypatch.setenv("RASTRO_RTR_APPROVALS_DB", str(tmp_path / "rtr_approvals.db"))
    monkeypatch.setattr(
        rtr_engine,
        "list_edr_agents",
        lambda _c: {"sensors": [{"id": "000", "name": "core", "ip": "10.100.31.111", "platform": "ubuntu", "os": "Ubuntu", "is_core": True}]},
    )

    deps._AUTH_INITIALIZED = False
    rastro_auth.ensure_auth_db(default_admin_pass="StrongAdmin!2026")
    rastro_auth.create_user("approver2", "StrongApprover!2026", "containment_approver", ["*"])


def test_pydantic_422_and_four_eyes_api_endpoints(tmp_path, monkeypatch):
    _setup_isolated_env(tmp_path, monkeypatch)
    client = backend_app.app.test_client()

    # Pydantic validation error returns 422 on missing password
    r_bad_login = client.post("/rastro-api/auth/login", json={"username": "admin"})
    assert r_bad_login.status_code == 422
    assert r_bad_login.get_json()["error"] == "Invalid request payload"

    # Authenticate as admin
    r_ok_login = client.post("/rastro-api/auth/login", json={"username": "admin", "password": "StrongAdmin!2026"})
    assert r_ok_login.status_code == 200

    # Empty RTR command triggers Pydantic 422
    r_bad_rtr = client.post("/rastro-api/rtr/exec", json={"sensor_id": "000", "command": ""})
    assert r_bad_rtr.status_code == 422

    # Destructive RTR command returns PENDING_SECOND_APPROVAL
    r_req = client.post("/rastro-api/rtr/exec", json={"sensor_id": "000", "command": "run id"})
    assert r_req.status_code == 200
    body = r_req.get_json()
    assert body["requires_approval"] is True
    apr_id = body["approval_request"]["id"]

    # List approvals shows the pending record
    r_list = client.get("/rastro-api/rtr/approvals?status=PENDING")
    assert r_list.status_code == 200
    assert any(a["id"] == apr_id for a in r_list.get_json()["approvals"])

    # Admin self-approval must be rejected with 403
    r_self = client.post(f"/rastro-api/rtr/approvals/{apr_id}/decide", json={"decision": "approve", "note": "self"})
    assert r_self.status_code == 403

    # Log in as second approver and approve cleanly
    client.post("/rastro-api/auth/login", json={"username": "approver2", "password": "StrongApprover!2026"})
    r_app2 = client.post(f"/rastro-api/rtr/approvals/{apr_id}/decide", json={"decision": "approve", "note": "peer ok"})
    assert r_app2.status_code == 200
    assert r_app2.get_json()["approval"]["status"] == "APPROVED"
