import rastro_auth


def test_auth_lifecycle_and_four_eyes(tmp_path, monkeypatch):
    monkeypatch.setattr(rastro_auth, "AUTH_DB_PATH", str(tmp_path / "auth.db"))
    rastro_auth.ensure_auth_db(default_admin_pass="StrongAdmin!2026")

    assert rastro_auth.authenticate_basic("admin", "StrongAdmin!2026") == "admin"
    assert rastro_auth.authenticate_basic("admin", "WrongPassword") is None

    tok = rastro_auth.create_session("admin", ip="127.0.0.1", ua="pytest", ttl_sec=60)
    assert rastro_auth.validate_session(tok) == "admin"
    rastro_auth.revoke_session(tok)
    assert rastro_auth.validate_session(tok) is None

    ok_create, created = rastro_auth.create_user(
        "analyst1", "StrongAnalyst!2026", "tier1_analyst", ["rastro-hq"], department="SOC"
    )
    assert ok_create and created["username"] == "analyst1"

    assert rastro_auth.can_approve_four_eyes("analyst1", "admin", "containment_approver")[0] is True
    assert rastro_auth.can_approve_four_eyes("analyst1", "analyst1", "containment_approver")[0] is False
    assert rastro_auth.can_approve_four_eyes("admin", "analyst1", "tier1_analyst")[0] is False
