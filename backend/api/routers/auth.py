#!/usr/bin/env python3
"""RastroSOC API Router: auth."""
from flask import Blueprint, jsonify, render_template, request

from api.deps import (
    DEFAULT_RBAC,
    DEFAULT_TENANTS,
    INGESTOR_METRICS_URL,
    PROTECTED_USERS,
    SYSTEM_SERVICE_USERS,
    VALID_RBAC_ROLES,
    _cache_get,
    _cache_set,
    _ensure_native_auth,
    _get_ch_session,
    _parse_tenants_list,
    _verify_audit_chain,
    ai_models,
    append_audit,
    apply_settings_update,
    call_llm_metered,
    ch_query,
    check_budget_status,
    connector_auth,
    dispatch_notifications,
    has_permission,
    json,
    load_config,
    mask_cfg_view,
    nats_bus,
    rastro_auth,
    re,
    require_auth,
    resolve_user_rbac,
    save_config,
    secrets,
    utc_str_to_wib,
    verify_user_request
)
from api.schemas import (
    ChangePasswordRequest,
    LoginRequest,
    UserCreateRequest,
    parse_payload
)

bp = Blueprint("auth", __name__)

@bp.route("/rastro-api/auth/login", methods=["POST"])
@bp.route("/auth/login", methods=["POST"])
def native_login_endpoint():
    cfg = load_config()
    _ensure_native_auth(cfg)
    body = request.get_json(silent=True) or {}
    parsed = parse_payload(LoginRequest, body)
    uname = parsed.username
    pw = parsed.password
    totp_in = parsed.totp_code
    ip = (request.headers.get("X-Real-IP") or request.remote_addr or "unknown").split(",")[0].strip()
    rl_key = f"{ip}:{uname.lower()}"

    allowed, wait_sec = rastro_auth.check_rate_limit(rl_key)
    if not allowed:
        return jsonify({"ok": False, "error": f"Terlalu banyak percobaan login gagal. Coba lagi dalam {wait_sec} detik."}), 429

    u = rastro_auth.get_user(uname, include_secrets=True)
    if not u or not rastro_auth.verify_password(pw, u.get("pw_hash", "")):
        fails, lock_s = rastro_auth.record_login_fail(rl_key)
        append_audit("auth_login", uname or "unknown", "human", "login_failed", target=ip, policy_decision="DENY", details={"fails": fails})
        msg = f"Akun terkunci sementara {lock_s}s." if lock_s else "Username atau password salah."
        return jsonify({"ok": False, "error": msg}), 401

    if u.get("totp_enabled") and u.get("totp_secret"):
        if not totp_in:
            return jsonify({"ok": False, "mfa_required": True, "username": u["username"]}), 200
        if not rastro_auth.verify_totp(u["totp_secret"], totp_in, window=1):
            rastro_auth.record_login_fail(rl_key)
            append_audit("auth_login", u["username"], "human", "mfa_failed", target=ip, policy_decision="DENY")
            return jsonify({"ok": False, "mfa_required": True, "error": "Kode TOTP 6-digit salah atau kadaluwarsa."}), 401

    rastro_auth.clear_login_fail(rl_key)
    tok = rastro_auth.create_session(u["username"], ip=ip, ua=request.headers.get("User-Agent", ""))
    append_audit("auth_login", u["username"], "human", "login_success", target=ip, policy_decision="ALLOW", details={"totp": bool(u.get("totp_enabled"))})
    resp = jsonify({
        "ok": True,
        "username": u["username"],
        "role": u["role"],
        "tenants": u["tenants"],
        "totp_enabled": bool(u.get("totp_enabled")),
    })
    is_https = request.is_secure or (request.headers.get("X-Forwarded-Proto", "").lower() == "https")
    resp.set_cookie("rastro_session", tok, max_age=86400, httponly=True, samesite="Lax", secure=is_https, path="/")
    return resp


@bp.route("/rastro-api/auth/logout", methods=["POST"])
@bp.route("/api/v1/auth/logout", methods=["POST"])
def native_logout_endpoint():
    cookie = request.cookies.get("rastro_session")
    if cookie:
        rastro_auth.revoke_session(cookie)
    resp = jsonify({"ok": True})
    resp.delete_cookie("rastro_session", path="/")
    return resp


@bp.route("/rastro-api/auth/me")
@require_auth(is_api=True)
def auth_me_endpoint():
    cfg = load_config()
    u = rastro_auth.get_user(request.rastro_user)
    if not u:
        return jsonify({"error": "User not found"}), 404
    return jsonify({"ok": True, "user": u, "rbac": resolve_user_rbac(request.rastro_user, cfg)})


@bp.route("/rastro-api/auth/change-password", methods=["POST"])
@require_auth(is_api=True)
def auth_change_pw_endpoint():
    body = request.get_json(silent=True) or {}
    parsed = parse_payload(ChangePasswordRequest, body)
    cur_pw = parsed.current_password
    new_pw = parsed.new_password
    u = rastro_auth.get_user(request.rastro_user, include_secrets=True)
    if not u or not rastro_auth.verify_password(cur_pw, u.get("pw_hash", "")):
        return jsonify({"error": "Password saat ini salah."}), 401
    ok, res = rastro_auth.update_user(request.rastro_user, password=new_pw)
    if not ok:
        return jsonify({"error": res}), 400
    append_audit("user_mgmt", request.rastro_user, "human", "change_own_password", target=request.rastro_user, policy_decision="ALLOW")
    return jsonify({"ok": True})


@bp.route("/rastro-api/auth/2fa/setup", methods=["POST"])
@require_auth(is_api=True)
def auth_2fa_setup():
    sec = rastro_auth.generate_totp_secret()
    rastro_auth.set_totp_pending(request.rastro_user, sec)
    uri = rastro_auth.build_otpauth_uri(request.rastro_user, sec, issuer="RastroSOC")
    qr_svg = rastro_auth.render_qr_svg(uri)
    return jsonify({"ok": True, "secret": sec, "otpauth_uri": uri, "qr_svg": qr_svg})


@bp.route("/rastro-api/auth/2fa/enable", methods=["POST"])
@require_auth(is_api=True)
def auth_2fa_enable():
    body = request.get_json(silent=True) or {}
    code = str(body.get("code") or "").strip()
    ok, msg = rastro_auth.enable_totp(request.rastro_user, code)
    if not ok:
        return jsonify({"error": msg}), 400
    append_audit("user_mgmt", request.rastro_user, "human", "mfa_enable", target=request.rastro_user, policy_decision="ALLOW")
    return jsonify({"ok": True, "totp_enabled": True})


@bp.route("/rastro-api/auth/2fa/disable", methods=["POST"])
@require_auth(is_api=True)
def auth_2fa_disable():
    body = request.get_json(silent=True) or {}
    pw = str(body.get("password") or "")
    code = str(body.get("code") or "").strip()
    u = rastro_auth.get_user(request.rastro_user, include_secrets=True)
    if not u:
        return jsonify({"error": "User not found"}), 404
    verified = (pw and rastro_auth.verify_password(pw, u.get("pw_hash", ""))) or (code and rastro_auth.verify_totp(u.get("totp_secret", ""), code))
    if not verified:
        return jsonify({"error": "Masukkan password akun atau kode TOTP yang valid untuk menonaktifkan 2FA."}), 401
    rastro_auth.disable_totp(request.rastro_user)
    append_audit("user_mgmt", request.rastro_user, "human", "mfa_disable", target=request.rastro_user, policy_decision="ALLOW")
    return jsonify({"ok": True, "totp_enabled": False})


@bp.route("/rastro/login")
def login_page():
    return render_template("login.html")


@bp.route("/rastro/")
@require_auth(is_api=False)
def index():
    return render_template("index.html", user=request.rastro_user)


@bp.route("/rastro-api/health")
def health():
    cached_counts = _cache_get("health:counts", 3.0)
    ch_ok = False
    if cached_counts is not None:
        alerts_count, pending_approvals, open_cases, ch_ok = cached_counts
    else:
        alerts_count = 0
        pending_approvals = 0
        open_cases = 0
        try:
            alerts_count = int((ch_query("SELECT count() AS c FROM rastrosoc.alerts").get("data") or [{}])[0].get("c", 0))
            pending_approvals = int((ch_query("SELECT count() AS c FROM rastrosoc.approval_queue FINAL WHERE status = 'PENDING' AND expires_at > now('UTC')").get("data") or [{}])[0].get("c", 0))
            open_cases = int((ch_query("SELECT count() AS c FROM rastrosoc.cases FINAL WHERE status IN ('OPEN','INVESTIGATING','CONTAINED')").get("data") or [{}])[0].get("c", 0))
            ch_ok = True
            _cache_set("health:counts", (alerts_count, pending_approvals, open_cases, True))
        except Exception:
            open_cases = 0

    storage_comp = _cache_get("health:storage_comp", 30.0)
    if storage_comp is None and ch_ok:
        try:
            sr = (ch_query(
                "SELECT sum(data_uncompressed_bytes) AS raw_b, sum(data_compressed_bytes) AS disk_b "
                "FROM system.parts WHERE database = 'rastrosoc' AND table = 'alerts' AND active = 1"
            ).get("data") or [{}])[0]
            raw_b = float(sr.get("raw_b") or 0.0)
            disk_b = float(sr.get("disk_b") or 0.0)
            storage_comp = {
                "raw_mb": round(raw_b / (1024 * 1024), 2),
                "disk_mb": round(disk_b / (1024 * 1024), 2),
                "ratio": round(raw_b / max(disk_b, 1.0), 2) if raw_b else 0.0,
            }
            _cache_set("health:storage_comp", storage_comp)
        except Exception:
            storage_comp = {}

    cfg = load_config()
    budget = _cache_get("health:budget", 4.0)
    if budget is None:
        budget = check_budget_status(cfg) if ch_ok else {}
        _cache_set("health:budget", budget)

    cur_user = verify_user_request()
    ing_metrics = _cache_get("health:ing_metrics", 3.0)
    if ing_metrics is None:
        ing_metrics = {}
        try:
            mr = _get_ch_session().get(INGESTOR_METRICS_URL, timeout=0.4)
            if mr.status_code == 200:
                ing_metrics = mr.json()
        except Exception:
            pass
        _cache_set("health:ing_metrics", ing_metrics)

    return jsonify({
        "ok": True,
        "clickhouse": ch_ok,
        "auth_mode": "native_sqlite_bcrypt",
        "alerts_count": alerts_count,
        "pending_approvals": pending_approvals,
        "open_cases": open_cases,
        "storage_compression": storage_comp or {},
        "ai_enabled": bool((cfg.get("ai") or {}).get("enabled")),
        "ai_model": (cfg.get("ai") or {}).get("model", ""),
        "phase_mode": (cfg.get("policy") or {}).get("phase_mode", "phase2_pilot"),
        "safe_stop": bool((cfg.get("policy") or {}).get("safe_stop")),
        "budget": budget,
        "ingestor_metrics": ing_metrics,
        "nats": nats_bus.nats_health(),
        "rbac": resolve_user_rbac(cur_user, cfg) if cur_user else None,
        "tenants": [{"id": t["id"], "name": t["name"]} for t in (cfg.get("tenants") or DEFAULT_TENANTS)],
    })


@bp.route("/rastro-api/audit")
@require_auth(is_api=True)
def get_audit():
    res = ch_query(
        "SELECT seq, toString(al.ts) AS ts, event_type, actor, agent_name, action, target, policy_decision, prompt_hash, evidence_refs, details_json, prev_hash, entry_hash "
        "FROM rastrosoc.audit_ledger AS al ORDER BY seq DESC LIMIT 80"
    )
    entries = res.get("data") or []
    for e in entries:
        e["ts_wib"] = utc_str_to_wib(e.get("ts"))
    return jsonify({"entries": entries})


@bp.route("/rastro-api/audit/verify")
@require_auth(is_api=True)
def verify_audit():
    return jsonify(_verify_audit_chain())


@bp.route("/rastro-api/auth/test-connector", methods=["POST"])
@require_auth(is_api=True)
def test_connector_auth_inline():
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    cid = str(body.get("id") or "").strip()
    existing = next((s for s in (cfg.get("seams") or []) if s.get("id") == cid), None)
    if not existing:
        existing = next((s for s in (cfg.get("mcp_servers") or []) if s.get("id") == cid), None)
    if not existing:
        existing = next((c for c in (cfg.get("response_connectors") or []) if c.get("id") == cid), None)
    raw_auth = body.get("auth") if isinstance(body.get("auth"), dict) else None
    ex_auth = (existing or {}).get("auth") if isinstance((existing or {}).get("auth"), dict) else None
    leg_tok = str(body.get("api_key") or body.get("auth_token") or "")
    if (leg_tok.startswith("****") or leg_tok == "__KEEP__") and existing:
        leg_tok = existing.get("api_key") or existing.get("auth_token") or ""
    eff_auth = connector_auth.normalize_auth_config(
        raw_auth, existing_auth=ex_auth, legacy_auth_type=body.get("auth_type", ""), legacy_api_key=leg_tok
    )
    tmp_cfg = {**body, "id": cid or "inline-test", "auth": eff_auth}
    return jsonify(connector_auth.test_auth_flow(tmp_cfg))


@bp.route("/rastro-api/tenants", methods=["GET", "POST"])
@require_auth(is_api=True)
def tenants_endpoint():
    cfg = load_config()
    tenants = list(cfg.get("tenants") or DEFAULT_TENANTS)
    if request.method == "GET":
        return jsonify({"tenants": tenants})
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "manage_settings"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    tid = re.sub(r"[^a-z0-9_-]", "", str(body.get("id") or "").lower().strip())
    if not tid:
        tid = re.sub(r"[^a-z0-9]+", "-", str(body.get("name") or "tenant").lower()).strip("-")[:20] or "tenant"
    cidrs = body.get("cidrs")
    if isinstance(cidrs, str):
        cidrs = [x.strip() for x in cidrs.split(",") if x.strip()]
    rec = {
        "id": tid,
        "name": str(body.get("name") or tid),
        "cidrs": cidrs or ["10.0.0.0/8"],
        "sla_minutes": int(body.get("sla_minutes") or 60),
        "contact_email": str(body.get("contact_email") or "soc@rastro.local"),
    }
    cfg["tenants"] = [rec if t["id"] == tid else t for t in tenants] if any(t["id"] == tid for t in tenants) else tenants + [rec]
    save_config(cfg)
    append_audit("mssp_tenants", request.rastro_user, "human", "upsert_tenant", target=tid, policy_decision="ALLOW")
    return jsonify({"ok": True, "tenant": rec})


@bp.route("/rastro-api/tenants/<tid>", methods=["DELETE"])
@require_auth(is_api=True)
def delete_tenant_endpoint(tid):
    cfg = load_config()
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "manage_settings"):
        return jsonify({"error": "RBAC forbidden"}), 403
    if tid == "rastro-hq":
        return jsonify({"error": "Cannot delete default tenant"}), 400
    cfg["tenants"] = [t for t in (cfg.get("tenants") or DEFAULT_TENANTS) if t["id"] != tid]
    save_config(cfg)
    return jsonify({"ok": True})


@bp.route("/rastro-api/rbac", methods=["GET", "POST"])
@require_auth(is_api=True)
def rbac_endpoint():
    cfg = load_config()
    rbac = dict(cfg.get("rbac") or DEFAULT_RBAC)
    if request.method == "GET":
        return jsonify({"rbac": rbac, "current_user": resolve_user_rbac(request.rastro_user, cfg)})
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "manage_settings"):
        return jsonify({"error": "RBAC forbidden"}), 403
    body = request.get_json(silent=True) or {}
    uname = str(body.get("username") or "").strip()
    role = str(body.get("role") or "tier1_analyst").strip()
    tenants = body.get("tenants")
    if isinstance(tenants, str):
        tenants = [x.strip() for x in tenants.split(",") if x.strip()]
    if not uname:
        return jsonify({"error": "username required"}), 400
    rbac[uname] = {"role": role, "tenants": tenants or ["rastro-hq"]}
    cfg["rbac"] = rbac
    save_config(cfg)
    append_audit("mssp_rbac", request.rastro_user, "human", "update_rbac", target=uname, policy_decision="ALLOW", details=rbac[uname])
    return jsonify({"ok": True, "rbac": rbac})


@bp.route("/rastro-api/users", methods=["GET", "POST"])
@require_auth(is_api=True)
def users_endpoint():
    cfg = load_config()
    _ensure_native_auth(cfg)
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "manage_settings"):
        return jsonify({"error": "RBAC forbidden: requires containment_approver"}), 403
    rbac = dict(cfg.get("rbac") or DEFAULT_RBAC)

    if request.method == "GET":
        users = rastro_auth.list_users(current_user=request.rastro_user)
        return jsonify(
            {
                "ok": True,
                "users": users,
                "roles": sorted(VALID_RBAC_ROLES),
                "tenants": [t["id"] for t in (cfg.get("tenants") or DEFAULT_TENANTS)],
            }
        )

    body = request.get_json(silent=True) or {}
    parsed = parse_payload(UserCreateRequest, body)
    uname = parsed.username
    password = parsed.password
    role = parsed.role
    department = parsed.department or "SOC"
    description = parsed.description
    tenants = _parse_tenants_list(parsed.tenants, role)

    if not re.match(r"^[a-zA-Z0-9._-]{3,32}$", uname):
        return jsonify({"error": "Username must be 3-32 chars (letters, digits, ., _, -)"}), 400
    if uname.lower() in PROTECTED_USERS:
        return jsonify({"error": f"Username '{uname}' is reserved"}), 400

    ok, res = rastro_auth.create_user(uname, password, role, tenants, department, description)
    if not ok:
        code = 409 if "already exists" in str(res).lower() else 400
        return jsonify({"error": res}), code

    rbac[uname] = {"role": role, "tenants": tenants, "department": department, "description": description or f"RastroSOC {role}"}
    cfg["rbac"] = rbac
    save_config(cfg)
    append_audit(
        "user_mgmt",
        request.rastro_user,
        "human",
        "create_user",
        target=uname,
        policy_decision="ALLOW",
        details={"role": role, "tenants": tenants, "department": department},
    )
    return jsonify({"ok": True, **res}), 201


@bp.route("/rastro-api/users/<username>", methods=["PUT", "DELETE"])
@require_auth(is_api=True)
def user_detail_endpoint(username):
    cfg = load_config()
    _ensure_native_auth(cfg)
    if not has_permission(resolve_user_rbac(request.rastro_user, cfg), "manage_settings"):
        return jsonify({"error": "RBAC forbidden: requires containment_approver"}), 403
    uname = str(username or "").strip()
    if not re.match(r"^[a-zA-Z0-9._-]{1,32}$", uname):
        return jsonify({"error": "Invalid username"}), 400
    if uname.lower() in SYSTEM_SERVICE_USERS:
        return jsonify({"error": "System service account cannot be modified"}), 403
    rbac = dict(cfg.get("rbac") or DEFAULT_RBAC)

    if request.method == "DELETE":
        if uname.lower() in PROTECTED_USERS:
            return jsonify({"error": "System user cannot be deleted"}), 403
        if uname == request.rastro_user:
            return jsonify({"error": "Cannot delete your own active account"}), 400
        deleted = rastro_auth.delete_user(uname)
        if not deleted:
            return jsonify({"error": f"User '{uname}' not found"}), 404
        rbac.pop(uname, None)
        cfg["rbac"] = rbac
        save_config(cfg)
        append_audit("user_mgmt", request.rastro_user, "human", "delete_user", target=uname, policy_decision="ALLOW")
        return jsonify({"ok": True, "deleted": uname})

    body = request.get_json(silent=True) or {}
    new_pw = str(body.get("password") or "")
    reset_2fa = bool(body.get("reset_2fa", False))
    if new_pw and uname == "admin":
        return jsonify({"error": "Gunakan tab Change My Password untuk mengubah password akun admin yang sedang login."}), 400

    ok, res = rastro_auth.update_user(
        uname,
        role=str(body.get("role")).strip() if body.get("role") else None,
        tenants=body.get("tenants") if "tenants" in body else None,
        department=body.get("department") if "department" in body else None,
        description=body.get("description") if "description" in body else None,
        password=new_pw or None,
        reset_2fa=reset_2fa,
    )
    if not ok:
        return jsonify({"error": res}), 404 if "not found" in str(res).lower() else 400

    rbac[uname] = {"role": res["role"], "tenants": res["tenants"], "department": res["department"], "description": f"RastroSOC {res['role']}"}
    cfg["rbac"] = rbac
    save_config(cfg)
    append_audit(
        "user_mgmt",
        request.rastro_user,
        "human",
        "reset_password_and_update" if new_pw else "update_user",
        target=uname,
        policy_decision="ALLOW",
        details={"role": res["role"], "tenants": res["tenants"], "department": res["department"], "password_changed": bool(new_pw), "totp_reset": reset_2fa},
    )
    return jsonify({"ok": True, **res})


@bp.route("/rastro-api/settings", methods=["GET", "POST"])
@require_auth(is_api=True)
def settings_endpoint():
    cfg = load_config()
    if request.method == "GET":
        return jsonify(mask_cfg_view(cfg))
    incoming = request.get_json(silent=True) or {}
    apply_settings_update(cfg, incoming)
    save_config(cfg)
    append_audit("settings_update", request.rastro_user, "human", "update_settings", target="config.json", policy_decision="ALLOW")
    return jsonify({"ok": True, "saved": True})


@bp.route("/rastro-api/settings/rotate-mcp-token", methods=["POST"])
@require_auth(is_api=True)
def rotate_mcp_token():
    cfg = load_config()
    cfg["mcp_api_token"] = secrets.token_hex(24)
    save_config(cfg)
    append_audit("mcp_token_rotate", request.rastro_user, "human", "rotate_mcp_token", target="mcp", policy_decision="ALLOW")
    return jsonify({"ok": True, "mcp_api_token": cfg["mcp_api_token"]})


@bp.route("/rastro-api/settings/test-ai", methods=["POST"])
@require_auth(is_api=True)
def test_ai():
    cfg = load_config()
    body = request.get_json(silent=True) or {}
    slot = str(body.get("slot") or "default").strip()
    test_cfg = json.loads(json.dumps(cfg))

    ai_cfg = test_cfg.setdefault("ai", {})
    port = test_cfg.setdefault("portfolio", {})
    if slot == "frontier":
        fr = port.setdefault("frontier", {})
        if body.get("base_url"):
            fr["base_url"] = str(body["base_url"]).strip()
        sv = str(body.get("api_key") or "").strip()
        if sv and not sv.startswith("****"):
            fr["api_key"] = sv
        if body.get("model"):
            fr["model"] = str(body["model"]).strip()
        target_base = str(fr.get("base_url") or ai_cfg.get("base_url") or "").strip()
        target_key = str(fr.get("api_key") or ai_cfg.get("api_key") or "").strip()
        target_model = str(fr.get("model") or ai_cfg.get("model") or "").strip()
        call_slot = "frontier"
    elif slot == "local_private":
        loc = port.setdefault("local_private", {})
        loc["enabled"] = True
        if body.get("base_url"):
            loc["base_url"] = str(body["base_url"]).strip()
        sv = str(body.get("api_key") or "").strip()
        if sv and not sv.startswith("****"):
            loc["api_key"] = sv
        if body.get("model"):
            loc["model"] = str(body["model"]).strip()
        target_base = str(loc.get("base_url") or "").strip()
        target_key = str(loc.get("api_key") or "").strip()
        target_model = str(loc.get("model") or "").strip()
        call_slot = "local_private"
    else:
        for k, v in body.items():
            if k == "api_key":
                sv = str(v or "").strip()
                if sv and not sv.startswith("****"):
                    ai_cfg["api_key"] = sv
            elif k in ai_cfg:
                ai_cfg[k] = v
        target_base = str(ai_cfg.get("base_url") or "").strip()
        target_key = str(ai_cfg.get("api_key") or "").strip()
        target_model = str(ai_cfg.get("model") or "").strip()
        call_slot = "triage"

    disc = ai_models.discover_provider_models(target_base, api_key=target_key)
    model_override = target_model
    if not model_override and disc.get("ok") and disc.get("models"):
        model_override = disc["models"][0]["id"]

    try:
        reply, latency_ms, model, usage = call_llm_metered(
            call_slot,
            "connection_test",
            [{"role": "user", "content": "Reply with exactly: Rastro AI Advisor connected."}],
            test_cfg,
            json_mode=False,
            actor=request.rastro_user,
            model_override=model_override,
            base_url_override=target_base,
        )
        # Auto-refresh and persist discovered models as single source of truth after test succeeds
        if disc.get("ok"):
            ai_models.update_model_catalog(cfg, slot, target_base, disc, verified=True)
            save_config(cfg)
        return jsonify({
            "ok": True,
            "slot": slot,
            "latency_ms": latency_ms,
            "model": model,
            "reply": reply[:200],
            "usage": usage,
            "discovery_ok": bool(disc.get("ok")),
            "discovered_count": int(disc.get("count") or 0),
            "discovered_models": disc.get("models") or [],
            "discovery_error": "" if disc.get("ok") else disc.get("error", ""),
            "endpoints": ai_models.build_connected_endpoints_view(cfg),
        })
    except Exception as e:
        return jsonify({
            "ok": False,
            "slot": slot,
            "error": str(e),
            "discovery_ok": bool(disc.get("ok")),
            "discovered_count": int(disc.get("count") or 0),
            "discovered_models": disc.get("models") or [],
        }), 400


@bp.route("/rastro-api/settings/test-notify", methods=["POST"])
@require_auth(is_api=True)
def test_notify():
    cfg = load_config()
    test_cfg = json.loads(json.dumps(cfg))
    test_cfg["notifications"]["enabled"] = True
    real_rows = []
    try:
        real_rows = ch_query(
            "SELECT rule_id, rule_level, rule_description, det_title, src_ip, dst_ip, det_url "
            "FROM rastrosoc.alerts ORDER BY ts DESC LIMIT 1"
        ).get("data") or []
    except Exception:
        real_rows = []
    if real_rows:
        r0 = real_rows[0]
        res = dispatch_notifications(
            r0,
            {"verdict": "Connectivity Check (Latest Live Alert)", "confidence": 100, "summary": f"Notification channel verified by {request.rastro_user}."},
            test_cfg,
        )
    else:
        res = dispatch_notifications(
            {"rule_id": "SYS-NOTIFY", "rule_level": 5, "rule_description": "Notification Channel Connectivity Check", "det_title": "Notification Channel Connectivity Check", "src_ip": "", "dst_ip": "", "det_url": ""},
            {"verdict": "Channel Active", "confidence": 100, "summary": f"Notification channel verified by {request.rastro_user}."},
            test_cfg,
        )
    return jsonify({"ok": True, "results": res})


