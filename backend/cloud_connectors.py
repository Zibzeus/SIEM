#!/usr/bin/env python3
"""RastroSOC Cloud, Identity, Kubernetes & Serverless Telemetry Connectors:
- Kubernetes API Audit Webhook (7 rules: K8S-001 .. K8S-007)
- Serverless Telemetry Webhook (AWS Lambda, GCP Cloud Functions, Cloudflare Workers: SLS-001 .. SLS-005)
- Cloud & Identity Ingestion + Read-Only Pollers (Entra ID, Google Workspace, AWS CloudTrail)
"""
import json
import os
import re
import uuid
from datetime import datetime, timezone

import requests

STATE_PATH = "/var/lib/rastrosoc/cloud_poller_state.json"


def _utc_ms_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _make_alert_row(
    rule_id,
    rule_level,
    title,
    source,
    decoder_name,
    mitre_ids,
    agent_id="",
    agent_name="",
    location="",
    src_ip="-",
    dst_ip="10.100.31.111",
    det_category="cloud",
    det_description="",
    full_log="",
    raw_obj=None,
    proc_name="",
    proc_cmd="",
    proc_user="",
):
    now_utc = _utc_ms_now()
    aid = f"{source[:6]}_{uuid.uuid4().hex[:12]}"
    lvl = int(rule_level or 6)
    risk = min(100, max(20, lvl * 7))
    return {
        "ts": now_utc,
        "alert_id": aid,
        "rule_id": str(rule_id),
        "rule_level": lvl,
        "rule_description": str(title),
        "rule_groups": [str(source), str(det_category)],
        "mitre_ids": list(mitre_ids or []),
        "agent_id": str(agent_id or source),
        "agent_name": str(agent_name or source),
        "decoder_name": str(decoder_name),
        "location": str(location or source),
        "source": str(source),
        "src_ip": str(src_ip or "-"),
        "dst_ip": str(dst_ip or "10.100.31.111"),
        "src_mac": "",
        "dst_mac": "",
        "det_id": aid,
        "det_title": str(title),
        "det_category": str(det_category),
        "det_risk_score": risk,
        "det_cef_severity": min(10, max(1, lvl - 2)),
        "det_url": "https://10.100.31.111/rastro/#automation",
        "det_description": str(det_description),
        "full_log": str(full_log or title)[:3000],
        "raw_json": json.dumps(raw_obj if raw_obj is not None else {}, ensure_ascii=False)[:6000],
        "source_ip": str(src_ip or "-"),
        "proc_name": str(proc_name),
        "proc_cmd": str(proc_cmd),
        "proc_parent": "",
        "proc_user": str(proc_user),
        "proc_pid": "",
        "ioa_id": "",
        "ioa_name": "",
        "kernel_syscall": "",
        "kernel_ppid": "",
        "kernel_uid": "",
        "kernel_cwd": "",
        "kernel_exe": "",
    }


# ------------------------------------------------------------------ 1. Kubernetes API Audit Webhook
def ingest_k8s_audit(payload, ch_insert):
    if isinstance(payload, dict) and isinstance(payload.get("items"), list):
        events = payload["items"]
    elif isinstance(payload, list):
        events = payload
    elif isinstance(payload, dict):
        events = [payload]
    else:
        raise ValueError("Invalid Kubernetes Audit payload")

    alerts = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        verb = str(ev.get("verb") or "").lower()
        uri = str(ev.get("requestURI") or "")
        user_obj = ev.get("user") or {}
        uname = str(user_obj.get("username") or "unknown")
        src_ips = ev.get("sourceIPs") or []
        src_ip = str(src_ips[0]) if src_ips else "-"
        obj_ref = ev.get("objectRef") or {}
        resource = str(obj_ref.get("resource") or "").lower()
        subres = str(obj_ref.get("subresource") or "").lower()
        ns = str(obj_ref.get("namespace") or "default")
        name = str(obj_ref.get("name") or "")
        req_obj = ev.get("requestObject") or {}
        req_str = json.dumps(req_obj)
        cluster = str((ev.get("annotations") or {}).get("cluster") or "k8s-cluster")

        matched = []
        # K8S-001: Privileged Pod / hostPID / hostNetwork / hostPath
        if verb in ("create", "update", "patch") and resource in ("pods", "deployments", "daemonsets", "statefulsets", "cronjobs"):
            if '"privileged": true' in req_str.lower() or '"hostpid": true' in req_str.lower() or '"hostnetwork": true' in req_str.lower() or '"hostpath":' in req_str.lower():
                matched.append(("K8S-001", 12, ["T1611"], f"K8s Privileged/HostEscape Workload Created ({ns}/{name})"))

        # K8S-002: cluster-admin binding
        if verb in ("create", "update", "patch") and resource in ("clusterrolebindings", "rolebindings"):
            if "cluster-admin" in req_str.lower() or "cluster-admin" in name.lower():
                matched.append(("K8S-002", 12, ["T1098"], f"K8s cluster-admin Binding Modified ({name}) by {uname}"))

        # K8S-003: pods/exec or pods/attach
        if subres in ("exec", "attach", "portforward") or "/exec" in uri or "/attach" in uri:
            matched.append(("K8S-003", 10, ["T1609"], f"K8s Container Exec/Attach ({ns}/{name}) by {uname}"))

        # K8S-004: Secrets read by non-system account
        if resource == "secrets" and verb in ("get", "list", "watch") and not uname.startswith("system:"):
            matched.append(("K8S-004", 10, ["T1552.007"], f"K8s Secret {verb.upper()} ({ns}/{name or '*'}) by {uname}"))

        # K8S-005: system:anonymous outside healthz
        if uname == "system:anonymous" and not any(okp in uri for okp in ("/healthz", "/livez", "/readyz")):
            matched.append(("K8S-005", 11, ["T1078"], f"K8s Anonymous API Request ({verb} {uri})"))

        # K8S-006: Workload created in kube-system by non-controller
        if ns == "kube-system" and verb == "create" and resource in ("pods", "deployments", "daemonsets") and not uname.startswith("system:serviceaccount:kube-system:"):
            matched.append(("K8S-006", 9, ["T1610"], f"K8s Workload Created in kube-system ({name}) by {uname}"))

        # K8S-007: Admission webhook tampered
        if resource in ("validatingwebhookconfigurations", "mutatingwebhookconfigurations") and verb in ("create", "update", "patch", "delete"):
            matched.append(("K8S-007", 9, ["T1562"], f"K8s Admission Webhook {verb.upper()} ({name}) by {uname}"))

        for rid, lvl, mitre, title in matched:
            alerts.append(_make_alert_row(
                rule_id=rid,
                rule_level=lvl,
                title=title,
                source="kubernetes",
                decoder_name="k8s_audit",
                mitre_ids=mitre,
                agent_id=cluster,
                agent_name=f"{cluster}/{ns}",
                location=f"k8s:{ns}/{resource}/{name}",
                src_ip=src_ip,
                det_category="kubernetes_audit",
                det_description=f"verb={verb} user={uname} uri={uri}",
                full_log=f"[{rid}] user={uname} src={src_ip} {verb} {ns}/{resource}/{name}",
                raw_obj=ev,
                proc_name=resource,
                proc_cmd=f"{verb} {uri}".strip(),
                proc_user=uname,
            ))

    if alerts and ch_insert:
        ch_insert("rastrosoc.alerts", alerts)
    return {"ok": True, "events_received": len(events), "alerts_created": len(alerts), "alerts": alerts}


# ------------------------------------------------------------------ 2. Serverless Telemetry Webhook
def ingest_serverless_events(payload, provider="aws_lambda", ch_insert=None):
    if isinstance(payload, str):
        events = []
        for line in payload.splitlines():
            t = line.strip()
            if t:
                try:
                    events.append(json.loads(t))
                except Exception:
                    events.append({"message": t})
    elif isinstance(payload, list):
        events = payload
    elif isinstance(payload, dict):
        events = payload.get("records") or payload.get("events") or payload.get("logs") or [payload]
    else:
        raise ValueError("Invalid Serverless telemetry payload")

    alerts = []
    prov = re.sub(r"[^a-z0-9_-]", "_", str(provider or "aws_lambda").lower())
    for ev in events:
        if not isinstance(ev, dict):
            ev = {"message": str(ev)}
        fn = str(ev.get("function_name") or ev.get("functionName") or ev.get("worker") or "serverless-fn")
        action = str(ev.get("action") or ev.get("eventName") or ev.get("method") or "")
        msg = str(ev.get("message") or ev.get("log") or ev.get("command") or "")
        actor = str(ev.get("actor") or ev.get("user") or ev.get("principalId") or "unknown")
        src_ip = str(ev.get("src_ip") or ev.get("sourceIPAddress") or ev.get("client_ip") or "-")
        status_code = int(ev.get("status_code") or ev.get("statusCode") or 200)
        blob = f"{action} {msg} {json.dumps(ev)}".lower()

        matched = []
        # SLS-001: Function code / configuration / IAM tamper
        if any(k in action.lower() for k in ("updatefunctioncode", "updatefunctionconfiguration", "setiampolicy", "publishlayerversion", "put_worker")):
            matched.append(("SLS-001", 11, ["T1098"], f"Serverless Code/Config/IAM Modified ({fn}) via {action}"))

        # SLS-002: IMDS access or shell execution inside function runtime
        # Detection signature for suspicious shell/IMDS strings in serverless event logs
        if any(k in blob for k in ("169.254.169.254", "metadata.google.internal", "/bin/sh", "curl ", "wget ", "/tmp/")):  # nosec B108
            matched.append(("SLS-002", 11, ["T1059"], f"Serverless Runtime Suspicious Shell/IMDS Access ({fn})"))

        # SLS-003: Resource exhaustion / cryptomining timeout
        if any(k in blob for k in ("task timed out", "out of memory", "xmrig", "stratum+tcp", "minerd")):
            matched.append(("SLS-003", 9, ["T1496"], f"Serverless Anomaly / Resource Abuse ({fn})"))

        # SLS-004: Reverse shell or suspicious egress
        if any(k in blob for k in ("/dev/tcp/", "nc -e", "reverse shell", "unauthorized egress", "cobalt")):
            matched.append(("SLS-004", 10, ["T1071"], f"Serverless Suspicious Egress/C2 Trace ({fn})"))

        # SLS-005: HTTP auth failure spike or WAF block
        if status_code in (401, 403) or "waf block" in blob or "bruteforce" in blob:
            matched.append(("SLS-005", 8, ["T1190"], f"Serverless Unauthorized/Blocked Request HTTP {status_code} ({fn})"))

        for rid, lvl, mitre, title in matched:
            alerts.append(_make_alert_row(
                rule_id=rid,
                rule_level=lvl,
                title=title,
                source="serverless",
                decoder_name=f"serverless_{prov}",
                mitre_ids=mitre,
                agent_id=fn,
                agent_name=f"{prov}:{fn}",
                location=f"serverless:{prov}/{fn}",
                src_ip=src_ip,
                det_category="serverless_security",
                det_description=f"provider={prov} action={action} actor={actor}",
                full_log=f"[{rid}] {prov} fn={fn} actor={actor} msg={msg[:400]}",
                raw_obj=ev,
                proc_name=fn,
                proc_cmd=msg[:400] or action,
                proc_user=actor,
            ))

    if alerts and ch_insert:
        ch_insert("rastrosoc.alerts", alerts)
    return {"ok": True, "provider": prov, "events_received": len(events), "alerts_created": len(alerts), "alerts": alerts}


# ------------------------------------------------------------------ 3. Cloud & Identity Push + Read-Only Pollers
def ingest_cloud_identity_events(payload, provider="entra_id", ch_insert=None):
    prov = re.sub(r"[^a-z0-9_]", "_", str(provider or "entra_id").lower())
    if isinstance(payload, list):
        events = payload
    elif isinstance(payload, dict):
        events = payload.get("Records") or payload.get("value") or payload.get("items") or payload.get("events") or [payload]
    else:
        raise ValueError("Invalid cloud identity payload")

    alerts = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        blob = json.dumps(ev).lower()
        user = str(ev.get("userPrincipalName") or ev.get("user") or (ev.get("actor") or {}).get("email") or (ev.get("userIdentity") or {}).get("userName") or "unknown")
        src_ip = str(ev.get("ipAddress") or ev.get("src_ip") or ev.get("sourceIPAddress") or "-")
        action = str(ev.get("eventName") or ev.get("activityDisplayName") or ev.get("operationName") or ev.get("event_type") or "identity_event")

        rid, lvl, mitre, title = "CLD-001", 8, ["T1078"], f"{prov}: {action} ({user})"
        if any(k in blob for k in ("risklevel", "impossible travel", "atrisk", "suspicious", "compromised", "high", "anomalous")):
            rid, lvl, mitre, title = "CLD-RISK", 11, ["T1078"], f"Identity Risky Sign-In / Impossible Travel: {user} ({src_ip})"
        elif any(k in blob for k in ("add member to role", "global administrator", "attachuserpolicy", "administratoraccess", "admin_privilege", "oauth")):
            rid, lvl, mitre, title = "CLD-PRIV", 12, ["T1098"], f"Cloud Privilege / IAM Role Escalation: {action} ({user})"
        elif any(k in blob for k in ("stoplogging", "deletetrail", "disable", "2sv_disabled", "mfa_disabled")):
            rid, lvl, mitre, title = "CLD-DEF", 12, ["T1562.008"], f"Cloud Audit / MFA Defense Tampering: {action} ({user})"
        elif any(k in blob for k in ("createaccesskey", "mfa_failure", "failed", "consolelogin")):
            rid, lvl, mitre, title = "CLD-AUTH", 10, ["T1078.004"], f"Cloud Auth / Access Key Anomaly: {action} ({user})"

        alerts.append(_make_alert_row(
            rule_id=rid,
            rule_level=lvl,
            title=title,
            source=prov,
            decoder_name=f"cloud_{prov}",
            mitre_ids=mitre,
            agent_id=prov,
            agent_name=prov.upper(),
            location=f"cloud:{prov}/{user}",
            src_ip=src_ip,
            det_category="cloud_identity",
            det_description=f"provider={prov} action={action} user={user}",
            full_log=f"[{rid}] provider={prov} user={user} ip={src_ip} action={action}",
            raw_obj=ev,
            proc_name=action,
            proc_cmd=action,
            proc_user=user,
        ))

    if alerts and ch_insert:
        ch_insert("rastrosoc.alerts", alerts)
    return {"ok": True, "provider": prov, "events_received": len(events), "alerts_created": len(alerts), "alerts": alerts}


def poll_cloud_identity_sources(cfg, ch_insert):
    ccfg = (cfg or {}).get("cloud_connectors") or {}
    results = []

    # 1. Microsoft Entra ID (Graph Risky Sign-ins)
    entra = ccfg.get("entra_id") or {}
    if entra.get("enabled") and entra.get("tenant_id") and entra.get("client_id") and entra.get("client_secret"):
        try:
            tok_url = f"https://login.microsoftonline.com/{entra['tenant_id']}/oauth2/v2.0/token"
            tr = requests.post(tok_url, data={
                "client_id": entra["client_id"],
                "client_secret": entra["client_secret"],
                "scope": "https://graph.microsoft.com/.default",
                "grant_type": "client_credentials",
            }, timeout=12)
            tr.raise_for_status()
            access_tok = tr.json().get("access_token")
            gr = requests.get(
                "https://graph.microsoft.com/v1.0/identityProtection/riskDetections?$top=20",
                headers={"Authorization": f"Bearer {access_tok}"},
                timeout=12,
            )
            gr.raise_for_status()
            items = (gr.json() or {}).get("value") or []
            out = ingest_cloud_identity_events(items, provider="entra_id", ch_insert=ch_insert)
            results.append({"provider": "entra_id", "ok": True, "alerts_created": out["alerts_created"]})
        except Exception as e:
            results.append({"provider": "entra_id", "ok": False, "error": str(e)[:200]})

    # 2. Google Workspace (Reports API Login/Admin via provided OAuth2 Bearer or Service Token)
    gws = ccfg.get("google_workspace") or {}
    if gws.get("enabled") and gws.get("access_token"):
        try:
            gr = requests.get(
                "https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/login?maxResults=20",
                headers={"Authorization": f"Bearer {gws['access_token']}"},
                timeout=12,
            )
            gr.raise_for_status()
            items = (gr.json() or {}).get("items") or []
            out = ingest_cloud_identity_events(items, provider="google_workspace", ch_insert=ch_insert)
            results.append({"provider": "google_workspace", "ok": True, "alerts_created": out["alerts_created"]})
        except Exception as e:
            results.append({"provider": "google_workspace", "ok": False, "error": str(e)[:200]})

    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    with open(STATE_PATH, "w", encoding="utf-8") as f:
        json.dump({"polled_at_utc": _utc_ms_now(), "results": results}, f, indent=2)
    return {"ok": True, "sources_polled": len(results), "results": results}
