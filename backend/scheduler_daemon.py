#!/usr/bin/env python3
"""RastroSOC Background Scheduler: Sensor Heartbeat Watchdog, Auto-Retrospection & Daily Digest."""
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone

sys.path.insert(0, "/opt/rastrosoc")

import app as backend
import cloud_connectors
import exposure_engine
from correlation_engine import DEFAULT_CORRELATION_RULES, run_retrospection
from soc_platform import check_sensor_heartbeats

STATE_PATH = "/var/lib/rastrosoc/scheduler_state.json"
WIB_TZ = timezone(timedelta(hours=7))


def load_state():
    if os.path.exists(STATE_PATH):
        try:
            with open(STATE_PATH, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return {
        "last_heartbeat_ts": 0,
        "last_retrospect_ts": 0,
        "last_silence_alert_ts": 0,
        "last_digest_date_wib": "",
        "last_kev_sync_ts": 0,
        "last_drift_check_ts": 0,
        "last_cloud_poll_ts": 0,
        "last_heartbeat_summary": {},
        "last_retrospect_summary": {},
    }


def save_state(st):
    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, indent=2)
    os.replace(tmp, STATE_PATH)


def tick_once():
    cfg = backend.load_config()
    acfg = cfg.get("automation") or {}
    st = load_state()
    now = time.time()
    now_wib = datetime.now(WIB_TZ)
    changed = False

    # 1. Sensor Heartbeat Watchdog
    hb_min = max(1, int(acfg.get("heartbeat_interval_minutes") or 5))
    sil_min = max(5, int(acfg.get("silence_threshold_minutes") or 30))
    if now - float(st.get("last_heartbeat_ts") or 0) >= hb_min * 60:
        try:
            res = check_sensor_heartbeats(backend.ch_query, backend.ch_insert, silence_threshold_minutes=sil_min)
            st["last_heartbeat_ts"] = now
            st["last_heartbeat_summary"] = {
                "checked_at_wib": res["checked_at_wib"],
                "online": res["online"],
                "degraded": res["degraded"],
                "silent": res["silent"],
            }
            changed = True
            if res["silent"] > 0 and (now - float(st.get("last_silence_alert_ts") or 0) >= 1800):
                silent_ips = ", ".join(s["source_ip"] for s in res["sensors"] if s["status"] == "SILENT")
                backend.append_audit(
                    "sensor_watchdog", "rastro-scheduler", "heartbeat_watchdog",
                    "silent_sensor_detected", target=silent_ips, policy_decision="ALERT",
                    details=st["last_heartbeat_summary"],
                )
                if cfg.get("notifications", {}).get("enabled"):
                    backend.dispatch_notifications(
                        {"rule_id": "watchdog", "rule_level": 10, "det_title": f"Sensor Silence Alert: {silent_ips}", "src_ip": silent_ips, "dst_ip": "10.100.31.111"},
                        {"verdict": "Sensor Silent", "confidence": 100, "summary": f"No logs received from {silent_ips} for >{sil_min}m ({res['checked_at_wib']})."},
                        cfg,
                    )
                st["last_silence_alert_ts"] = now
        except Exception as e:
            print(f"[scheduler] heartbeat error: {e}", flush=True)

    # 2. Auto-Retrospection
    retro_min = max(5, int(acfg.get("retrospect_interval_minutes") or 15))
    if acfg.get("auto_retrospect_enabled", True) and (now - float(st.get("last_retrospect_ts") or 0) >= retro_min * 60):
        try:
            rules = cfg.get("correlation_rules") or DEFAULT_CORRELATION_RULES
            out = run_retrospection(backend.ch_query, backend.ch_insert, rules, time_range="24h", save=True)
            st["last_retrospect_ts"] = now
            st["last_retrospect_summary"] = {
                "ran_at_wib": now_wib.strftime("%Y-%m-%d %H:%M:%S WIB"),
                "scanned_events": out["scanned_events"],
                "incidents_found": out["incidents_found"],
            }
            changed = True
            backend.append_audit(
                "auto_retrospection", "rastro-scheduler", "correlation_engine",
                "scheduled_retrospect", target="24h", policy_decision="ALLOW_TIER0_READ",
                details=st["last_retrospect_summary"],
            )
        except Exception as e:
            print(f"[scheduler] retrospect error: {e}", flush=True)

    # 3. Daily Executive Digest (WIB)
    today_wib = now_wib.strftime("%Y-%m-%d")
    digest_hr = int(acfg.get("daily_digest_hour_wib") if acfg.get("daily_digest_hour_wib") is not None else 8)
    if acfg.get("daily_digest_enabled") and st.get("last_digest_date_wib") != today_wib and now_wib.hour >= digest_hr:
        try:
            st["last_digest_date_wib"] = today_wib
            changed = True
            if cfg.get("notifications", {}).get("enabled"):
                stats = (backend.ch_query("SELECT count() AS total, countIf(rule_level>=12) AS crit FROM rastrosoc.alerts AS a WHERE a.ts >= now() - INTERVAL 24 HOUR").get("data") or [{}])[0]
                backend.dispatch_notifications(
                    {"rule_id": "daily-digest", "rule_level": 6, "det_title": f"RastroSOC Daily WIB Digest ({today_wib})", "src_ip": "SIEM", "dst_ip": "SOC"},
                    {"verdict": "Daily Digest", "confidence": 100, "summary": f"24h Alerts: {stats.get('total', 0)} (Critical: {stats.get('crit', 0)}). Report available at https://10.100.31.111/rastro-api/reports/executive.html?range=24h"},
                    cfg,
                )
        except Exception as e:
            print(f"[scheduler] digest error: {e}", flush=True)

    # 4. Daily CISA KEV Exposure Feed Sync (24h)
    if now - float(st.get("last_kev_sync_ts") or 0) >= 86400:
        try:
            kres = exposure_engine.sync_cisa_kev(timeout=20)
            st["last_kev_sync_ts"] = now
            st["last_kev_sync_summary"] = kres
            changed = True
            backend.append_audit(
                "exposure_feeds", "rastro-scheduler", "exposure_engine",
                "daily_kev_sync", target="cisa_kev", policy_decision="ALLOW",
                details=kres,
            )
        except Exception as e:
            print(f"[scheduler] kev sync error: {e}", flush=True)

    # 5. Scheduled Exposure Drift Check (every 15 min)
    if now - float(st.get("last_drift_check_ts") or 0) >= 900:
        try:
            dres = exposure_engine.run_scheduled_drift_check(
                backend.ch_query, backend.ch_insert, cfg=cfg, notify_fn=backend.dispatch_notifications
            )
            st["last_drift_check_ts"] = now
            st["last_drift_summary"] = {"checked_at_wib": dres["checked_at_wib"], "drifts": dres["drifts_detected"]}
            changed = True
        except Exception as e:
            print(f"[scheduler] drift check error: {e}", flush=True)

    # 6. Cloud & Identity Read-Only Poller (every 10 min)
    if now - float(st.get("last_cloud_poll_ts") or 0) >= 600:
        try:
            cres = cloud_connectors.poll_cloud_identity_sources(cfg, backend.ch_insert)
            st["last_cloud_poll_ts"] = now
            changed = True
        except Exception as e:
            print(f"[scheduler] cloud poll error: {e}", flush=True)

    if changed:
        save_state(st)


def main():
    print("[rastro-scheduler] Starting RastroSOC Automation Daemon (WIB UTC+7)...", flush=True)
    while True:
        try:
            tick_once()
        except Exception as e:
            print(f"[rastro-scheduler] loop error: {e}", flush=True)
        time.sleep(60)


if __name__ == "__main__":
    main()
