# ExtraHop NDR Detection Triage SOP
1. Inspect `det_title`, `det_risk_score` (0-100), `det_category`, `src_ip`/`src_mac`, and `dst_ip`/`dst_mac`.
2. Risk Bands: 80-100 = Critical (always escalate to Investigation); 60-79 = High (escalate unless known internal scanner); <60 = Medium/Low (check frequency & Threat Intel).
3. IP vs MAC: When ExtraHop emits a MAC in `dst_mac` without `dst_ip`, treat as L2/gateway traffic and verify the `src_ip` host timeline.
4. False Positive Checks: Authorized monitoring tools, Telegram/messaging traffic from known dev machines, or internal vulnerability scanners.
5. Citation Rule: Every verdict MUST cite exact `alert_id`, UTC timestamp, source/destination IP or MAC, and ExtraHop detection URL if present.
