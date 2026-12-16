# DNS & C2 Investigation SOP
1. Pull 24h host timeline for `src_ip` to check whether DNS alerts correlate with outbound TLS, high-byte flows, or repeated NXDOMAIN/SERVFAIL.
2. Enrich any external IP/domain via Threat Intel (`virustotal`, `abuseipdb`, `otx`) before concluding True Positive.
3. For Telegram/Bot API DNS detections (`ET HUNTING Telegram API Domain`): check if host is an authorized server/bot host or a user workstation exhibiting periodic beaconing.
4. Proposed Actions: Tier 1 = `open_ticket` / `annotate_case`; Tier 2 = `block_domain_or_ip` or `isolate_host` (requires Human Approval).
