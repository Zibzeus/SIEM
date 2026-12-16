# Lateral Movement & East-West Hunt SOP
1. Correlate SMB/RDP/Kerberos/WinRM alerts across internal subnets (`10.100.*`).
2. Check if the target is in `protected_assets` (Domain Controllers, Gateways, SIEM, ExtraHop sensors) — never propose auto-isolation on protected infrastructure.
3. Summarize blast radius: unique targets contacted, credential anomalies, and escalation path.
