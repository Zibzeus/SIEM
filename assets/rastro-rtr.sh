#!/usr/bin/env bash
# Rastro EDR Thin RTR Launcher (prefers auto-synced /var/ossec/etc/shared/rastro-rtr-core.py over 1514/TCP)
set -u
if [[ -f /var/ossec/etc/shared/rastro-rtr-core.py ]]; then
  exec python3 /var/ossec/etc/shared/rastro-rtr-core.py --source shared
elif [[ -f /var/ossec/active-response/bin/rastro-rtr-core.py ]]; then
  exec python3 /var/ossec/active-response/bin/rastro-rtr-core.py --source local
fi
