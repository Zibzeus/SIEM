#!/usr/bin/env bash
# Virtus EDR Thin RTR Launcher (prefers auto-synced /var/ossec/etc/shared/virtus-rtr-core.py over 1514/TCP)
set -u
if [[ -f /var/ossec/etc/shared/virtus-rtr-core.py ]]; then
  exec python3 /var/ossec/etc/shared/virtus-rtr-core.py --source shared
elif [[ -f /var/ossec/active-response/bin/virtus-rtr-core.py ]]; then
  exec python3 /var/ossec/active-response/bin/virtus-rtr-core.py --source local
fi
