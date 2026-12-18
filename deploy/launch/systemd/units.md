# ECyc One systemd units (native host deployment — the alternative to
# the compose stack; same processes, supervisor-level hardening).
# Install into /etc/systemd/system/, then:
#   systemctl daemon-reload && systemctl enable --now ecyc-l1d@{0..3} ecyc-l2d ecyc-l2d-backup ecyc-bridge ecyc-gateway

# --- /etc/systemd/system/ecyc-l1d@.service --------------------------
# [Unit]
# Description=ECyc-L1 validator %i
# After=network-online.target
# Wants=network-online.target
#
# [Service]
# Type=simple
# User=ecyc
# Group=ecyc
# WorkingDirectory=/opt/ecyc-one
# ExecStart=/opt/ecyc-one/ecyc-l1d --genesis /etc/ecyc-one/genesis.json \
#   --listen 127.0.0.1:1970%i --val-id %i \
#   --val-seed-file /etc/ecyc-one/secrets/val%i.seed \
#   --data-dir /var/lib/ecyc-one/val%i \
#   --peers 127.0.0.1:19701,127.0.0.1:19702,127.0.0.1:19703,127.0.0.1:19704
# Restart=always
# RestartSec=2
# # watchdog: the node must serve /health every 30s or systemd restarts it
# WatchdogSec=45
# ExecStartPre=/opt/ecyc-one/ecyc-l1d --healthcheck
# LimitSTACK=33554432
# MemoryMax=2G
# CPUQuota=200%
# NoNewPrivileges=true
# PrivateTmp=true
# ProtectSystem=strict
# ProtectHome=true
# ReadWritePaths=/var/lib/ecyc-one
# RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
# CapabilityBoundingSet=
# SystemCallFilter=@system-service
#
# [Install]
# WantedBy=multi-user.target

# --- /etc/systemd/system/ecyc-l2d.service ---------------------------
# [Unit]
# Description=ECyc L2 sequencer (primary)
# After=ecyc-l1d@0.service
#
# [Service]
# Type=simple
# User=ecyc
# WorkingDirectory=/opt/ecyc-one/l1ops
# Environment=ECYC_L1=http://127.0.0.1:19701
# Environment=ECYC_TVL_CAP_SATS=200000000
# ExecStart=/usr/bin/python3 ecyc_l2d.py
# Restart=always
# RestartSec=3
# MemoryMax=1G
# NoNewPrivileges=true
# ProtectSystem=strict
# ReadWritePaths=/opt/ecyc-one/l1ops
#
# [Install]
# WantedBy=multi-user.target

# --- /etc/systemd/system/ecyc-l2d-backup.service ---------------------
# identical, with: ExecStart=/usr/bin/python3 ecyc_l2d.py --backup
# (passive: promotes only when the primary's lease expires AND its
# port is dead — see ecyc_l2d.py main())

# --- /etc/systemd/system/ecyc-gateway.service -----------------------
# [Unit]
# Description=ECyc One unified gateway (:19999)
# After=ecyc-l2d.service ecyc-bridge.service
#
# [Service]
# Type=simple
# User=ecyc
# WorkingDirectory=/opt/ecyc-one/l1ops
# Environment=ECYC_L1=http://127.0.0.1:19701
# Environment=ECYC_TVL_CAP_SATS=200000000
# ExecStart=/usr/bin/python3 ecyc_gateway.py
# Restart=always
# RestartSec=3
# NoNewPrivileges=true
# ProtectSystem=strict
# ReadWritePaths=/opt/ecyc-one/l1ops/logs
#
# [Install]
# WantedBy=multi-user.target

# The bridge unit mirrors the gateway (ecyc_bridge.py, :19850).

# Operator watchdog cron (root):
#   */1 * * * * systemctl is-active --quiet ecyc-l1d@0 || \
#     systemctl restart ecyc-l1d@0  # + pager to the operator channel
