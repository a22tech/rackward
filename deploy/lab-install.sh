#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $(id -u) == 0 ]]
if ! command -v python3 >/dev/null; then
  apt-get update
  apt-get install -y --no-install-recommends python3 ca-certificates
fi
getent passwd rackward >/dev/null
test "$(systemctl show rackward -p User --value)" = rackward
install -d -m 700 /etc/rackward-lab /var/lib/rackward-updater
install -m 755 lab.py /usr/local/sbin/rackward-lab
if ! id rackward-sensor >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin rackward-sensor
fi
cd /etc/systemd/system
cat >rackward-lab-init.service <<'UNIT'
[Unit]
Description=Prepare Rackward lab runtime
Before=rackward-lab.path rackward-sensor.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/install -d -o root -g rackward -m 0751 /run/rackward-lab
ExecStart=/usr/bin/install -d -o rackward-sensor -g rackward -m 2750 /run/rackward-lab/sensor
ExecStart=/usr/bin/ln -sfn sensor/wazuh.json /run/rackward-lab/wazuh.json
ExecStart=/bin/sh -c 'if test -s /etc/rackward-lab/github; then touch /run/rackward-lab/enabled; else rm -f /run/rackward-lab/enabled; fi'
[Install]
WantedBy=multi-user.target
UNIT
cat >rackward-lab.path <<'UNIT'
[Unit]
Description=Watch for a Rackward admin update request
Wants=rackward-lab-init.service
After=rackward-lab-init.service
[Path]
PathExists=/var/lib/rackward/.lab-request
Unit=rackward-lab.service
[Install]
WantedBy=multi-user.target
UNIT
cat >rackward-lab.service <<'UNIT'
[Unit]
Description=Install verified Rackward lab binary
After=network-online.target rackward-lab-init.service
StartLimitIntervalSec=60
StartLimitBurst=5
[Service]
Type=oneshot
Group=rackward
UMask=0027
TimeoutStartSec=300
ExecStart=/usr/bin/python3 -I /usr/local/sbin/rackward-lab update
UNIT
cat >rackward-sensor.timer <<'UNIT'
[Unit]
Description=Read Wazuh agent status every minute
[Timer]
OnBootSec=15
OnUnitActiveSec=60
AccuracySec=5
[Install]
WantedBy=timers.target
UNIT
cat >rackward-sensor.service <<'UNIT'
[Unit]
Description=Read Wazuh agent status

Wants=rackward-lab-init.service
After=rackward-lab-init.service network-online.target
[Service]
Type=oneshot
User=rackward-sensor
LoadCredential=wazuh:/etc/rackward-lab/wazuh
NoNewPrivileges=yes
UMask=0027
TimeoutStartSec=55
ExecStart=/usr/bin/python3 -I /usr/local/sbin/rackward-lab poll
UNIT
if ! test -e /etc/rackward-lab/wazuh; then install -m 600 /dev/null /etc/rackward-lab/wazuh; fi
systemctl daemon-reload
systemctl enable --now rackward-lab-init.service rackward-lab.path rackward-sensor.timer

