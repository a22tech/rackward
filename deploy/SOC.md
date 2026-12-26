# Rackward lab.4

Use the lab.3 update button. This replaces only the binary. The existing Wazuh agent reader continues to use the manager API. No new database migration is needed. The service runs background checks once per minute even with the browser closed. History begins at installation and is stored in /var/lib/rackward/soc-history.json. Each graph retains up to seven days or 2100 points. Only positive growth over at least a day produces an estimate. A gap longer than two hours suppresses it. Log growth measures the net size of the log directory, including rotation.

## Notifications

Under Alerts add one target per desired channel. Use the exact names soc-ntfy, soc-telegram and soc-discord with the corresponding service. Naming a target this way opts it into SOC messages immediately. Use a private authenticated topic or private chat and enter secrets via HTTPS or an SSH tunnel. Destinations receive names, mount paths and incident states. Use the built-in test for each channel. Avoid duplicate general health rules on those targets.

The SOC loop records transitions, including disconnected agents, API failures, stopped Suricata, disk at 80% and critical disk at 90%. It sends recoveries after a fresh healthy sample. Removing a target stops its sends. Existing conditions may predate a target. Delivery retries up to four attempts and requires network access. The separate Health page retains its configured thresholds.

## Optional Linux sensors

On both Debian or Ubuntu VMs verify that /usr/bin/python3 -c 'import cryptography' works. If missing, install python3-cryptography with apt. The sensors require synchronized clocks and reachability to Rackward's existing web port. They send aggregate measurements only. The receiver accepts short, authenticated AES-GCM messages with per-VM keys. No listener is opened on either guest.

Download soc-sensor.py from this directory and check its checksum against the installation instructions. On the Proxmox host as root, substitute your own IDs and URL in the following command.

    python3 soc-sensor.py pve CT_ID RACKWARD_URL SURICATA_VM_ID WAZUH_VM_ID

The installer uses qm guest exec with stdin to install the script and systemd service and timer inside both guests. It generates fresh sensor keys and copies them into /etc/rackward/soc-{ids,index}.key in the CT. Rerunning rotates keys. It does not reboot the guests or modify firewall rules. Logs are available with journalctl -u rackward-metrics.service. A stale input is shown as missing after three minutes.

Suricata reads systemctl status, /var/log/suricata/stats.log and directory size. Enable cumulative Total counters for capture.kernel_packets and capture.kernel_drops. An omitted zero counter appears as unknown.

On the Wazuh VM run sudo /usr/local/sbin/rackward-metrics setup. Use the TLS name on the local indexer's certificate and its CA. This requires a separate indexer reader scoped to read wazuh-findings-v5-* and list alerts via the Alerting plugin. Avoid administrative credentials. The manager API reader cannot provide this access. Only the local VM holds the indexer credentials in /etc/rackward-metrics/index.json (root 0600). Findings are matching documents over 24 hours. Alerts are distinct visible monitor alerts started in that window, grouped by severity, with a 10,000 row scan limit. Missing privileges, incomplete responses or unavailable plugins can result in unknown totals.

To stop a sensor run sudo systemctl disable --now rackward-metrics.timer on its VM. Remove the corresponding receiver key in the container to revoke it. Local config and history persist until removed. Use the previous lab binary to roll back the web app. The independent sensors should be stopped if rolling back.
