# Operations · v1.20.0-lab.6

See [installation and updates](../LAB.md) for the binary and helper. Upgrading from lab.4 preserves the existing agent reader, sensors and history. The dashboard displays English messages and uses Stockholm time for activity and sample timestamps.

## Read the dashboard

- **Guest resources** uses Proxmox inventory for CPU and memory. For VM disk usage, enable the QEMU guest agent in Proxmox, run it inside the guest and verify `qm guest cmd VM_ID get-fsinfo` on the host. An unknown disk has no usable measurement. A root disk forecast requires a reading for `/`.
- **Wazuh agents** uses a manager API reader with `agent:read`. Configure its HTTPS URL, account and trusted CA with `sudo /usr/local/sbin/rackward-lab setup` inside the Rackward guest. Agent status and indexer totals have separate credentials.
- **SOC health** counts guest, agent, API, file system and available Suricata checks. Missing measurements can be excluded. A perfect score can coexist with an unavailable sensor.
- **Suricata and Wazuh totals** require the optional sensors below. If you already have working lab.4 sensors, upgrade them for the extra fields below. The dashboard translates their known error messages.

## History and forecasts

The service runs background checks once per minute even with the browser closed. History begins at installation and is stored in /var/lib/rackward/soc-history.json. Each graph retains up to seven days or 2100 points. Only positive growth over at least a day produces an estimate. A gap longer than two hours suppresses it. Log growth measures the net size of the log directory, including rotation.

## Notifications

Under Alerts add one target per desired channel. Use the exact names soc-ntfy, soc-telegram and soc-discord with the corresponding service. Naming a target this way opts it into SOC messages immediately. Use a private authenticated topic or private chat and enter secrets via HTTPS or an SSH tunnel. Destinations receive names, mount paths and incident states. Use the built-in test for each channel. Avoid duplicate general health rules on those targets.

The SOC loop records transitions, including disconnected agents, API failures, stopped Suricata, disk at 80% and critical disk at 90%. It sends recoveries after a fresh healthy sample. Removing a target stops its sends. Existing conditions may predate a target. Delivery retries up to four attempts and requires network access. The separate Health page retains its configured thresholds.

## Optional Linux sensors

On both Debian or Ubuntu VMs verify that /usr/bin/python3 -c 'import cryptography' works. If missing, install python3-cryptography with apt. The sensors require synchronized clocks and reachability to Rackward's existing web port. Measurements can include internal addresses, agent names, log file names and alert metadata. Restrict access to Rackward and its data directory. The receiver accepts short, authenticated AES-GCM messages with per-VM keys. No listener is opened on either guest.

Download [soc-sensor.py](soc-sensor.py) from this directory. For the lab.6 script with LF line endings, compare `sha256sum soc-sensor.py` with `cf4967c6f0ddb8fd99419362bcbf0087a8099effd1ec283307a6468a18457788`. On the Proxmox host as root, substitute your own IDs and URL in the following command.

    python3 soc-sensor.py pve CT_ID RACKWARD_URL SURICATA_VM_ID WAZUH_VM_ID

The installer uses qm guest exec with stdin to install the script and systemd service and timer inside both guests. It generates fresh sensor keys and copies them into /etc/rackward/soc-{ids,index}.key in the CT. Rerunning rotates keys. It does not reboot the guests or modify firewall rules. Logs are available with journalctl -u rackward-metrics.service. A stale input is shown as missing after three minutes.

Suricata reads systemctl status, /var/log/suricata/stats.log and directory size. Enable cumulative Total counters for capture.kernel_packets and capture.kernel_drops. An omitted zero counter appears as unknown.

On the Wazuh VM run sudo /usr/local/sbin/rackward-metrics setup. Use the TLS name on the local indexer's certificate and its CA. This requires a separate indexer reader scoped to read wazuh-findings-v5-* and list alerts via the Alerting plugin. Avoid administrative credentials. The manager API reader cannot provide this access. Only the local VM holds the indexer credentials in /etc/rackward-metrics/index.json (root 0600). Findings are matching documents over 24 hours. Alerts are distinct visible monitor alerts started in that window, grouped by severity, with a 10,000 row scan limit. Missing privileges, incomplete responses or unavailable plugins can result in unknown totals.

To stop a sensor run sudo systemctl disable --now rackward-metrics.timer on its VM. Remove the corresponding receiver key in the container to revoke it. Local config and history persist until removed. Use the previous lab binary to roll back the web app. The independent sensors should be stopped if rolling back.

## Additional lab.6 measurements

Upgrade the binary first. Repeat the guest installation command above with the lab.6 script to rotate sensor keys and keep the existing indexer configuration. The IDS sensor reads up to 20 alerts from the last 2 MiB of eve.json, including source and destination IPs, signature and severity. Last packet activity means the last observed increase. A Wazuh finding timestamp measures the latest matching document. Per-agent vulnerability totals require read access to wazuh-states-vulnerabilities-* and compatible fields.

For optional host storage and snapshot monitoring, verify python3-cryptography on the Proxmox host and review the script before running as root. The host needs access to Rackward's web port. The same timer and service names are used on the host. Revoke its key at /etc/rackward/soc-pve.key inside the CT.

    python3 soc-sensor.py host CT_ID RACKWARD_URL

## Network and policy

Allow two successive scans for rates. Cisco station data requires a compatible controller and a separate read-only SNMPv3 source with a name beginning with `wlc-`. Missing counters or unsupported MIBs can leave fields empty. Observed duration starts when Rackward sees the station. Port-based groups remain estimates.

Optional settings go in /etc/rackward/lab.json on the Rackward guest. Keep the file readable by the service and writable only by root.

    {"Probe":"","IdleMinutes":10,"SnapshotDays":7,"IgnoreAgents":[],"Expected":{"guest>management":"none","primary>security":"limited"}}

Use your own zone names. The expected values none, limited and open describe explicit forwarding and accept rules. The comparison omits custom chains, rule ordering and defaults. It cannot verify effective reachability. Leave Probe empty to disable ping or supply one approved IP and ensure the service can run ping. Backup status does not establish restore success.
