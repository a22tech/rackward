# Rackward Lab · v1.20.0-lab.5

This fork builds Linux AMD64 binaries from [`feature/snmp-vlan-openwrt`](https://github.com/a22tech/rackward/tree/feature/snmp-vlan-openwrt). The upstream base is [v1.20.0](https://github.com/Bestbow35/rackward/tree/v1.20.0). See [release notes](CHANGELOG.md), [network setup](docs/setup-guide.md) and [SOC setup](deploy/SOC.md).

## Update an existing lab installation

1. Keep a restorable copy of the binary, `/etc/rackward` and `/var/lib/rackward` including the database and matching `secret.key`. Keep helper credentials and sensor keys private.
2. Open **SOC → Update from GitHub**. The helper selects the latest successful push to this branch from [lab.yml](https://github.com/a22tech/rackward/actions/workflows/lab.yml). It checks the artifact digest, build identity and binary checksum. Updates replace the executable and restart Rackward. Guest scripts and helper files stay in place.
3. Refresh the browser. Confirm the installed run in SOC and check `/usr/local/bin/rackward version` on the Rackward host. The original [lab.5 build](https://github.com/a22tech/rackward/actions/runs/52025977991) reports `v1.20.0-lab.5`. A later documentation build can have a different run ID.
4. On **Map**, select the manual AP and check its cable to the switch. Enable **Fold clients** and wait for a fresh scan. Review **Likely Wi-Fi** groups against the switch MAC table.

If the button is disabled, check the helper installation and `systemctl status rackward-lab.path`. Run `sudo /usr/local/sbin/rackward-lab setup` on the Rackward host to configure a token with Actions read access to this repository. Leave unrelated prompts empty to keep their settings. The helper needs outbound GitHub access. The workflow retains artifacts for 14 days. An expired artifact requires a new successful push or a local build.

## Install from source

Use a clean checkout on a build machine with Docker BuildKit and access to the dependency registries.

```sh
git clone --branch feature/snmp-vlan-openwrt --single-branch https://github.com/a22tech/rackward.git
cd rackward
docker build -f Dockerfile.lab --output type=local,dest=./lab-out .
(cd lab-out && sha256sum -c SHA256SUMS && ./rackward version)
```

The build runs the web grouping tests, TypeScript build, SOC data tests and selected Go package tests. On a Linux AMD64 systemd host with the checkout and verified output, install the local binary with `sudo bash deploy/install.sh --binary "$PWD/lab-out/rackward"`. Use the same explicit binary option for manual upgrades. The generic installer defaults to upstream.

## Optional helper for an existing systemd installation

The helper assumes the standard `rackward` user, service and executable location, plus a healthy local endpoint at `http://127.0.0.1:8080/healthz`. Review [the helper](deploy/lab.py) before enabling it. An update runs code built from this fork with an installer that has root access.

```sh
sudo bash deploy/lab-install.sh
sudo sh -c 'test -e /var/lib/rackward-updater/run || echo 0 > /var/lib/rackward-updater/run'
sudo /usr/local/sbin/rackward-lab setup
```

A zero baseline lets the next update install the latest eligible build, even if a locally compiled version differs. Keep an existing run marker. The older bootstrap and Proxmox bundle scripts target a specific lab.3 archive.

## Recovery

If a restart fails its health check, the helper restores the previous executable and retries startup. Inspect `journalctl -u rackward -u rackward-lab.service` and check `/healthz`. If needed, stop the service and restore the known-good binary and matching private backup. Verify the service and source readings before resuming updates.

Keep raw probes, credentials and production data outside Git. Distribute the matching source, license and notices with any binary.
