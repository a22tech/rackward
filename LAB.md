# Rackward 1.20.0 lab build

Based on Bestbow35/rackward v1.20.0 (d419940). Unofficial changes made 2026-12-26. Upstream license and notices apply. This branch adds opt-in SNMPv3 VLAN reads and accepts OpenWrt UCI strings and lists for src_ip, dest_ip, src_dip, src_dport and dest_port. No database migration or switch change is included.

## Build on a separate machine

From the unpacked source directory, with Docker BuildKit and access to Go, npm and image registries, run

```sh
docker build -f Dockerfile.lab --output type=local,dest=./lab-out .
```

The build runs five package test suites before exporting a Linux amd64 executable and SHA256SUMS. For a native Linux amd64 build with Go 1.27.5, Node 22, npm and make, run

```sh
make build VERSION=v1.20.0-lab.2
go test ./internal/collector/snmp ./internal/collector/router ./internal/config ./internal/sources ./internal/scrub
```

Stop on failure. Build from a clean source tree. No router credentials, installation files or production database belong in the build directory.

## Trial without changing the service

Use a disposable guest or an isolated working directory. Check the binary checksum against the trusted build output. In a separate temporary SNMP probe YAML with credentials supplied by environment variables, add this line alongside version under the v3 device, keeping the indentation of version.

```yaml
      vlan_contexts: "10"
```

Run the new executable with the source name and the path to the temporary probe configuration. A GUI-only source is not in the YAML.

```sh
./rackward probe sw-access-01 -config ./probe.yaml -health=false
```

Compare VLAN, MAC and port to a simultaneous read of the switch MAC table. Expect VLAN 10 records plus the default table. Entry counts change as clients age out. A blank VLAN field restores default reads. No extra firewall ports are needed for contexts. Never publish raw probes.

## Deployment and rollback

1. Save a private restorable backup of the container including the original binary, /etc/rackward and /var/lib/rackward (database and secret.key together). Test a restore in isolation. Record original binary ownership and permissions.
2. After probe tests, stage the verified binary separately. During a maintenance window stop rackward, preserve the original /usr/local/bin/rackward, install the new one with the same permissions, start rackward and inspect journalctl -u rackward. Leave the database and settings untouched.
3. Edit the existing SNMP source. Enter 10 in Cisco VLAN IDs (v3, optional), Test and Save. Only add IDs already authorized for this SNMP user. A possible final list is 10,20,30,40,50,60,99,220. Each adds up to three walks in vlan-N. Maximum 64 IDs, range 1 through 4094. Empty or denied contexts produce a warning. A missing per-context port map falls back to the default bridge mapping. Test the OpenWrt source again for src_ip decoding.
4. To roll back, first clear the VLAN field and save, or remove vlan_contexts from YAML. Stop the service, restore the original binary and restart. Restore the backup if settings cannot be read. An official upgrade can replace this build.

## Optional GitHub fork

Use a clean clone of your own fork of Bestbow35/rackward. Do not push a local snapshot with unrelated history. The supplied patch applies to the upstream release.

```sh
git switch -c feature/snmp-vlan-openwrt v1.20.0
git apply --check ../rackward-lab-ci.patch
git apply --index ../rackward-lab-ci.patch
git diff --cached --stat
```

Review, test and commit locally before deciding whether to publish. Keep credentials and device data outside Git. If distributing a build, include the corresponding source, license and notices in accordance with the upstream license.
