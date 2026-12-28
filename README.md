# OUM (OSSEC Updater Modified)

OUM downloads and applies Atomicorp OSSEC CRS rules and Atomicorp threatfeed
updates for systems running `ossec-hids-server`.

## Requirements

- Atomicorp OSSEC HIDS server (`ossec-hids-server`)
- Subscription credentials for `updates.atomicorp.com`
- Supported platforms (packaged builds): Rocky/RHEL/CentOS 8–10, Amazon Linux 2023,
  Fedora 43/44/45, Ubuntu 22.04/24.04/26.04, Debian 12/13
- Architectures: x86_64/amd64 and aarch64/arm64

## Install

Use the OUM installer (configures the Atomic repo and installs the package):

```bash
curl -fsSL -o /tmp/oum-installer.sh https://updates.atomicorp.com/installers/oum
# Review /tmp/oum-installer.sh, then:
bash /tmp/oum-installer.sh
```

Or enable the Atomic repository, then install the package:

```bash
curl -fsSL -o /tmp/atomic-installer.sh https://updates.atomicorp.com/installers/atomic
# Review /tmp/atomic-installer.sh, then:
bash /tmp/atomic-installer.sh

# RPM families
dnf install oum   # or: yum install oum
# Debian/Ubuntu
apt-get install oum
```

## Usage

```bash
oum configure          # store subscription username/password
oum list               # show pending rules/threatfeed updates
oum update             # apply updates (prompts)
oum -y update          # non-interactive update
oum report             # submit threat intelligence now
oum version
oum help
```

Configuration is stored in `/var/ossec/etc/oum.conf` (`USERNAME`, `PASSWORD`,
optional `EXCLUDE_RULES`, `THREAT_REPORT`, `THREAT_FREQUENCY`).

`oum-ti` scans community OSSEC `/var/ossec/logs/alerts/alerts.json`
(`rule.sidid`, top-level `srcip`/`dstip`, `TimeStamp`) and reports aggregated
rule/source/destination counts to Atomicorp. It runs from
`/etc/cron.hourly/oum-ti`. Sharing is controlled by `THREAT_REPORT` in
`/var/ossec/etc/oum.conf`: `yes` submits reports, `no` disables them.
`oum-ti -h` lists options, config keys, and alert qualification rules.

OUM installs CRS XML under `/var/ossec/etc/decoders.d` and
`/var/ossec/etc/rules.d`, and threat lists under `/var/ossec/etc/lists/threat/`.
Ensure `ossec.conf` uses `decoder_dir` / `rule_dir` for those directories, and
declare threat list files under `<rules>` when using the threatfeed.

## Documentation

User documentation lives in the Atomicorp documentation set under
**Free and Open Source Community Projects → OUM**.

## Testing

Use an Atomicorp test subscription (or your own credentials) via `oum configure`.
Do not commit credentials to the repository.
