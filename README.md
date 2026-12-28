# OUM (OSSEC Updater Modified) 3.0.0

[![GitHub release (latest by date)](https://img.shields.io/github/v/release/ossec/oum)](https://github.com/ossec/oum/releases)
[![GitHub license](https://img.shields.io/github/license/ossec/oum)](https://github.com/ossec/oum/blob/main/LICENSE)

OUM, short for OSSEC Updater Modified, downloads and applies Atomicorp OSSEC CRS
rules and Atomicorp threatfeed updates on community OSSEC HIDS servers. Version
3.0 also includes `oum-ti`, which reports aggregated threat intelligence from
community OSSEC `alerts.json`.

- Project: https://github.com/ossec/oum
- Website: https://www.ossec.net
- Current stable release: [v3.0.0](https://github.com/ossec/oum/releases/tag/v3.0.0)
- LLM discovery file: [llms.txt](llms.txt)
- Package name: `oum`
- License: [AGPL-3.0](LICENSE)

OUM is for community OSSEC installed under `/var/ossec`. It is not used on
Atomic OSSEC, AWP, or ASL systems.

## Requirements

- Community OSSEC HIDS server (`ossec-hids-server`)
- Subscription credentials for `updates.atomicorp.com`
- Supported platforms (packaged builds): Rocky/RHEL/CentOS 8-10, Amazon Linux 2023,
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

## Configuration

Configuration is stored in `/var/ossec/etc/oum.conf`:

- `USERNAME` / `PASSWORD`: subscription credentials for `updates.atomicorp.com`
- `EXCLUDE_RULES`: CRS rule files to remove after each rules update
- `THREAT_REPORT`: `yes` submits `oum-ti` reports, `no` disables them
- `THREAT_FREQUENCY`: `hourly` or `daily`

`oum-ti` scans community OSSEC `/var/ossec/logs/alerts/alerts.json`
(`rule.sidid`, top-level `srcip`/`dstip`, `TimeStamp`) and reports aggregated
rule/source/destination counts to Atomicorp. It runs from
`/etc/cron.hourly/oum-ti`. `oum-ti -h` lists options, config keys, and alert
qualification rules.

OUM installs CRS XML under `/var/ossec/etc/decoders.d` and
`/var/ossec/etc/rules.d`, and threat lists under `/var/ossec/etc/lists/threat/`.
Ensure `ossec.conf` uses `decoder_dir` / `rule_dir` for those directories, and
declare threat list files under `<rules>` when using the threatfeed.

## Documentation

- [README.md](README.md): install and usage
- [CHANGELOG.md](CHANGELOG.md): release notes
- [llms.txt](llms.txt): short project summary for automated discovery
- User documentation also lives in the Atomicorp documentation set under
  **Free and Open Source Community Projects → OUM**

## Testing

Use an Atomicorp test subscription (or your own credentials) via `oum configure`.
Do not commit credentials to the repository.

## License

OUM is licensed under the [GNU Affero General Public License version 3](LICENSE).
