%define _prefix /usr
# Prebuilt static binary has no debug sources for the debugsource package.
%global debug_package %{nil}

Summary: OSSEC Updater Modified
Name:    oum
Version: 3.0.0
Release: RELEASE-AUTO%{?dist}.art
Source0: oum-%{version}.tar.gz
License: AGPL
URL: https://www.ossec.net
Vendor: Atomicorp https://www.atomicorp.com
Packager: https://www.atomicorp.com
Group: System Environment/Libraries
BuildRoot: %{_tmppath}/%{name}-%{version}-%{release}-root
Prefix: %{_prefix}
ExclusiveArch:  x86_64 aarch64

Requires: ossec-hids-server
Requires: curl
Requires: tar
Requires: gzip
Requires: which

%description
OUM (OSSEC Updater Modified) downloads and applies Atomicorp OSSEC rule
and threatfeed updates.

%prep
%autosetup

%build
test -x ./oum-ti

%install
mkdir -p %{buildroot}/usr/sbin/
mkdir -p %{buildroot}/var/ossec/etc/
mkdir -p %{buildroot}/etc/cron.hourly/
install -m755 oum.sh %{buildroot}/usr/sbin/oum
install -m755 oum-ti %{buildroot}/usr/sbin/oum-ti
install -m755 cron/oum-ti %{buildroot}/etc/cron.hourly/oum-ti
install -m600 oum.conf %{buildroot}/var/ossec/etc/oum.conf


%clean
rm -rf $RPM_BUILD_ROOT

%files
%defattr(-,root,root,-)
%license LICENSE
%config(noreplace) /var/ossec/etc/oum.conf
/usr/sbin/oum
/usr/sbin/oum-ti
/etc/cron.hourly/oum-ti


%changelog
* Tue Dec 22 2026 Scott R. Shinn <scott@atomicorp.com> - 3.0.0-RELEASE-AUTO
- Add Fedora 45 and Debian 12 packaging
- Publish aarch64/arm64 packages for current RPM and DEB targets
- Install packages with apt-get on Debian/Ubuntu as well as dnf/yum
- Add oum-ti Rust reporter for OSSEC alert threat intelligence
- Ship a static oum-ti binary built once in the pipeline prep stage

* Mon Aug 10 2026 Scott R. Shinn <scott@atomicorp.com> - 2.0.1-RELEASE-AUTO
- Component-wise version compare (replace bc float compare)
- Pass curl credentials via --config - (not visible in process args)
- Fix update_version to append missing keys; abort on failed rule copy
- Restrictive umask when writing oum.conf; strip CRLF in VERSION files
- Fail-fast debian builder.sh scripts; remove plaintext test secrets from README

* Mon Aug 10 2026 Scott R. Shinn <scott@atomicorp.com> - 1.1.1-RELEASE-AUTO
- Fix rule lint failure restore (nested cp) and rm typo
- Fix -y / global CLI options; prefer dnf then yum for install
- Use curl --user for auth; never source remote VERSION files
- Threatfeed: root:ossec perms, nullglob-safe chown, run ossec-makelists
- Defer prereqs so help/version work without OSSEC installed

* Mon Aug 10 2026 Scott R. Shinn <scott@atomicorp.com> - 1.1.0-RELEASE-AUTO
- Modernize packaging for Rocky 8/9/10, Ubuntu 22/24/26, Debian 13
- Align Source0 with local src/oum tarball
- Refresh ossec.conf rules.d/decoders.d check for modern Atomicorp layouts (#17)

* Sat Feb 20 2021 support <support@atomicorp.com> - 0.2-RELEASE-AUTO
- Adds download response code checking
- Checks for decoders.d in ossec.conf in prereq
- Adds dependency checks for which
- Returns output when no updates are available
- Checks for username/password configuration
- Adds support for alternate update parameter: upgrade
- Bugfix: Fixes threatfeed version detection

* Tue Sep 8 2020 support <support@atomicorp.com> - 0.1-RELEASE-AUTO
- Init
