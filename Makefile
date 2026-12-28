srcdir = .
current_dir = $(shell pwd)
devver = $(shell date +%s)
package_name ?= oum
VERSION := $(shell grep '^RELEASE_VERSION=' version | cut -d= -f2)
HOST_ARCH := $(shell uname -m)
DEB_ARCH := $(if $(filter aarch64 arm64,$(HOST_ARCH)),arm64,amd64)
RPM_ARCH := $(if $(filter aarch64 arm64,$(HOST_ARCH)),aarch64,x86_64)

TI_BIN ?= artifacts/oum-ti-$(RPM_ARCH)

.PHONY: help dist-tarball deps ti-test ti-prep ti-host \
	build-el8 build-el9 build-el10 build-amzn2023 \
	build-fc43 build-fc44 build-fc45 \
	build-u22 build-u24 build-u26 build-d12 build-d13

help:
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@echo "  help           Show this help"
	@echo "  ti-test        Run oum-ti unit tests"
	@echo "  ti-prep        Test and build static oum-ti for x86_64 and aarch64"
	@echo "  dist-tarball   Build SOURCES/oum-$$VERSION.tar.gz from src/oum"
	@echo "  build-el8      Build RPM for Rocky/EL 8 (local mock)"
	@echo "  build-el9      Build RPM for Rocky/EL 9 (local mock)"
	@echo "  build-el10     Build RPM for Rocky/EL 10 (local mock)"
	@echo "  build-amzn2023 Build RPM for Amazon Linux 2023 (local mock)"
	@echo "  build-fc43     Build RPM for Fedora 43 (local mock)"
	@echo "  build-fc44     Build RPM for Fedora 44 (local mock)"
	@echo "  build-fc45     Build RPM for Fedora 45 (local mock)"
	@echo "  build-u22      Build DEB for Ubuntu 22.04 (jammy)"
	@echo "  build-u24      Build DEB for Ubuntu 24.04 (noble)"
	@echo "  build-u26      Build DEB for Ubuntu 26.04 (resolute)"
	@echo "  build-d12      Build DEB for Debian 12 (bookworm)"
	@echo "  build-d13      Build DEB for Debian 13 (trixie)"

ti-test:
	PATH="$$HOME/.cargo/bin:$$PATH" CARGO_TARGET_DIR="$(current_dir)/src/oum/ti/target" \
		sh -c 'cd src/oum/ti && cargo test --locked'

ti-prep:
	scripts/build-oum-ti-static.sh x86_64
	$(MAKE) ti-test
	scripts/build-oum-ti-static.sh aarch64

ti-host:
	@if [ ! -x "$(TI_BIN)" ]; then \
		scripts/build-oum-ti-static.sh $(RPM_ARCH); \
	fi

dist-tarball: ti-host
	rm -f SOURCES/oum-$(VERSION).tar.gz
	mkdir -p SOURCES
	@if [ ! -x "$(TI_BIN)" ]; then \
		echo "ERROR: static oum-ti binary missing: $(TI_BIN)"; \
		exit 1; \
	fi
	tmpdir=$$(mktemp -d); \
	cp -a src/oum $$tmpdir/oum-$(VERSION); \
	rm -rf $$tmpdir/oum-$(VERSION)/ti/target; \
	install -m755 "$(TI_BIN)" $$tmpdir/oum-$(VERSION)/oum-ti; \
	tar -C $$tmpdir -czf SOURCES/oum-$(VERSION).tar.gz oum-$(VERSION); \
	rm -rf $$tmpdir
	ls -la SOURCES/oum-$(VERSION).tar.gz

deps: dist-tarball

build-el8: dist-tarball
	build-project.sh oum oum.spec el8-$(RPM_ARCH)

build-el9: dist-tarball
	build-project.sh oum oum.spec el9-$(RPM_ARCH)

build-el10: dist-tarball
	build-project.sh oum oum.spec el10-$(RPM_ARCH)

build-amzn2023: dist-tarball
	build-project.sh oum oum.spec amzn2023-$(RPM_ARCH)

build-fc43: dist-tarball
	build-project.sh oum oum.spec fc43-$(RPM_ARCH)

build-fc44: dist-tarball
	build-project.sh oum oum.spec fc44-$(RPM_ARCH)

build-fc45: dist-tarball
	build-project.sh oum oum.spec fc45-$(RPM_ARCH)

define deb_build
	rm -rf tmp && mkdir -p tmp DEB
	mkdir -p ~/rpmbuild/SOURCES ~/rpmbuild/SPECS
	cp -a SOURCES/* ~/rpmbuild/SOURCES/
	cp oum.spec ~/rpmbuild/SPECS/
	export CI_PIPELINE_ID=0"$(devver)"; export CI_PROJECT_DIR=$(current_dir); \
	dist=$(1) arch=$(DEB_ARCH) ~/bin/build-debian-3.sh --packages $(package_name) oum.spec $(current_dir)/DEB/
endef

build-u22: dist-tarball
	$(call deb_build,jammy)

build-u24: dist-tarball
	$(call deb_build,noble)

build-u26: dist-tarball
	$(call deb_build,resolute)

build-d12: dist-tarball
	$(call deb_build,bookworm)

build-d13: dist-tarball
	$(call deb_build,trixie)
