#
# Atomicorp — install layout for the oum Debian package
#

DESTDIR ?= ./
DIR=$(DESTDIR)/var/ossec

.PHONY: all build clean install

all: install

build:
	test -x ./oum-ti

clean:
	rm -rf ti/target

install: build
	mkdir -p $(DESTDIR)/var/ossec/etc/
	mkdir -p $(DESTDIR)/usr/share/licenses/oum/
	mkdir -p $(DESTDIR)/usr/sbin/
	mkdir -p $(DESTDIR)/etc/cron.hourly/
	cp -p ./oum.conf $(DESTDIR)/var/ossec/etc/
	cp -p ./LICENSE $(DESTDIR)/usr/share/licenses/oum/
	cp -p ./oum.sh $(DESTDIR)/usr/sbin/oum
	install -m755 ./oum-ti $(DESTDIR)/usr/sbin/oum-ti
	install -m755 ./cron/oum-ti $(DESTDIR)/etc/cron.hourly/oum-ti
	chmod 755 $(DESTDIR)/usr/sbin/oum
	chmod 600 $(DESTDIR)/var/ossec/etc/oum.conf
	chmod 644 $(DESTDIR)/usr/share/licenses/oum/LICENSE
