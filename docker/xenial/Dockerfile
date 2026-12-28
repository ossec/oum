FROM ubuntu:16.04

MAINTAINER Support <support@atomicorp.com>

RUN  \
        apt-get update && \
        apt-get -y upgrade && \
        apt-get install -y fakeroot rpm2cpio gcc-5-plugin-dev devscripts bc autoconf libxml2-dev liblua5.1-0-dev  dh-autoreconf libpcre3-dev pkg-config git libgeoip-dev  libpcre2-dev  libssl-dev linux-libc-dev libmysqlclient-dev libsqlite3-dev zlib1g-dev libaudit-dev libbz2-dev&& \
        apt-get clean


RUN install --directory -m 0755 /data && \
    install --directory -m 0755 /patches


WORKDIR /data

VOLUME /data
VOLUME /patches

RUN groupadd -r gitlab-runner -g 478
RUN useradd -u 480 -r -g gitlab-runner gitlab-runner

# we have to run as root so that we can apt-get update
ENTRYPOINT ["/data/builder.sh"]
