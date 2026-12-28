FROM  amazonlinux:2

MAINTAINER support <support@atomicorp.com>

ADD builder.sh /builder.sh

RUN \
	yum -y install deltarpm && \
	yum -y upgrade && \
	yum -y groupinstall "Development Tools" && \
	yum -y install sqlite-devel shadow-utils  yum-utils  mariadb-devel libevent-devel GeoIP GeoIP-devel lua-devel  pcre2-devel postgresql-devel mariadb-server python3 python3-devel python3-setuptools bzip2-devel




WORKDIR /data

VOLUME /data
VOLUME /patches

RUN groupadd -r gitlab-runner -g 478
RUN useradd -u 480 -r -g gitlab-runner gitlab-runner

# we have to run as root so that we can apt-get update
ENTRYPOINT ["/builder.sh"]
