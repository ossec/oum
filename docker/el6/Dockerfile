FROM  centos:6

MAINTAINER support <support@atomicorp.com>

ADD builder.sh /builder.sh

RUN \
	yum -y install gcc make cmake pkgconfig automake15 autoconf automake \
	coreutils glibc-devel libtool policycoreutils-python curl perl && \
	yum -y install shadow-utils  yum-utils rpm-build \
	echo "Success"



WORKDIR /data
VOLUME /data

RUN groupadd -r gitlab-runner -g 478
RUN useradd -u 480 -r -g gitlab-runner gitlab-runner

# we have to run as root so that we can apt-get update
ENTRYPOINT ["/builder.sh"]
