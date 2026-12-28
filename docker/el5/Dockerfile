FROM  centos:5

MAINTAINER support <support@atomicorp.com>

ADD builder.sh /builder.sh
ADD CentOS-Base.repo /root/CentOS-Base.repo
ADD atomic.repo /root/atomic.repo

RUN \
	rm -f /etc/yum.repos.d/* && \
	cp /root/*.repo /etc/yum.repos.d/ && \
	yum -y downgrade libselinux && \
	yum -y install gcc make cmake wget && \
	yum -y install shadow-utils  yum-utils rpm-build openssl101e-devel ;  \
	echo "Success"



WORKDIR /data

VOLUME /data
VOLUME /patches

RUN groupadd -r gitlab-runner -g 478
RUN useradd -u 480 -r -g gitlab-runner gitlab-runner

# we have to run as root so that we can apt-get update
ENTRYPOINT ["/builder.sh"]
