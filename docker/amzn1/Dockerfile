FROM  amazonlinux:1

MAINTAINER support <support@atomicorp.com>

ADD builder.sh /builder.sh

# We dont have time for your shebang antics.

RUN \
	yum -y install deltarpm && \
	yum -y upgrade && \
	yum -y groupinstall "Development Tools" && \
	yum -y install sqlite-devel shadow-utils  yum-utils mysql-devel python36-tools find  bzip2-devel&& \
	ln -sf /usr/lib64/python3.6/Tools/scripts/pathfix.py /usr/bin/pathfix.py 



WORKDIR /data

VOLUME /data
VOLUME /patches

RUN groupadd -r gitlab-runner -g 478
RUN useradd -u 480 -r -g gitlab-runner gitlab-runner

# we have to run as root so that we can apt-get update
ENTRYPOINT ["/builder.sh"]
