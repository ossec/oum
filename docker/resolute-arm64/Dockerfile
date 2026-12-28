# Ubuntu 26.04 LTS (Resolute Raccoon) oum DEB builder
# Ownership of /data is handled by podman run --userns=keep-id (see build-debian-3.sh).
FROM docker.io/library/ubuntu:26.04
ENV DEBIAN_FRONTEND=noninteractive

RUN \
        apt-get update && \
        apt-get -y upgrade && \
        apt-get install -y fakeroot rpm2cpio devscripts bc debhelper perl \
                lsb-release git && \
        apt-get clean && \
        install --directory -m 0755 /data

WORKDIR /data

ENTRYPOINT ["/data/builder.sh"]
