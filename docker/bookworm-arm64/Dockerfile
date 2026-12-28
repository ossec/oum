FROM docker.io/library/debian:bookworm
ARG USERNAME
ARG UID
ENV DEBIAN_FRONTEND=noninteractive

RUN \
        echo "Username is $USERNAME" && \
        useradd -u $UID -r $USERNAME || : && \
        apt-get update && \
        apt-get -y upgrade && \
        apt-get install -y fakeroot rpm2cpio devscripts bc debhelper perl \
                lsb-release git && \
        apt-get clean && \
        install --directory -m 0755 /data

WORKDIR /data

ENTRYPOINT ["/data/builder.sh"]
