#!/bin/bash

if [ ! -f package/version ]; then
        echo
        echo "Error: version not detected $(pwd)"
        echo
  ls -la
        exit 1
fi

source package/version
CI_PIPELINE_ID=$(cat package/release)
DIST=$(awk -F'=' '/_CODENAME/{print$NF}' /etc/lsb-release)

pushd package
  dch -c debian/changelog  -b -v $DEB_VERSION-$CI_PIPELINE_ID$DIST -D $DIST "$CHANGELOG"

  cp debian/source/Makefile . 
  ls -la debian/rules
  chmod a+x debian/rules
  ls -la /usr/share/
  whoami

  fakeroot debian/rules clean
  fakeroot debian/rules binary
popd
