#!/bin/bash
set -euo pipefail

if [ ! -f package/version ]; then
        echo
        echo "Error: version not detected $(pwd)"
        echo
        ls -la
        exit 1
fi

# shellcheck source=/dev/null
source package/version
CI_PIPELINE_ID=$(cat package/release)
if [ -f /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        DIST="${VERSION_CODENAME:-$VERSION_ID}"
else
        DIST=$(awk -F'=' '/_CODENAME/{print$NF}' /etc/lsb-release)
fi

pushd package
        dch -c debian/changelog -b \
                -v "${DEB_VERSION}-${CI_PIPELINE_ID}${DIST}" \
                -D "${DIST}" \
                "${CHANGELOG}"

        cp debian/source/Makefile .
        chmod a+x debian/rules

        fakeroot debian/rules clean
        fakeroot debian/rules binary
popd
