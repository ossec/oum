#!/bin/bash

#if [ ! -f package/version ]; then
#        echo
#        echo "Error: version not detected $(pwd)"
#        echo
#	ls -la
#        exit 1
#fi

#source package/version
#CI_PIPELINE_ID=$(cat package/release)

yum-builddep -y /package/package.src.rpm



rpmbuild --rebuild /package/package.src.rpm
if [ $? -ne 0 ]; then
	echo
	echo "Error: rpmbuild failed"
	echo
	exit 1
fi

find /usr/src/rpm/RPMS/ -name \* -type f -exec mv {} /package/ \;

# Sign on el5

