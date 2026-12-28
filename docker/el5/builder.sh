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

# Perl issue for el5
cd ~
wget http://www.cpan.org/src/5.0/perl-5.10.0.tar.gz
tar xvf perl-5.10.0.tar.gz
pushd perl-5.10.0
	sh Configure -de -Dusethreads 
	make
	make install
popd

export PATH=/usr/local/bin:$PATH

yum-builddep -y /package/package.src.rpm
if [ $? -ne 0 ]; then
	echo
	echo "Error: yum-builddep failed"
	echo
	exit 1

fi




rpmbuild --rebuild --define 'dist .el5' /package/package.src.rpm
if [ $? -ne 0 ]; then
	echo
	echo "Error: rpmbuild failed"
	echo
	exit 1
fi

find /usr/src/redhat/RPMS -name \* -type f -exec mv {} /package/ \;

# Sign on el5

