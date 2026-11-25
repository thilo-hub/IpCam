#!/bin/sh -e

TOOLS="$(dirname "$0")"
# Usage $0 local-listen-ip  target-ip
LOCALIP=$1
REMOTEIP=$2


echo "Check if patched database exists and if not create"
test -d my-ca || ( mitmdump --set confdir=./my-ca -n -r /dev/null
                   $TOOLS/setup_target_certs.sh $REMOTEIP ) ||
		   exit -1

if [ ! -d my-ca ] ; then
    echo "Failed generate certificates" >&2
    exit -1
fi
echo "Get list of known host-names to redirect"
HOSTS="$(for i in tgt/tuya_user/*.value ; do jq 2>/dev/null <$i -r  '.[]| values' ; done | egrep '\.com' |  sed 's|^.*://||; s|/.*||;s/:.*//' | sort -u | tr '\n' ' ')"

echo "Remote /etc/hosts should look like"
echo "#----------------"
(
curl ftp://root@$REMOTEIP/etc/hosts 2>/dev/null | grep localhost
echo "$LOCALIP $HOSTS" 
) | tee etc.hosts 
echo "#----------------"
echo "Patch remote /etc/hosts"
curl --upload-file etc.hosts ftp://root@$REMOTEIP/etc/hosts 



echo "Certificates for mitmproxy generated and pubished to target $REMOTEIP"
echo "Ensure on the remote host is uploaded "
# sudo SSLKEYLOGFILE="$PWD/sslkeylogfile.txt"   mitmdump -w tuya1.dmp   \
echo Please run below as root:

echo sudo SSLKEYLOGFILE="$PWD/sslkeylogfile.txt"   \
  MITMPROXY_TUYAKEYS="tgt/tuya_user/gw_ai.value"  \
    mitmweb  --web-host $LOCALIP --set web_port=8084 \
	    --set confdir=$PWD/my-ca   \
	    -w proxy_log_file.dmp \
	    --mode reverse:tls://m1-eu.lifeaiot.com:8883@$LOCALIP:8883   \
	    --mode reverse:https://a1-eu.lifeaiot.com:443@$LOCALIP:443    \
	    --mode reverse:https://a3-eu.lifeaiot.com:443@$LOCALIP:446   \
	    --mode reverse:https://h6-eu.iot-dns.com:443@$LOCALIP:447 \
	    -s $TOOLS/tuyapacket.py

