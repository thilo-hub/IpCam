#!/bin/sh

# Create patched tuya configuration for target
# load and decrypt database/key
# create patch-ca certificate file
# recreate database and upload

IP=$1

TOOL="$(dirname "$0")"

echo "Check target online"

ping -c 1 -t 1  $IP || ( echo "Offline"; false )  ||  exit 9

echo "Get and decrypt target database"
mkdir -p tgt/patched
#Try orig - if patched system is running...
curl --output-dir tgt ftp://root@$IP/data/orig/etc/config/tuya_user.db  -O ||
    curl --output-dir tgt ftp://root@$IP/etc/config/tuya_user.db -O
curl --output-dir tgt ftp://root@$IP/etc/config/tuya_enckey.db -O
#Needed since patching requires previous extract.... (bug in script)

if [ ! -f tgt/tuya_user.db ]; then
    echo "No target data..." >&2
    exit 9
fi
$TOOL/parse_db.pl tgt/tuya_user.db || exit 1

echo "Prepare new certificates for mitmproxy"

openssl x509 -in my-ca/mitmproxy-ca-cert.pem -outform DER | 
	 openssl enc -base64 -A  | tr '\n' '\0' >tgt/tls_ca0.value
# $TOOL/parse_db.pl ../../tgt-6/mtdblock6.d/test/tuya_user.db  tgt/tls_ca0.value gw_ai.value >tgt/patched/tuya_user.db
# Fixup (compress) json files 
echo "Replace certificates in database"
for js in tgt/*.value.json; do test -r "$js" && jq -c < "$js" > tgt/$(basename "$js" .json) ; done
$TOOL/parse_db.pl tgt/tuya_user.db tgt/*.value >tgt/patched/tuya_user.db

echo "Upload updated database to target"
curl ftp://root@$IP/etc/config/tuya_user.db --upload-file tgt/patched/tuya_user.db 

echo "Please restart tuya_ipc to use new certs"

