# Analysing LSC IP Camera 

Content:
 - Systeminfo
 - System boot
 - Flash content
 - Firmware update description
 - Recreate a better fw-update package
 - System secrets and configurations
 - Initial hack (before I understood the system)
 - Comfort hack
 - Man-In-The-Middle tracing

## Systeminfo

![System](docs/board-2.jpg)

- CPU: AK3918AV130
- ARM926EJ-S rev 5 (v5l) ( Arm9  900Mhz incl. NN core)
- 8MB Flash
- 64MB Ram

- Linux anyka 4.4.302-cip94 #5 Tue Sep 23 11:23:03 CST 2025 armv5tejl GNU/Linux

## Current state

The available interceptions to the system:

![Overview](docs/system_state.png)

The different ways are described further down

## System boot

/proc/cmdline
```console=ttySAK0,115200n8 root=/dev/mtdblock5 rootfstype=squashfs init=/sbin/init mtdparts=spi-nor:200K@0x0(UBOOT),4K@0x32000(ENV),4K@0x33000(ENVBK),64K@0x34000(DTB),1536K@0x44000(KERNEL),1008K@0x1c4000(ROOTFS),256K@0x2c0000(CONFIG),13312K@0x300000(APP) mem=64M memsize=64M```

## Flash info

- Count of MTD devices:           8
- Present MTD devices:            mtd0, mtd1, mtd2, mtd3, mtd4, mtd5, mtd6, mtd7
- Sysfs interface supported:      yes

| id   | Name   | Type | Size |
|------|--------|------|------|
| mtd0 | UBOOT  | nor  | 50 (204800 bytes, 200.0 KiB) |
| mtd1 | ENV    | nor  | 1 (4096 bytes, 4.0 KiB) |
| mtd2 | ENVBK  | nor  | 1 (4096 bytes, 4.0 KiB) |
| mtd3 | DTB    | nor  | 16 (65536 bytes, 64.0 KiB) |
| mtd4 | KERNEL | nor  | 384 (1572864 bytes, 1.5 MiB) |
| mtd5 | ROOTFS | nor  | 252 (1032192 bytes, 1008.0 KiB) |
| mtd6 | CONFIG | nor  | 64 (262144 bytes, 256.0 KiB) |
| mtd7 | APP    | nor  | 1280 (5242880 bytes, 5.0 MiB) |

## Firmware update description
If a sd-card is installed, 
 - fw-updates/Part-5/etc/init.d/rc.local:  /usr/sbin/main.sh &
 -> fw-updates/Part-7/sbin/main.sh:service.sh start &
 -> fw-updates/Part-7/sbin/service.sh:update_sd ()
   --> mount sd-card, copy some stuff ->/tmp
   --> call /usr/sbin/tf_update.sh:
   
``` sh
   VerSearch() 
{
        local Path=$1
        Path=${Path%*/}
        local FunRet=""
        local FileName=""
        if [ ! -d "${Path}" ]; then
                echo -e "\033[1;31m""The Version Path \"${Path}\" Is Not Exist.""\033[0m"
                return 0
        fi

        FunRet=`ls -a ${Path}/*.bin 2> /dev/null | wc -l`
        if [ ${FunRet} == "0" ]; then
                echo -e "\033[1;31m""The Version Path \"${Path}\" Is Not Exist *.bin.""\033[0m"
        else
                for FileName in `ls -a ${Path}/*.bin`
                do
                        if [ x"${FileName}" != x"." -a x"${FileName}" != x".." ]; then
                                if [ -f "${FileName}" ]; then
                                        cp /usr/bin/system_upgrade /tmp/system_upgrade -rf
                                        system_upgrade ${FileName} 0
                                fi
                        fi
                done
        fi
        

}

VerSearch /mnt/
```
 Essentially searching for a file *.bin on the sd-card root
 and if found call the binary system_upgrade (noticed the logic error above??)
 
### System update file format

Any file with the ending *.bin will be considered an update!

This is essentially a formatted binary file (see below)

The tools ```parse_update_bundle.pl``` and ```create_update_bundle.pl``` can manage this firmware update.


Format:
```
8 bytes    Magic:   HUTONG
48 bytes   Name:    HT_IPC280KS2_GNA_TUYA_AK3918AV130L
4 * 32 bit Version:  6.2802.78.158
11 * { 32 bit Part# , 32 Bit data-length, 32 Byte SHA256 }
{... partiton-content catenated ...}
```

if the SHA256 matches and the version is greater then the version stored in /usr/share/VERSION,
    the flash partition(s) mentioned in the update file are replaced.

WARNING: There seems to be no backup or recovery done. If the flash update is interrupted the system might be bricked.
I can also see, that if some partitions are OK but a later is NOT, the system will stay inconsistent.
The first n- good partions are updated and the other stay untouched...

## Dissect update bundle

If you have retrieved an official firmware update package by some means.

1. Extract the content ( assuming the bin file is the update )

```
    tools/parse_update_bundle.pl fw-updates/177630271286884dbc63f.bin

    P:3 L:58229      SHA256:4d986cbb137e3f2b166eb66830e1e02eeabf6cb50d928ee17abe9bded3647170
    P:4 L:1570208    SHA256:86bde04e57cd122d082bea5d007b580137ec9e9e9fa9a84143ef27a26f56ac7d
    P:5 L:1003520    SHA256:c29d8a59ad6e12f2933aee10c125e0926776ee02f491b85e7a9df195be0c4fb6
    P:7 L:4743168    SHA256:10ba2fda5d13f3d90bb53c6e8daec9e2808b3a60e51589be49dc68225f4ffc72
    P:0 L:0  SHA256:0000000000000000000000000000000000000000000000000000000000000000
    P:0 L:0  SHA256:0000000000000000000000000000000000000000000000000000000000000000
    P:0 L:0  SHA256:0000000000000000000000000000000000000000000000000000000000000000
    P:0 L:0  SHA256:0000000000000000000000000000000000000000000000000000000000000000
    P:0 L:0  SHA256:0000000000000000000000000000000000000000000000000000000000000000
    P:0 L:0  SHA256:0000000000000000000000000000000000000000000000000000000000000000
    P:0 L:0  SHA256:0000000000000000000000000000000000000000000000000000000000000000
    7375125 Data (58229) OK -> fw-updates/177630271286884dbc63f.bin.Part-3
    7316896 Data (1570208) OK -> fw-updates/177630271286884dbc63f.bin.Part-4
    5746688 Data (1003520) OK -> fw-updates/177630271286884dbc63f.bin.Part-5
    4743168 Data (4743168) OK -> fw-updates/177630271286884dbc63f.bin.Part-7
```
This leaves the 4 partitions as shown above

They can be extracted using standard tooling:

```
% unsquashfs -d Part-7  177630271286884dbc63f.bin.Part-7
Parallel unsquashfs: Using 14 processors
268 inodes (177 blocks) to write

[=============================================================================================================================|] 445/445 100%

created 96 files
created 8 directories
created 172 symlinks
created 0 devices
created 0 fifos
created 0 sockets
created 0 hardlinks

% unsquashfs -d Part-5  177630271286884dbc63f.bin.Part-5
Parallel unsquashfs: Using 14 processors
179 inodes (47 blocks) to write

[=============================================================================================================================|] 226/226 100%

created 30 files
created 19 directories
created 149 symlinks
created 0 devices
created 0 fifos
created 0 sockets
created 0 hardlinks
```

Once you have an existing update, you can fix/modify files AND version info!!
create a new update.bin package and install on the device.
The bootstrap will detect the sd-card and install the firmware update if the version is newer...

See above for possible hacks

## Create new update bundle

```
 mksquashfs 177630271286884dbc63f.bin.Part-5.d  mtd5.sqfs  -comp xz -Xdict-size 100%
```

do this for all partitions that should be updated. In case of a remote update, there might be updates in other partitions that are also needed for consistency...

## Recreate a better fw-update package

Recreate a new fw-update package: (6 2801 78 158 are version numbers)
They are also in:  Part-7/share/VERSION

6.2802.78.158

(TODO: the perl matches only mtd.*\.sqfs ... that could be better...)


```
../tools/create_update_bundle.pl  mtd3.sqfs mtd4.sqfs mtd5.sqfs mtd7.sqfs  6 2802 78 158

    Reading: mtd3.sqfs
    Create update for MTD partition: 3
    Reading: mtd4.sqfs
    Create update for MTD partition: 4
    Reading: mtd5.sqfs
    Create update for MTD partition: 5
    Reading: mtd7.sqfs
    Create update for MTD partition: 7
    Version in magic: 6.2802.78.158
    File: mtd.6.2802.78.158.bin written

```

It is NOT required to have multiple partitions in the FW file. One also works nicly. It is sometimes maybe even better to avoid bricks ....


## System configuration and secrets

### Configuration data

Partition (mtd)6 contains a jffs partion data (normally mounted to /etc/config)

This contains the perstitant storage.
/etc/passwd and /etc/shadow are (sym)linked into this. 
It also contains some tuya configuration secrets.

### Secrets
Important (encrypted) content:

      _ht_encrypt.bin     <-- Encrypted using hard-wired key ( ht_decrypt.c has it )
      tuya_enckey.db      <-- Slightly obfuscated decryption key for tuya_user.db 
      tuya_user.db        <-- Main configuration database
                              (certificates, and encryption keys for tuya communications)
                              ( parse_db.pl can read/write this )
      passwd              <-- system /etc/passwd file

### Extracting and understanding the secrets

parse_db.pl will create files (with the db-key as the name and c)
```
../../tools/parse_db.pl etc/config/tuya_user.db
Database:  version: 2, 21 entries  writectr:365 dataoffset:0x0000701c nslots:512
Extracting into:
   -> etc/config/tuya_user/tuya_seed.value (64)
   -> etc/config/tuya_user/gw_bi.value (258)
   -> etc/config/tuya_user/gw_wsm.value (227)
   -> etc/config/tuya_user/gw_di.value (700)
   -> etc/config/tuya_user/bt_encrpt_v2.value (2)
   -> etc/config/tuya_user/rcs.active.value (612)
   -> etc/config/tuya_user/tls_ca0.value (1221)
   -> etc/config/tuya_user/tls_ca_cnt.value (5)
   -> etc/config/tuya_user/is_stride.value (2)
   -> etc/config/tuya_user/e1n68c1s.value (1844)
   -> etc/config/tuya_user/p2p_pwd.value (9)
   -> etc/config/tuya_user/kv.ccode.avtive.value (2)
   -> etc/config/tuya_user/gw_ai.value (665)
   -> etc/config/tuya_user/media_log_info.value (92)
   -> etc/config/tuya_user/em_sys_env.value (20)
   -> etc/config/tuya_user/p2p_auth_info.value (22)
   -> etc/config/tuya_user/p2p_type.value (2)
   -> etc/config/tuya_user/cloud_enc_key.value (17)
   -> etc/config/tuya_user/event_spec_info.value (4008)
   -> etc/config/tuya_user/kv.meta.report.value (108)
   -> etc/config/tuya_user/wf_pt.value (55)

```
Most of the content is easy to understand/use! See also tuya documentation.


parse_db.pl will also be able to recreate the database. see below "Hacking communication -- not yet written"


## Initial hack

![PCB](docs/board.jpg)
Note: this is only needed if you don't trust the SD card process.

-- Open unit, find uart rx/tx/gnd, connect 3.3V a uart and talk to u-boot.
-- Stop u-boot from starting the kernel
-- Start kernel with special flag "init=/bin/sh"
-- mount the jffs to /etc/config
-- Modify /etc/config/passwd -> ```root::0:0:root:/:/bin/sh``` [^first]
-- unmount and normally reboot the system.

[^first]: changing the PW entry from :*: to :: effectivly means do not use shadow-file but use the password as in the field, and :: means no password. I like to keep another user toor, for whatever reasons..


The current software version keeps the uart open for login and starts a telnet daemon with login as well. This IS the comftortable way to continue hacking.




The U-Boot is configured to stop booting if a key is pressed.

My inital "hack" is to set init=/bin/sh to drop into a shell instead of booting.

After analysing the system, the obvious way is to patch the /etc/passwd to contain:

```root::0:0:root:/:/bin/sh```

This effectifly disables the root password and ignores the shadow content.

From there the full linux is available after boot.

Some full configured systems start a ftp and a telnet daemon (very insecure..)

on those, you can simply use:

* ```curl ftp://root@$IP/...```  to up and download files on the system or
* ```telnet $IP```   to get a shell for root user.

## Simple-hack

Prepare an update-file and boot once

my current approach "hack-it-open":

create a modified squash-fs that on the fly patches /etc/config/passwd to eleminate the root password stored in the shadow:

* convert ```root:*:0:0:root:/:/bin/sh``` --> ```root::0:0:root:/:/bin/sh```


Essentially: Patch: /etc/init.d/rc.local to call try_hack.sh and have it do whatever you want...

```
*** /etc/init.d/rc.local  Sun Aug 31 16:26:35 2025
--- new-root/etc/init.d/rc.local   Thu Apr  2 12:01:34 2026
***************
*** 34,39 ****
--- 34,40 ----

  ifconfig lo 127.0.0.1

+ test -f "/bin/try_hack.sh" && sh /bin/try_hack.sh
  #start system service
  if test -f "/usr/sbin/main.sh" ;then
        /usr/sbin/main.sh &
```

and place try_hack.sh in /bin:

```
(
egrep '^root::' /etc/config/passwd || sed -i.bak 's,^root:.*,root::0:0:root:/:/bin/sh,' /etc/config/passwd
(sleep 10; telnetd) &
CTR=/etc/config/hack_ctr1.txt
test -f $CTR || echo 0 > $CTR
N=$(cat $CTR)
if [ $N -lt 1 ]; then
    set -vx
    N=$(($N+1));
    echo -n $N >$CTR

    # load some modules ( vfat ? , 
    # install mmc ko
    insmod /usr/modules/mmc_core.ko
    insmod /usr/modules/mmc_block.ko
    insmod /usr/modules/ak_mci.ko
    insmod /usr/modules/exfat.ko
    insmod /usr/modules/ak_uio.ko
    sleep 1;
    sh -vx /usr/sbin/tf_mount.sh
    mount -o rw /dev/mmcblk0p1 /mnt
    mount -o remount,rw /dev/mmcblk0p1 /mnt

    mount
    lsmod

    test -r /mnt/update.bin && mv /mnt/update.bin /mnt/update.done
    sync
    HACK=/mnt/hack/install_hack.sh
    test -r $HACK && /bin/sh $HACK 
fi
) >>/etc/config/hack.log 2>&1
```


## Man-In-The-Middle 

It is possible to read ALL! traffic I have seen so far using the mitmproxy.
A decoder for the tuya specific encrypted content is provided and command 
```
sudo SSLKEYLOGFILE=$PWD/sslkeylogfile.txt \
     MITMPROXY_TUYAKEYS=tgt/tuya_user/gw_ai.value \
     mitmproxy  --set confdir=$PWD/my-ca -w proxy_log_file.dmp \
	--mode reverse:tls://m1-eu.lifeaiot.com:8883@192.168.3.250:8883 \
	--mode reverse:https://a1-eu.lifeaiot.com:443@192.168.3.250:443 \
	--mode reverse:https://a3-eu.lifeaiot.com:443@192.168.3.250:446 \
	--mode reverse:https://h6-eu.iot-dns.com:443@192.168.3.250:447 \
	-s $TOOLS/tuyapacket.py
```
adopted to your needs will do it.

The ```tools/setup_proxy.sh``` should do all the heavy lifting for you. See below!


### Deccoding all traffic 

First of all the camera needs to have telnet and ftp access for the scripts to work.

telnet is enabled by default, ftp we should manually do:

I keep the follwing on the target in ```/mnt/start_proxy.sh``` :

``` sh
#!/bin/sh

tcpsvd 0 21 ftpd -w / -t 1800 >>/tmp/ftp.log 2>&1 </dev/null &

if lsof | grep /tmp/config; then
  echo "Already running"
  exit 99;
fi
lsof | grep /config
echo Reconfiguring system
cd /
tar cf - etc | tee /tmp/etc.back.tar | tar xf - -C /tmp
mv /tmp/etc/config /tmp
ln -s /tmp/config /tmp/etc/.
mount /tmp/etc /etc
echo restarting anyka_ipc
pkill -9 anyka_ipc
sleep 10
lsof | grep /config
```

Executing should show:
```
[root@anyka ~]$ /mnt/start_proxy.sh
628     /usr/bin/anyka_ipc      /etc/config/tuya_enckey.db
628     /usr/bin/anyka_ipc      /etc/config/tuya_user.db
Reconfiguring system
restarting anyka_ipc
848     /usr/bin/anyka_ipc      /tmp/config/tuya_enckey.db
848     /usr/bin/anyka_ipc      /tmp/config/tuya_user.db
[root@anyka ~]$ 
```
This log shows the camera is now using a temporary config.
This might be good if you don't want to modify anything.
After a reboot - all configs/certs are back to the value stored in flash!!!
and you have to prepare all over again....


### Prepare man-in-the-middle trace:

The script ``` sh $TOOLS/setup_proxy.sh $LOCALIP $IP```
will do all required setups and start the mitmweb interface.

After executing, go to the target and restart anyka_ipc ```pkill -9 anyka_ipc```.

After some seconds it show start showing decoded communication. 

If you want to use wireshark or similar, the SSLKEYLOGFILE env is set to: ```$PWD/sslkeylogfile.txt``` and my-ca/* contains the used certificates/keys


![mitm-screen-capture](docs/mitm.png)


## Todo

- Analyse the usage of the cloud storage interfaces
  And create a self-hosted service

- Analyse the file /usr/local/model_0x0A000000_V1.1.0.bin it provides a NN model. I assume it should be possible to understand and "repurpose"


- Rebuild kernel / modules


- Make a firmware update that prevents automated updates from running
  Hint:  replace the update 
  ``` mv ./fw-updates/Part-7/bin/system_upgrade ./fw-updates/Part-7/bin/system_upgrade.orig ```
and install the below script instead
```/bin/sh
#!/bin/sh
echo "Check for requested update with: $@" 
test -f /tmp/really_update || exit 0

echo "Do update"
exec $0.orig "$@"

```

#

Open questions:  what happens if the config fs is detroyed/bad, will the system recover?







