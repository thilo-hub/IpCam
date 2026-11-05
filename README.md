# analysing LSC IP Camera 


## Systeminfo

- CPU: AK3918AV130
- ARM926EJ-S rev 5 (v5l)

- Linux anyka 4.4.302-cip94 #5 Tue Sep 23 11:23:03 CST 2025 armv5tejl GNU/Linux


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

## system update file format

Any file with the ending *.bin will be considered an update

this is essentially a binary file with sha256 hashs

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

## Configuration data

Partition 6 contains jffs partion data (normally mounted to /etc/config )

Important (encrypted) content:

      _ht_encrypt.bin     <-- Encrypted using hard-wired key ( ht_decrypt.c has it )
      tuya_enckey.db      <-- Slightly obfuscated decryption key for tuya_user.db
      tuya_user.db        <-- Main configuration database ( parse_db.pl can read/write this )
      passwd              <-- system /etc/passwd file


## Initial hack

Open unit, find uart rx/tx, connect 3.3V uart and talk to u-boot.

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

Prepare an update-file

my current approach:

 create a modified squash-fs that on the fly patches /etc/config/passwd to eleminate the root password stored in the shadow:

* convert ```root:*:0:0:root:/:/bin/sh``` --> ```root::0:0:root:/:/bin/sh```


Patch:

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

## Dissect update bundle

Assuming, you have retrieved an official firmware update package by some means.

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

They can be extracted:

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


Once you have an existing update, you can fix/modify files AND version info!!
create a new update.bin package and install on the device.
The bootstrap will detect the sd-card and install the firmware update if the version is newer...

See above for possible hacks

## Create new update bundle

```
 mksquashfs 177630271286884dbc63f.bin.Part-5.d  mtd5.sqfs  -comp xz -Xdict-size 100%
...

do this for all partitions that should be updated. In case of a remote update, there might be updates in other partitions that are also needed for consistency...

Recreate a new fw-update package: (6 2801 78 158 are version numbers)
They are also in:  Part-7/share/VERSION

6.2802.78.158

(TODO: the perl matches only mtd.*\.sqfs ... that could be better...)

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

#

Open questions:  what happens if the config fs is detroyed/bad, will the system recover?








