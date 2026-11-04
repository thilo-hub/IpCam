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

Open questions:  what happens if the config fs is detroyed/bad, will the system recover?








