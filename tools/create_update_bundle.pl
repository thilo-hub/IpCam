#!/usr/bin/perl
#  Usage:  $0   {mtd7.sqfs}+   6 2802 61 134 >mtd7_update.bin

use Crypt::Digest;

die "Usage $0   {mtd7.sqfs}+  6 2802 61 134 " unless scalar @ARGV ge 5;

sub slurp { local $/; die "No file.. " unless open( FH, shift ); return <FH> }

my $p;
my $nin=0;
my $in="";
$p0 = pack( "VVa32",   0,           0, "" );
my @slots;
foreach( 0 .. 10 ){ $slots[$_] = $p0;}

while( -f $ARGV[0] ) {
    my $insqfs=shift @ARGV;
    print STDERR "Reading: $insqfs\n";

    my $mtd_part=7;
    $mtd_part=$1 if $insqfs =~ /mtd\D*(\d)\D*\.sqfs/;

    print STDERR "Create update for MTD partition: $mtd_part\n";
    my $blob =  slurp($insqfs);
    my $d = Crypt::Digest->new("SHA256");
    $d->add($blob);
    $in .= $blob;
    $slots[$nin++] =  pack( "VVa32",   length($blob), $mtd_part, $d->digest );
}

my $OUTBIN="mtd$mtd_part.".join(".",@ARGV).".bin";
$bh = pack( "a8a48V4", "HUTONG", "HT_IPC280KS2_GNA_TUYA_AK3918AV130L", @ARGV );

print STDERR "Version in magic: ".join(".",@ARGV)."\n";

open(BIN,">",$OUTBIN);
print BIN $bh . join("",@slots) . $in;
close(BIN);
print STDERR "File: $OUTBIN written\n";

