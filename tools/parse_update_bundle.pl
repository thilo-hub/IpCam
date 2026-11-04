#!/usr/bin/perl
#  Usage:  $0   update.bin...


use Crypt::Digest;

die "Usage $0   ???" unless -f $ARGV[0];

sub slurp { local $/; die "No file.. " unless open( FH, shift ); return <FH> }

my $infile = shift(@ARGV);
my $update = slurp($infile);


sub xxd
{
    my $bin = shift;
    my $n=0;
    while($bin) {
       my $k=substr($bin,0,16,'');
       my $x=unpack("H*",$k);
       $x =~ s/([0-9a-f]{2})/$1 /g;
       $k =~ s/[^\t 0-z]/./gs;
       printf "0x%06x $x $k\n",$n;
       $n += 0x10;
    }
}

my ($magic,$name,$ver1,$ver2,$ver3,$ver4,$bin) = unpack("Z8Z48V4a*",$update);

print "Magic:\t $magic\n";
print "Name: \t $name\n";
print "Version:  $ver1.$ver2.$ver3.$ver4\n";

my @part;
foreach(0...10) {
    my ($len,$part,$sha256,$a)=unpack("VVa32a*",$bin) ; 
    $bin=$a;
    printf "P:$part L:$len\t SHA256:".unpack("H*",$sha256)."\n";
    push @part, { len=> $len, part=>$part,sha256=>unpack("H*",$sha256) };
}

foreach ( @part ) {
    next unless $_->{len} > 0;
    print length($bin);
    my $d = Crypt::Digest->new("SHA256");
    my $data=substr($bin,0,$_->{len},'');
    $d->add($data);
    my $sh = $d->hexdigest;
    if ( $sh eq $_->{sha256} ) {
	my $o = $infile.".Part-$_->{part}";
	print " Data ($_->{len}) OK -> $o\n";
	open(my $FH,">".$o);
	print $FH $data;
	close($FH);
    } else {
        print "FAILED $_->{sha256} !=   ($_->{len})  SHA256: ".$d->hexdigest ."\n";
    }
}
print xxd(substr($bin,0,256));

$DB::single=1;

exit 0;
my $insqfs=shift @ARGV;

my $mtd_part=7;
$mtd_part=$1 if $insqfs =~ /mtd\D*(\d)\D*\.sqfs/;

print STDERR "Create update for MTD partition: $mtd_part\n";
my $OUTBIN="mtd$mtd_part.".join(".",@ARGV).".bin";
$in = slurp($insqfs);
$d->add($in);
$p  = pack( "VVa32",   length($in), $mtd_part, $d->digest );
$p0 = pack( "VVa32",   0,           0, "" );
$bh = pack( "a8a48V4", "HUTONG", "HT_IPC280KS2_GNA_TUYA_AK3918AV130L", @ARGV );

print STDERR "Version in magic: ".join(".",@ARGV)."\n";

open(BIN,">",$OUTBIN);
print BIN $bh . $p . ( $p0 x 10 ) . $in;
close(BIN);
print STDERR "File: $OUTBIN written\n";

