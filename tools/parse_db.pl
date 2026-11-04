#!/usr/bin/perl -w
use strict;
use Crypt::Mode::ECB;
use Archive::Zip;

die "Usage: $0 {db-name}" unless scalar @ARGV > 0;
my $dbname = shift @ARGV;
die "No db" unless -r $dbname;

# try to use/create plain text key or generate it
my $dbkey = $dbname;
$dbkey =~ s/_user/_enckey/;
die "No key $dbkey" unless -r $dbkey;
my $key = load_key($dbkey);

my $ecb = Crypt::Mode::ECB->new( 'AES', 1 );

my $in = slurp( $dbname );

my ( $dbcrc, $version, $writectr, $dataoffset, $magic, $nslots, $ncnt, @rows ) = unpack( "V7 (a56)*", $in );
$writectr+=1;
splice(@rows,$nslots);
die "Failed dir: $dbname"  unless $dbname =~ s/\.db//;
die "No dir: $dbname" unless -d $dbname || mkdir $dbname;
extract_db($in);

# decrypt into @rows
my @orows = load_db($in);

my $patched=0;

foreach (@ARGV) 
{
    print STDERR "Insert $_\n";
    if ( m/rcs.*_(\d+).ltv/ ) {
	my ($tn,$ndata) = ($1,slurp($_));
	foreach( @orows ) {
	  my ($n,$s,$in) = unpack("Z36Va*",$_);
	  next unless $n =~ /^rcs/;
	  die "No in-data" unless $in;
	   my $o="";
	   my ($tg,$data);
	   while (( $tg, $data, $in ) = unpack( "Cv/aa*", $in )){
	       next unless $tg ge 0;
	       $data = $ndata if $tg eq $tn;
	       $o .= pack("Cv/a",$tg,$data);
	   }
	   $_ = pack("Z36Va*v",$n,$s,$o,0);
	   $patched++;
	   last;
	}
    } elsif ( m|/([^/]+).value| && -f $_ ){
	my $v=slurp($_);
	insert_value(\@orows,$1,$v);
	$patched++;
    }
}
exit 0 unless $patched;

print STDERR "Creating new DB\n";
my $newDb=makeDb(@orows);

print $newDb if $patched;
# open(F,">"."new.db"); print F $newDb; close(F);

exit 0;

sub load_db
{
    my $in = shift;
    my @orows;
    foreach(@rows)
    {
	my ( $isused, $name, $size, $offset, $len, $crc32 ) =
	  unpack( "VZ36V4a*", $_ );
	next unless $isused;
	my $bin = substr($in,$offset,$len);
	my $plain = $ecb->decrypt( $bin, $key );
	push @orows,pack("Z36Va*",$name,$size,$plain);
    }
    return @orows;
}

sub makeDb
{
    my @orows = @_;
    my $outdb="";
    my $magic = 0x55aa55aa;

    my @nrows;
    my $ncnt = scalar(@orows);
    my $keys;
    foreach(@orows)
    {
	my ( $name, $size, $data ) =
	  unpack( "Z36Va*", $_ );
	next unless $data;
	die "Duplicate key `$name'" if $keys->{$name}++;
	my $offset = length($outdb) + $dataoffset;
	my $cipher = $ecb->encrypt( $data, $key );
	my $len =length($cipher);
	$size = $len unless $size >= $len;
	$outdb .= pack("a$size",$cipher);
	my $crc32 = Archive::Zip::computeCRC32($cipher);
	my $nrow = pack("Va36(V)*",  1, $name, $size, $offset, $len, $crc32 );
	push @nrows,$nrow;
    }
    $nrows[$nslots-1]="";
    my $ndata = pack("V6 (a56)*", $version, $writectr, $dataoffset, $magic, scalar(@nrows), $ncnt, map { $_ or ""  } @nrows);
    
    my $ncrc = Archive::Zip::computeCRC32(substr($ndata,0,$ncnt*0x38+0x18));
    my $newdb = pack("V a* a*",$ncrc,$ndata,$outdb);
    return $newdb;
}


sub extract_db
{
    my $in=shift;
    my ( $dbcrc, $version, $writectr, $dataoffset, $magic, $nslots, $ncnt, @rows ) = unpack( "V7 (a56)*", $in );
    splice(@rows,$nslots);


    die "Bad magic: $magic " unless $magic eq 0x55aa55aa;
    ($dataoffset) = map { sprintf "0x%08x", $_ } ( $dataoffset);

    check_crc($dbcrc,substr( $in, 4, $ncnt * 0x38 + 0x18 ),"DB");

    print STDERR  "Database:  version: $version, $ncnt entries  writectr:$writectr dataoffset:$dataoffset nslots:$nslots\n";
    print STDERR "Extracting into:\n";
    my $n = 0;
    foreach ( @rows[ 0 ... $ncnt ] ) {
        $n++;
        my ( $isused, $name, $size, $offset, $len, $crc32 ) =
          unpack( "VA36(V)*", $_ );

        next unless $isused;

        my $bin=substr( $in, $offset,$len);
        check_crc($crc32,$bin,$name);
        my $fbin=substr( $in, $offset,$size & 0xfff0);

        my $d = unpack( "H*", $bin );

        my $unused = $size - $len;
# TO-HEX ...
        # my ( $size, $offset, $len, $crc32, $crc ) = map { sprintf "0x%08x", $_ } ( $size, $offset, $len, $crc32, $crc);

	$bin = $ecb->decrypt( $bin, $key );
	my $dlen = length($bin);

	# print STDERR  "$n\t$isused %20s %s $d\n", $name, join( "  :  ", ( $size, $offset, $len,$unused ) );
	my $fn="$dbname/${name}.value";
	print STDERR "   -> $fn ($dlen)\n";
	open( my $fh, ">" ,$fn);
	print $fh $bin;
	try_decode_key($name,$bin,"$dbname/${name}.");
    }
}
sub check_crc 
{
    my ($crc,$data,$tag) = @_;
    my $mycrc = Archive::Zip::computeCRC32($data);
    die "CRC ($tag) failed: $mycrc <> $crc" unless $crc eq $mycrc;
}

sub insert_value
{
    my ($db,$newname,$value) = @_;
    foreach(@$db) {
	my ( $name,$size,$ovalue ) = 
	  unpack( "Z36Va*", $_ );
	if ( $name eq $newname ) {
		$_= pack("Z36Va*", $newname,$size,$value);
		return;
	}
    }
    push @$db,pack("Z36Va*", $newname,0,$value);
}

sub slurp { local $/; open( my $f, shift ); return <$f> }


# capture / use plain demangled key if possible
sub load_key {
    my $fn=shift;
    my $k=slurp("$fn.plain") if -f "$fn.plain";
    return $k if $k;

    my @in = unpack( "v*", slurp($fn) );
    my $out = pack( "n*", @in[ 4 .. 7 ], @in[ 0 .. 3 ] );
    my $f; 
    open($f,">"."$fn.plain") ; 
    print $f $out ; 
    close $f;
    return $out;
}

sub try_decode_key
{
    my ($name,$bin,$ob) = @_;
    if ( $name =~ /^rcs/ ) {
# we could do something here...
    } elsif ( $name =~ /tls_ca0/ ) {
	open( JB ,"|base64 -d | openssl x509 -inform der  -text >${ob}x509");
	print JB $bin;
	close JB;
    }

}


sub try_tlv 
{
    my $in = shift;
    my $ob = shift;
    my @id=qw{ Unused0 Type=1? Type=2? Region Primary-DNS Secondary-DNS Certificate};
    my $db;

    while (( my $tg, my $data, $in ) = unpack( "Cv/aa*", $in )) {
	$db->{$tg}=$data;
	open( F, ">" . "${ob}data_$tg.ltv" );
	print F $data;
	close(F);
	if ( $tg eq 6 ) {
	    open( JB ,"| openssl x509 -inform der  -text >${ob}data_tg.x509");
	    print JB $data;
	    close JB;
	} else {
	    $data =~ s/[^0-9a-zA-Z\-.\s\0]+/?/g;

	    print STDERR  "T:$tg $id[$tg] \t(".length($data).") $data\n";
	}
    }
    delete $db->{""}; delete $db->{0};

    return $db;
}

