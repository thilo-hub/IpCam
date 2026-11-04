#!/usr/bin/perl
 use Archive::Zip; 
 local $/; 
 my ($c,$d)=unpack("Va*",<>);  
 my $crc32 = Archive::Zip::computeCRC32($d); 
 die "Bad CRC " unless $crc32 eq $c; 
 my @v=unpack("(Z*)*",$d);
 foreach( @v ) { 
     print "$_\n" if $_; 
 }
