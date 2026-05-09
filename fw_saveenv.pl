#!/usr/bin/perl
use Archive::Zip; 
while(<>){chomp; $o.= pack("Z*",$_); }
$o=substr($o . ("\0"x4096),0,4092); print pack("Va*",Archive::Zip::computeCRC32($o),$o);

