#!/usr/bin/perl
#------------------------------------------------------------------------------#
# Author : Rainer Tammer                                                       #
# e-mail : tammer@tammer.net                                                   #
# File   : diag_cache.pl                                                       #
# Purpose: - diagnose why a cached issuer is not used to complete a chain      #
# See CHANGELOG.md for the release history.                                    #
#                                                                              #
# Copyright (C) 2026 by Rainer Tammer.                                         #
#                                                                              #
# This program is free software: you can redistribute it and/or modify it      #
# under the terms of the GNU General Public License as published by the Free   #
# Software Foundation, either version 3 of the License, or (at your option)    #
# any later version.                                                           #
#                                                                              #
# This program is distributed in the hope that it will be useful, but WITHOUT  #
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or        #
# FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for    #
# more details.                                                                #
#                                                                              #
# You should have received a copy of the GNU General Public License along with #
# this program.  If not, see <https://www.gnu.org/licenses/>.                  #
#------------------------------------------------------------------------------#

# diag_cache.pl - diagnose why a cached issuer is not used to complete a chain.
# Runs the SAME lookup/verify logic as decode_cer.mpl against the CA cache and
# a child certificate (e.g. the intermediate whose root should be in the cache).
#
#   perl diag_cache.pl --dir=/www/certcache/cache --cert=intermediate.crt
#
# Reports, step by step: CryptX / Crypt::X509 availability, how many cache certs
# load, the child's issuer DN + AKI, whether a cache cert matches by SKI or DN,
# and whether that cache cert cryptographically signed the child.

use strict;
use warnings;
use Getopt::Long;
use MIME::Base64 ();

my $dir  = '/www/certcache/cache';     # the default of CA_CACHE in decode_cer.mpl
my $cert = '';
my $help = 0;
my $USAGE = <<"EOT";
diag_cache.pl - why does a cached issuer not complete a chain?

Usage: perl diag_cache.pl --cert=child.pem [--dir=/www/certcache/cache]

  --cert=FILE   the certificate whose issuer should come from the cache (PEM),
                for example the intermediate whose root is expected there
  --dir=DIR     the CA cache directory, CA_CACHE of the configuration
                (default: /www/certcache/cache)
  --help, -h    this text

Run it on the server as the web server user. It reports step by step: CryptX
and Crypt::X509, how many cache files load as certificates, the issuer the
child names, which cache file matches by key identifier or name, and whether
that file really signed the child.
EOT
GetOptions( 'dir=s' => \$dir, 'cert=s' => \$cert, 'help|h' => \$help )
    or do { print STDERR $USAGE; exit 2; };
if ($help) { print $USAGE; exit 0; }
unless ( length $cert ) { print STDERR $USAGE; exit 2; }

my %SIGALG = (
  '2A864886F70D010105'=>['RSA','SHA1'],  '2A864886F70D01010B'=>['RSA','SHA256'],
  '2A864886F70D01010C'=>['RSA','SHA384'],'2A864886F70D01010D'=>['RSA','SHA512'],
  '2A8648CE3D040301'=>['ECC','SHA1'],    '2A8648CE3D040302'=>['ECC','SHA256'],
  '2A8648CE3D040303'=>['ECC','SHA384'],  '2A8648CE3D040304'=>['ECC','SHA512'],
);

my $have_pk  = eval { require Crypt::PK::RSA; require Crypt::PK::ECC; 1 } ? 1 : 0;
my $have_x509= eval { require Crypt::X509; 1 } ? 1 : 0;
my $cryptx_v = eval { require CryptX; $CryptX::VERSION } || '?';
print "1. CryptX (Crypt::PK::RSA/ECC) : ", ($have_pk  ? "OK (CryptX $cryptx_v)" : "MISSING  <-- cache is disabled without this"), "\n";
print "2. Crypt::X509                 : ", ($have_x509? "OK" : "MISSING"), "\n";
exit 1 unless $have_pk && $have_x509;

#------------------------------------------------------------------------------#
# function name: pem2der()                                                     #
#                                                                              #
# First PEM block of a text -> DER, or undef.                                  #
#------------------------------------------------------------------------------#
sub pem2der { my ($b)=$_[0]=~/-----BEGIN [^-]+-----(.*?)-----END/s; return defined $b ? MIME::Base64::decode_base64($b) : undef; }

#------------------------------------------------------------------------------#
# function name: slurp()                                                       #
#                                                                              #
# Read a whole file; undef when it cannot be opened.                           #
#------------------------------------------------------------------------------#
sub slurp   { local $/; open my $f,'<',$_[0] or return undef; my $d=<$f>; close $f; $d; }

#------------------------------------------------------------------------------#
# function name: dn()                                                          #
#                                                                              #
# A DN from Crypt::X509 (a list of RDN strings, or a string) as one            #
# comma-joined string.                                                         #
#------------------------------------------------------------------------------#
sub dn      { my $r=shift; (ref $r eq 'ARRAY' && @$r) ? join(',',@$r) : (defined $r?"$r":'') }

#------------------------------------------------------------------------------#
# function name: hexid()                                                       #
#                                                                              #
# Bytes as upper-case hex; '' for undef.                                       #
#------------------------------------------------------------------------------#
sub hexid   { my $v=shift; defined $v ? uc unpack('H*',$v) : '' }

#------------------------------------------------------------------------------#
# function name: _tlv()                                                        #
#                                                                              #
# DER tag and length at offset $o: ( tag, header length, content length, total #
# length ). A minimal reader for this diagnostic script, without the bounds    #
# checks of the web app's _tlv.                                                #
#------------------------------------------------------------------------------#
sub _tlv { my($d,$o)=@_; my $t=ord(substr($d,$o,1)); my $l=ord(substr($d,$o+1,1)); my($hl,$len);
  if($l<0x80){$hl=2;$len=$l}else{my $n=$l&0x7f;$len=0;$len=($len<<8)|ord(substr($d,$o+2+$_,1)) for 0..$n-1;$hl=2+$n}
  return($t,$hl,$len,$hl+$len) }

#------------------------------------------------------------------------------#
# function name: spki()                                                        #
#                                                                              #
# The SubjectPublicKeyInfo DER of a certificate, found by walking the          #
# tbsCertificate fields.                                                       #
#------------------------------------------------------------------------------#
sub spki { my $d=shift; my($t,$hl,$ln,$tt)=_tlv($d,0); return unless $t==0x30;
  my $o=$hl;($t,$hl,$ln,$tt)=_tlv($d,$o); return unless $t==0x30; my $p=$o+$hl;
  my(@x)=_tlv($d,$p); $p+=$x[3] if $x[0]==0xA0; (@x)=_tlv($d,$p); $p+=$x[3];
  for(1..4){(@x)=_tlv($d,$p);$p+=$x[3]} (@x)=_tlv($d,$p); return unless $x[0]==0x30; return substr($d,$p,$x[3]) }

#------------------------------------------------------------------------------#
# function name: sig_parts()                                                   #
#                                                                              #
# ( tbsCertificate DER, signature-algorithm OID as hex, signature bytes ) of a #
# certificate.                                                                 #
#------------------------------------------------------------------------------#
sub sig_parts { my $d=shift; my($t,$hl)=_tlv($d,0); return unless $t==0x30; my $o=$hl;
  my($t1,$h1,$l1,$v1)=_tlv($d,$o); return unless $t1==0x30; my $tbs=substr($d,$o,$v1); my $p=$o+$v1;
  my($t2,$h2,$l2,$v2)=_tlv($d,$p); return unless $t2==0x30; my($ot,$oh,$ol)=_tlv($d,$p+$h2); return unless $ot==0x06;
  my $oid=uc unpack('H*',substr($d,$p+$h2+$oh,$ol)); $p+=$v2;
  my($t3,$h3,$l3)=_tlv($d,$p); return unless $t3==0x03; return($tbs,$oid,substr($d,$p+$h3+1,$l3-1)) }

#------------------------------------------------------------------------------#
# function name: pubkey()                                                      #
#                                                                              #
# Load the public key of a certificate with CryptX, trying RSA, then ECC.      #
# Returns ( key object, 'RSA' | 'ECC' ), or () when neither loads.             #
#------------------------------------------------------------------------------#
sub pubkey { my $der=shift; my $s=spki($der); return unless defined $s;
  # import as a PEM "PUBLIC KEY" block (reliable across CryptX versions)
  my $pem="-----BEGIN PUBLIC KEY-----\n".MIME::Base64::encode_base64($s)."-----END PUBLIC KEY-----\n";
  for my $c (qw(Crypt::PK::RSA Crypt::PK::ECC)){ my $pk=eval{$c->new(\$pem)}; return($pk,$c=~/RSA/?'RSA':'ECC') if $pk } return }

#------------------------------------------------------------------------------#
# function name: _run_capture()                                                #
#                                                                              #
# Run a command (list form, no shell) with stderr merged into stdout, and      #
# return its output. L8: avoids building a shell string from $ENV{OPENSSL} or  #
# any data, so there is no shell-injection surface.                            #
#------------------------------------------------------------------------------#
sub _run_capture {
  my $cmd = shift;
  my $pid = open( my $fh, '-|' );
  return '' unless defined $pid;
  if ( $pid == 0 ) { open STDERR, '>&', \*STDOUT; exec { $cmd->[0] } @$cmd; exit 127; }
  my $out = do { local $/; <$fh> };
  close $fh;
  return defined $out ? $out : '';
}

#------------------------------------------------------------------------------#
# function name: signed_by_openssl()                                           #
#                                                                              #
# openssl cross-check: write issuer pubkey / tbs / sig and run openssl dgst    #
# -verify                                                                      #
#------------------------------------------------------------------------------#
sub signed_by_openssl {
  my($child,$issuer)=@_;
  my($tbs,$oid,$sig)=sig_parts($child); return(0,"no sig parts") unless defined $sig;
  my $a=$SIGALG{$oid}; return(0,"unknown sigalg $oid") unless $a; my($type,$hash)=@$a;
  my $ossl = $ENV{OPENSSL} || 'openssl';
  require File::Temp;
  my $dir = File::Temp->newdir;                 # L8: private 0700 dir, auto-removed
  my $ipem = "-----BEGIN CERTIFICATE-----\n".MIME::Base64::encode_base64($issuer)."-----END CERTIFICATE-----\n";
  open my $ic,'>',"$dir/iss.pem" or return(0,"tmp"); print $ic $ipem; close $ic;
  my $pub = _run_capture([ $ossl, 'x509', '-in', "$dir/iss.pem", '-pubkey', '-noout' ]);
  return(0,"openssl: no issuer pubkey") unless $pub =~ /PUBLIC KEY/;
  open my $o,'>',"$dir/pub" or return(0,"tmp"); print $o $pub; close $o;
  open my $t,'>:raw',"$dir/tbs" or return(0,"tmp"); print $t $tbs; close $t;
  open my $s,'>:raw',"$dir/sig" or return(0,"tmp"); print $s $sig; close $s;
  my $dg=lc $hash;
  my $out = _run_capture([ $ossl, 'dgst', "-$dg", '-verify', "$dir/pub", '-signature', "$dir/sig", "$dir/tbs" ]);
  return($out=~/Verified\s+OK/i ? 1:0, $out=~/Verified\s+OK/i ? "openssl verified ($type/$hash)" : "openssl did NOT verify ($dg): ".($out=~/(\S.*\S)/?$1:'?'));
}

#------------------------------------------------------------------------------#
# function name: signed_by()                                                   #
#                                                                              #
# Does the issuer's key verify the child's signature? CryptX check with the    #
# hash of the signature algorithm (RSA PKCS#1 v1.5 or ECDSA). Returns ( ok,    #
# note ).                                                                      #
#------------------------------------------------------------------------------#
sub signed_by { my($child,$issuer)=@_; my($tbs,$oid,$sig)=sig_parts($child); return(0,"no sig parts") unless defined $sig;
  my $a=$SIGALG{$oid}; return(0,"unknown sigalg $oid") unless $a; my($type,$hash)=@$a;
  my($pk,$pt)=pubkey($issuer); return(0,"issuer pubkey load failed") unless $pk; return(0,"key type $pt != $type") unless $pt eq $type;
  # RSA X.509 signatures are PKCS#1 v1.5 -> pass the padding explicitly (CryptX's
  # default is not reliably v1.5; 0.091 fails without it). ECDSA takes no padding.
  my $ok=eval{ $type eq 'RSA' ? $pk->verify_message($sig,$tbs,$hash,'v1.5')
                              : $pk->verify_message($sig,$tbs,$hash) };
  return($ok?1:0, $ok?"verified ($type/$hash)":"signature did NOT verify") }

#------------------------------------------------------------------------------#
# function name: cryptx_probe()                                                #
#                                                                              #
# detailed CryptX probe: WHY does verify fail?  returns a human-readable line. #
#------------------------------------------------------------------------------#
sub cryptx_probe {
  my($child,$issuer)=@_;
  my($tbs,$oid,$sig)=sig_parts($child); return "no sig parts" unless defined $sig;
  my $a=$SIGALG{$oid}; return "unknown sigalg $oid" unless $a; my($type,$hash)=@$a;
  my $s=spki($issuer); return "no SPKI extracted" unless defined $s;
  my $pem="-----BEGIN PUBLIC KEY-----\n".MIME::Base64::encode_base64($s)."-----END PUBLIC KEY-----\n";
  my @out;
  push @out, sprintf("sig=%d bytes, hash=%s, type=%s", length($sig), $hash, $type);
  # import from PEM
  my $pk = eval { Crypt::PK::RSA->new(\$pem) };
  push @out, "RSA->new(PEM): ".($pk?"ok":"FAILED ($@)");
  # import from raw DER (old form) for comparison
  my $pkd = eval { Crypt::PK::RSA->new(\$s) };
  push @out, "RSA->new(DER): ".($pkd?"ok":"FAILED ($@)");
  $pk ||= $pkd; return join("; ",@out) unless $pk;
  my $kh = eval { $pk->key2hash };
  push @out, "key bits: ".($kh && $kh->{size} ? $kh->{size}*8 : ($kh && $kh->{N} ? length($kh->{N})*4 : '?'));
  # (a) verify_message default padding
  my $r1 = eval { $pk->verify_message($sig,$tbs,$hash) };
  push @out, "verify_message(default): ".(defined $r1 ? ($r1?"TRUE":"false") : "DIED: ".(($@||'')=~/(\S.*\S)/?$1:'?'));
  # (b) verify_message explicit v1.5
  my $r2 = eval { $pk->verify_message($sig,$tbs,$hash,'v1.5') };
  push @out, "verify_message(v1.5): ".(defined $r2 ? ($r2?"TRUE":"false") : "DIED: ".(($@||'')=~/(\S.*\S)/?$1:'?'));
  # (c) verify_hash with a precomputed digest
  my $dig = eval { require Digest::SHA; Digest::SHA->new($hash=~/(\d+)/ ? $1 : 256)->add($tbs)->digest };
  my $r3 = eval { $pk->verify_hash($sig,$dig,$hash,'v1.5') };
  push @out, "verify_hash(v1.5): ".(defined $r3 ? ($r3?"TRUE":"false") : "DIED: ".(($@||'')=~/(\S.*\S)/?$1:'?'));
  return join("\n     ",@out);
}

# load cache
print "3. cache dir $dir             : ";
opendir(my $dh,$dir) or do { print "CANNOT OPEN ($!)\n"; exit 1 };
my @files = grep { /\.pem$/ } readdir $dh; closedir $dh;
my @cache;
for my $e (@files){ my $pem=slurp("$dir/$e"); next unless defined $pem; my $der=pem2der($pem); next unless defined $der;
  my $d=eval{Crypt::X509->new(cert=>$der)}; next if !$d||$d->error;
  push @cache,{file=>$e,der=>$der,subj=>dn($d->Subject),ski=>hexid($d->subject_keyidentifier)} }
printf "%d files, %d parsed as certs\n", scalar @files, scalar @cache;

# child
my $cpem=slurp($cert) or die "cannot read $cert\n"; my $cder=pem2der($cpem) or die "no PEM cert in $cert\n";
my $cx=Crypt::X509->new(cert=>$cder); die "child parse error: ".$cx->error."\n" if $cx->error;
my $cissuer=dn($cx->Issuer); my $caki=hexid($cx->key_identifier);
print "4. child subject              : ", dn($cx->Subject), "\n";
print "   child issuer DN            : $cissuer\n";
print "   child AKI keyid            : ", ($caki||'(none)'), "\n";

# match + verify
print "5. searching cache for issuer :\n";
my $found=0;
for my $c (@cache){
  my $mski = ($caki ne '' && $c->{ski} ne '' && $caki eq $c->{ski});
  my $mdn  = ($cissuer ne '' && $c->{subj} ne '' && $cissuer eq $c->{subj});
  next unless $mski || $mdn;
  my ($ok,$why)   = signed_by($cder,$c->{der});          # pure-Perl CryptX path
  my ($ok2,$why2) = signed_by_openssl($cder,$c->{der});  # openssl cross-check
  printf "   candidate %s\n     subject: %s\n     match: %s%s\n     CryptX : %s\n     openssl: %s\n",
     $c->{file}, $c->{subj}, ($mski?'SKI':''), ($mdn?($mski?'+DN':'DN'):''), $why, $why2;
  if ( !$ok ) {   # CryptX could not confirm -> show exactly why
    print  "     probe  : ", cryptx_probe($cder,$c->{der}), "\n";
  }
  $found=1 if $ok || $ok2;
}
print $found
  ? "\nRESULT: issuer FOUND and verified in the cache -> completion should work.\n"
  : "\nRESULT: no verified issuer in the cache (see candidates above, or none matched).\n";
