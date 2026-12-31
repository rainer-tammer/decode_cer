#!/usr/bin/perl
#------------------------------------------------------------------------------#
# Author : Rainer Tammer                                                       #
# e-mail : tammer@tammer.net                                                   #
# File   : crl_proxy_test.pl                                                   #
# Purpose: - fetch a CRL through an HTTP proxy                                 #
#          - optionally parse it and check one serial                          #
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

# crl_proxy_test.pl - fetch a CRL through an HTTP proxy and
#                     (optionally) parse it / check one serial.
#
# Usage:  perl crl_proxy_test.pl <crl-url> [serial-decimal-or-0xHEX]
# Proxy:  edit $PROXY below, or set the http_proxy / https_proxy env vars

use strict;
use warnings;
use LWP::UserAgent ();
use Time::HiRes qw(time);

# --- configuration --------------------------------------------------------
my $PROXY = $ENV{http_proxy} || 'http://proxy.acme.com:8080';   # <-- adjust
my $TIMEOUT = 30;                                                 # seconds

# --- arguments ------------------------------------------------------------
if ( @ARGV && $ARGV[0] =~ /\A(?:--help|-h|-\?)\z/ )
{
    print <<"EOT";
crl_proxy_test.pl - fetch a CRL through the forward proxy and, when
Crypt::X509::CRL is installed, parse it and look up one serial.

Usage: perl crl_proxy_test.pl [crl-url [serial]]

  crl-url   http(s) address of the CRL (default: a public test list)
  serial    a serial number to look up, decimal or 0x-prefixed hex
  --help    this text

The proxy is http_proxy of the environment, else the value of \$PROXY at the
top of this file (now: $PROXY). The script only reads.
EOT
    exit 0;
}
my $url    = shift @ARGV
    || 'http://crl.usertrust.com/USERTrustRSACertificationAuthority.crl';
my $serial = shift @ARGV;    # optional: decimal, or 0x-prefixed hex

# --- build the user agent -------------------------------------------------
my $ua = LWP::UserAgent->new( timeout => $TIMEOUT, agent => 'crl-test/1.0' );
$ua->proxy( [ 'http', 'https' ] => $PROXY );   # same forward proxy for both
# $ua->no_proxy('acme.com', 'localhost');    # keep intranet off the proxy

print "Proxy : $PROXY\n";
print "URL   : $url\n";

# --- fetch ----------------------------------------------------------------
my $t0  = time;
my $res = $ua->get($url);
my $dt  = sprintf( '%.2f', time - $t0 );

if ( !$res->is_success )
{
    print "FETCH FAILED after ${dt}s: ", $res->status_line, "\n";
    # 403/407 -> proxy refused / wants auth; 500 -> proxy can't reach host
    exit 1;
}

my $der = $res->decoded_content( charset => 'none' );
printf "Fetch : OK  %s  %d bytes  %ss  (content-type: %s)\n",
    $res->code, length($der), $dt, ( $res->content_type || '-' );

# --- optional: parse the CRL ---------------------------------------------
my $have_crl = eval { require Crypt::X509::CRL; 1 };
if ( !$have_crl )
{
    print "Note  : Crypt::X509::CRL not installed - skipping parse.\n";
    exit 0;
}

my $crl = Crypt::X509::CRL->new( crl => $der );
if ( $crl->error )
{
    print "Parse FAILED: ", $crl->error, "\n";
    exit 1;
}

printf "Issuer: %s\n", join( ', ', @{ $crl->Issuer } );
printf "Valid : %s GMT  ->  %s GMT\n",
    scalar gmtime( $crl->this_update ),
    scalar gmtime( $crl->next_update );

my $list = $crl->revocation_list;    # hashref keyed by serial
my $n    = ref $list eq 'HASH' ? scalar keys %{$list} : 0;
printf "Revoked entries: %d\n", $n;

# --- optional: membership test for one serial -----------------------------
if ( defined $serial )
{
    # accept 0xHEX or decimal; Crypt::X509::CRL keys the list by decimal string
    if ( $serial =~ /^0x/i )
    {
        require Math::BigInt;
        $serial = Math::BigInt->from_hex($serial)->bstr;
    }
    my $revoked = exists $list->{$serial};
    printf "Serial %s : %s\n", $serial,
        ( $revoked ? 'REVOKED' : 'not in this CRL (good)' );
}

exit 0;
