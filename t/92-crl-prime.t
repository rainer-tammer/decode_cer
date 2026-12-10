#
# t/92-crl-prime.t - the contract between prime_trust.pl --crl and the web tool.
#
# The primer writes a hex-keyed CRL index ({ list => { HEXSERIAL => revdate|1 },
# fmt => 'hex' }). The web tool's crl_status() looks a certificate up with
# _serial_to_hexnorm($decimal_serial). This test pins that the key the primer
# derives from the "openssl crl -text" serial equals the key the web tool looks
# up, so a primed index actually answers a revocation query.
#
# It also covers _crl_manifest_add() (the decode_cer side that feeds the primer
# the CRL URLs seen on submitted certs).
#
use strict;
use warnings;
use Test::More;
use FindBin ();
use File::Temp ();

require "$FindBin::Bin/testlib.pl";

main::load_decls( 'sub _hexnorm', 'sub _serial_to_hexnorm', 'sub _crl_manifest_add' );

# The primer's key derivation, lifted verbatim from prime_trust.pl _crl_index_der:
# openssl prints the serial in hex; uppercase it and strip leading zeros.
sub primer_key {
    my $hex = uc shift;          # the "Serial Number:" token from openssl -text
    $hex =~ s/^0+//;
    return length $hex ? $hex : '0';
}

# openssl -text prints the serial in hex; derive that token from a decimal serial.
sub hex_token {
    my $dec = shift;
    require Math::BigInt;
    ( my $h = Math::BigInt->new($dec)->as_hex ) =~ s/^-?0x//i;
    return $h;
}

#--- the key the primer stores == the key the web tool queries ----------------
my @serials = (
    '4096',                                         # 0x1000 (leading-zero-free)
    '255',                                          # 0xFF
    '16',                                           # 0x10
    '182174444303475839270076459274500926363',      # a real 128-bit Sectigo serial
    '1',
);
for my $dec (@serials) {
    my $stored = primer_key( hex_token($dec) );     # what prime_trust.pl writes
    my $query  = _serial_to_hexnorm($dec);          # what crl_status() looks up
    is( $stored, $query, "serial $dec: primer key == web-tool lookup key ($query)" );
}

#--- _hexnorm itself (shared normaliser) ----------------------------------------
is( _hexnorm('00FF'), 'FF', '_hexnorm strips leading zeros and uppercases' );
is( _hexnorm('0'),    '0',  '_hexnorm keeps a lone zero' );
is( _hexnorm('0000'), '0',  '_hexnorm collapses all-zero to 0' );

#--- _crl_manifest_add appends submitted CRL URLs for the primer ----------------
{
    no warnings 'once';
    my $tmp = File::Temp->new( SUFFIX => '.manifest' );
    $main::CRL_URL_MANIFEST     = "$tmp";
    $main::CRL_URL_MANIFEST_MAX = 2_000_000;

    _crl_manifest_add( 'http://crl.example/a.crl', 'https://crl.example/b.crl',
                       'ldap://skip.example/c',      'not-a-url' );
    _crl_manifest_add( 'http://crl.example/d.crl' );

    open my $fh, '<', "$tmp" or die "reopen manifest: $!";
    my @lines = <$fh>; close $fh;
    chomp @lines;
    is_deeply( \@lines,
        [ 'http://crl.example/a.crl', 'https://crl.example/b.crl',
          'http://crl.example/d.crl' ],
        'manifest keeps only http(s) URLs, in order, across appends' );
}

#--- manifest size cap stops runaway growth -------------------------------------
{
    no warnings 'once';
    my $tmp = File::Temp->new( SUFFIX => '.manifest' );
    print {$tmp} ( 'x' x 100 ), "\n"; $tmp->flush;
    $main::CRL_URL_MANIFEST     = "$tmp";
    $main::CRL_URL_MANIFEST_MAX = 50;                # already over the cap
    _crl_manifest_add('http://crl.example/should-not-be-added.crl');
    open my $fh, '<', "$tmp" or die $!;
    local $/; my $body = <$fh>; close $fh;
    unlike( $body, qr/should-not-be-added/,
            'no append once the manifest passes CRL_URL_MANIFEST_MAX' );
}

done_testing();
