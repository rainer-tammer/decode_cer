#!/usr/bin/perl
# t/83-cipher-rating.t - cipher-suite rating against the Mozilla SST profiles:
#   * _cipher_attrs name classifier (PFS / AEAD / CBC / SHA-1 / 3DES / RC4 ...)
#   * _rate_suite verdicts against a synthetic policy
#   * _matched_profile over an enumeration
#   * config keys + source guards for the UI wiring and the prime fetch.
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls(
    'sub _cipher_attrs',
    'sub _cipher_broken',
    'sub _rate_suite',
    'sub _matched_profile',
    'sub _closest_profile',
    'sub _suite_badge',
);

#--- classifier --------------------------------------------------------------
is_deeply( [ main::_cipher_attrs('ECDHE-RSA-AES256-GCM-SHA384') ], [],
           'modern ECDHE-GCM suite is clean' );
is_deeply( [ main::_cipher_attrs('TLS_AES_128_GCM_SHA256') ], [],
           'TLS 1.3 suite is clean (AEAD + ephemeral)' );
{
    my %f = map { $_ => 1 } main::_cipher_attrs('ECDHE-RSA-AES128-SHA');
    ok( $f{'SHA-1 MAC'},   'ECDHE-RSA-AES128-SHA flagged SHA-1 MAC' );
    ok( $f{'CBC, not AEAD'}, 'ECDHE-RSA-AES128-SHA flagged CBC' );
}
{
    my %f = map { $_ => 1 } main::_cipher_attrs('AES128-GCM-SHA256');
    ok( $f{'no forward secrecy'}, 'static-RSA AES-GCM flagged no PFS' );
}
{
    my %f = map { $_ => 1 } main::_cipher_attrs('DES-CBC3-SHA');
    ok( $f{'3DES'}, 'DES-CBC3-SHA flagged 3DES' );
}
{
    my %f = map { $_ => 1 } main::_cipher_attrs('ECDHE-RSA-RC4-SHA');
    ok( $f{'RC4'}, 'RC4 suite flagged RC4' );
}

#--- synthetic policy --------------------------------------------------------
my $pol = {
    version  => '5.7',
    profiles => {
        modern => {
            ciphers  => { map { $_ => 1 } qw/TLS_AES_256_GCM_SHA384 TLS_AES_128_GCM_SHA256/ },
            versions => { 'TLSv1.3' => 1 }, oldest => ['Firefox 63'],
        },
        intermediate => {
            ciphers  => { map { $_ => 1 }
                qw/TLS_AES_256_GCM_SHA384 TLS_AES_128_GCM_SHA256
                   ECDHE-RSA-AES256-GCM-SHA384 ECDHE-RSA-AES128-SHA/ },
            versions => { 'TLSv1.3' => 1, 'TLSv1.2' => 1 }, oldest => ['Firefox 27'],
        },
        old => {
            ciphers  => { map { $_ => 1 }
                qw/TLS_AES_256_GCM_SHA384 ECDHE-RSA-AES256-GCM-SHA384
                   ECDHE-RSA-AES128-SHA DES-CBC3-SHA/ },
            versions => { 'TLSv1.3' => 1, 'TLSv1.2' => 1, 'TLSv1.1' => 1, 'TLSv1' => 1 },
            oldest   => ['Windows XP'],
        },
    },
};

is( main::_rate_suite( 'TLS_AES_256_GCM_SHA384', $pol )->{verdict}, 'recommended',
    'a modern suite rates recommended' );
is( main::_rate_suite( 'ECDHE-RSA-AES256-GCM-SHA384', $pol )->{verdict}, 'acceptable',
    'an intermediate-only suite rates acceptable' );
is( main::_rate_suite( 'DES-CBC3-SHA', $pol )->{verdict}, 'deprecated',
    'an old-profile suite rates deprecated (when the policy still has Old)' );
like( main::_rate_suite( 'ECDHE-RSA-AES128-SHA', $pol )->{reason}, qr/SHA-1|CBC/,
    'the reason string surfaces the weakness even when the policy lists the suite' );

# 4-tier: outside every profile but not broken -> legacy; a hard break -> forbidden.
is( main::_rate_suite( 'AES256-GCM-SHA384', $pol )->{verdict}, 'legacy',
    'non-PFS AES-GCM outside the profiles rates legacy, not forbidden' );
is( main::_rate_suite( 'ECDHE-RSA-CAMELLIA256-CBC-SHA', $pol )->{verdict}, 'legacy',
    'a CBC suite outside the profiles rates legacy' );
is( main::_rate_suite( 'RC4-MD5', $pol )->{verdict}, 'forbidden',
    'RC4/MD5 rates forbidden (hard break)' );
is( main::_rate_suite( 'ADH-AES256-SHA', $pol )->{verdict}, 'forbidden',
    'an anonymous suite rates forbidden (no authentication)' );
is( main::_rate_suite( 'EXP-RC4-MD5', $pol )->{verdict}, 'forbidden',
    'an export suite rates forbidden' );
ok(   main::_cipher_broken('DES-CBC-SHA'),  'single DES is a hard break' );
ok( ! main::_cipher_broken('AES256-SHA256'),'CBC-SHA256 is legacy, not a hard break' );

#--- matched profile ---------------------------------------------------------
my @modern_rows = (
    { id => 'tls1_3', status => 'accepted', ciphers => ['TLS_AES_256_GCM_SHA384'] },
);
is( main::_matched_profile( \@modern_rows, $pol ), 'modern',
    'TLS 1.3-only + modern suite -> modern' );

my @inter_rows = (
    { id => 'tls1_3', status => 'accepted', ciphers => ['TLS_AES_256_GCM_SHA384'] },
    { id => 'tls1_2', status => 'accepted', ciphers => ['ECDHE-RSA-AES256-GCM-SHA384'] },
);
is( main::_matched_profile( \@inter_rows, $pol ), 'intermediate',
    'offering TLS 1.2 drops the match from modern to intermediate' );

my @legacy_rows = (
    { id => 'tls1_1', status => 'accepted', ciphers => ['ECDHE-RSA-AES128-SHA'] },
);
is( main::_matched_profile( \@legacy_rows, $pol ), 'old',
    'TLS 1.1 matches only the old profile' );

#--- closest profile (the heise case: strong core + legacy extras) -----------
my @heise_rows = (
    { id => 'tls1_3', status => 'accepted', ciphers => ['TLS_AES_256_GCM_SHA384'] },
    { id => 'tls1_2', status => 'accepted',
      ciphers => [ 'ECDHE-RSA-AES256-GCM-SHA384', 'AES256-GCM-SHA384', 'AES256-SHA' ] },
);
is( main::_matched_profile( \@heise_rows, $pol ), '',
    'a strong core plus legacy extras matches no single profile (strict)' );
is( main::_closest_profile( \@heise_rows, $pol ), 'intermediate',
    'its forward-secret core is Intermediate-grade (closest)' );

my @legacy_proto_rows = (
    { id => 'tls1',   status => 'accepted', ciphers => ['ECDHE-RSA-AES256-GCM-SHA384'] },
);
is( main::_closest_profile( \@legacy_proto_rows, $pol ), '',
    'offering TLS 1.0 has no clean profile even after cipher cleanup' );

#--- badge -------------------------------------------------------------------
like( main::_suite_badge('recommended'), qr/cr-rec/,  'recommended badge class' );
like( main::_suite_badge('legacy'),      qr/cr-dep/,  'legacy badge uses the amber class' );
like( main::_suite_badge('forbidden'),   qr/cr-forb/, 'forbidden badge class' );

#--- config + source guards --------------------------------------------------
my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };
my $cfg = do { local $/; open my $f, '<', "$dir/decode_cer.cfg.sample" or die $!; <$f> };
my $pt  = do { local $/; open my $f, '<', "$dir/prime_trust.pl" or die $!; <$f> };

for my $k (qw/RATE_CIPHERS CIPHER_POLICY_FILE CIPHER_POLICY_URL PERSIST_FORM_STATE/) {
    like( $src, qr/\b$k\s+=>\s+'[bs]'/, "$k is in %CFG_TYPE" );
    like( $cfg, qr/\b$k\b/,             "$k is documented in decode_cer.cfg.sample" );
}
like( $src, qr/name="p_ciphrate"/,          'the Rate cipher suites checkbox is wired' );
like( $src, qr/sub _form_refdata\b/,        'the Reference data page is defined' );
like( $src, qr/sub _primed_data_status\b/,  'the primed-data status helper is defined' );
like( $src, qr/id => 'refdata'/,            'the Reference data tile is registered' );
like( $src, qr/refdata-warn/,               'the tiles warning box is present' );
like( $src, qr/decode_cer:opt:/,            'the localStorage form-state script is present' );
like( $pt,  qr/sub prime_cipher_policy\b/,  'prime_trust.pl fetches the Mozilla policy' );
like( $pt,  qr/name => 'mozilla-tls'/,      'mozilla-tls appears in the prime summary' );

done_testing();
