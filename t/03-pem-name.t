#
# t/03-pem-name.t - PEM<->DER round-trips, PEM block splitting, filename sanitising, the timing
# formatter, and the OpenSSL password-argument selector (the PFX-export fix).
#
use strict;
use warnings;
use Test::More;
use MIME::Base64 ();
use FindBin ();
require "$FindBin::Bin/testlib.pl";

our $CONV_TMP = '';                       # _pw_file() references this global

main::load_decls(
    'sub cert_pem_from_der',
    'sub cert_der_from_pem',
    'sub pem_body_der',
    'sub split_pem',
    'sub safe_name',
    'sub _fmt_secs',
    'sub conv_tmp_dir',
    'sub _pw_file',
    'sub _pass_arg',
);

# ---- PEM <-> DER round-trip -----------------------------------------------
my $der = join( '', map { chr } 0x30, 0x03, 0x02, 0x01, 0x05 );  # tiny DER blob
my $pem = cert_pem_from_der($der);
like( $pem, qr/-----BEGIN CERTIFICATE-----/, 'cert_pem_from_der: has PEM header' );
is( cert_der_from_pem($pem), $der, 'cert_der_from_pem(cert_pem_from_der) round-trips' );
is( pem_body_der($pem),      $der, 'pem_body_der decodes the block body' );
is( cert_der_from_pem('no pem here'), undef, 'cert_der_from_pem: no block -> undef' );

# ---- split_pem ------------------------------------------------------------
my $two = "junk\n$pem\nmiddle noise\n$pem\ntrailing";
my @blocks = split_pem($two);
is( scalar @blocks, 2, 'split_pem: finds both blocks, ignores surrounding text' );
is_deeply( [ split_pem(undef) ], [], 'split_pem: undef -> empty list' );

# ---- safe_name ------------------------------------------------------------
is( safe_name('*.net.acme.com'), 'wildcard.net.acme.com', 'safe_name: wildcard expanded' );
is( safe_name('www.example.com'),  'www.example.com',          'safe_name: plain host kept' );
is( safe_name('a b/c:d'),          'a_b_c_d',                   'safe_name: unsafe chars -> _' );
is( safe_name(''),                 'certificate',               'safe_name: empty -> certificate' );
is( safe_name(undef),              'certificate',               'safe_name: undef -> certificate' );
unlike( safe_name('../etc/passwd'), qr{/}, 'safe_name: no path separators survive' );

# ---- _fmt_secs ------------------------------------------------------------
is( _fmt_secs(0),      '0 ms',   '_fmt_secs: 0 -> 0 ms' );
is( _fmt_secs(0.042),  '42 ms',  '_fmt_secs: sub-second -> ms' );
is( _fmt_secs(1.5),    '1.50 s', '_fmt_secs: >= 1s -> seconds' );
is( _fmt_secs(undef),  '0 ms',   '_fmt_secs: undef -> 0 ms' );

# ---- _pass_arg: empty -> pass: ; non-empty -> file:<0600 file> ------------
{
    my ( $arg, $file ) = _pass_arg('');
    is( $arg, 'pass:', '_pass_arg: empty password uses pass: (no file)' );
    is( $file, undef,  '_pass_arg: empty password makes no temp file' );
}
{
    my ( $arg, $file ) = _pass_arg('S3cret!');
    like( $arg, qr/^file:\Q$file\E$/, '_pass_arg: non-empty password uses file:<path>' );
    ok( -e $file, '_pass_arg: the password file exists' );
    my $mode = ( stat $file )[2] & 07777;
    is( $mode, 0600, '_pass_arg: password file is mode 0600' );
    open my $fh, '<', $file or die $!;
    local $/; my $got = <$fh>; close $fh;
    is( $got, 'S3cret!', '_pass_arg: password file contains the password' );
    unlink $file;
}

done_testing();
