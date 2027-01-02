#
# t/108-openpgp.t - OpenPGP Key-tools: ASCII armour and binary input, the
# packet parser, v4 and v6 fingerprints and key IDs (checked against GnuPG 2.4
# and OpenPGP.js 6), self-signature verification for every algorithm family
# (RSA, DSA, ECDSA on NIST and brainpool curves, EdDSA legacy, Ed25519 / Ed448
# native), tampered data, expiry and revocation, the ratings, the security
# notes, the refusal of secret-key blocks, the HTML renderer and the PDF report.
# The fixtures under t/data/openpgp/ are public keys only, with placeholder
# @acme.com identities; t/data/openpgp/README.txt says how they were made.
#
use strict;
use warnings;
use Test::More;
use FindBin ();

BEGIN {
    *CGI::escapeHTML = sub {
        my $s = $_[0]; return '' unless defined $s;
        $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g; $s =~ s/'/&#39;/g; $s;
    } unless defined &CGI::escapeHTML;
}

plan skip_all => 'CryptX (Crypt::Digest / Crypt::PK::*) not installed'
    unless eval { require Crypt::Digest; require Crypt::PK::RSA; require Crypt::PK::Ed25519; 1 };

require "$FindBin::Bin/testlib.pl";

our ( $ENABLE_OPENPGP, $_PGP_HAVE, $HAVE_PDF, $VERSION, $ProgName ) = ( 1, undef, 0, '1.4.9', 'decode_cer.mpl' );
our ( $PGP_MAX_SIGS, $PGP_MAX_KEY_COUNT, $PGP_MAX_PACKETS, $PGP_VERIFY_LEFT );

# every OpenPGP table, limit and sub, plus the few shared render helpers
my $src = main::tool_src();
my @subs = $src =~ /^sub (_?pgp_\w+)/mg;
ok( scalar(@subs) > 40, 'found the OpenPGP subs in decode_cer.mpl (' . scalar(@subs) . ')' );
main::load_decls(
    ( map { "%$_" } qw(PGP_PK_ALGO PGP_HASH PGP_HASH_BITS PGP_SYM PGP_COMP PGP_AEAD PGP_CURVE PGP_SIGTYPE PGP_TAG PGP_KNOWN_SUB) ),
    '$PGP_MAX_PACKETS', '$PGP_MAX_KEY_COUNT', '$PGP_MAX_SIGS', '$NIST_TIMELINE_REF', 'sub _nist_key_status', 'sub _curve256_tier', 'sub _classic_ok',
    'sub esc', 'sub row', 'sub row_text', 'sub row_copy', 'sub _tier_class', 'sub _issue_notes_section',
    ( map { "sub $_" } grep { $_ ne 'pgp_decode_page' && $_ ne '_form_pgp' } @subs ), 'sub _looks_like_pgp',
);

main::load_decls( main::pdf_decls() );

ok( _pgp_have(), '_pgp_have: on with ENABLE_OPENPGP and CryptX' );
{
    local $ENABLE_OPENPGP = 0;
    ok( !_pgp_have(), '_pgp_have: off when ENABLE_OPENPGP = 0' );
}

my $NOW = 1798588800;    # 2026-12-30 00:00:00 UTC: fixed clock for expiry checks
my $D   = "$FindBin::Bin/data/openpgp";

sub slurp { my $f = shift; open my $fh, '<:raw', "$D/$f" or die "$D/$f: $!"; local $/; my $d = <$fh>; close $fh; return $d; }
sub parse { my ( $raw, $now ) = @_; return pgp_parse_input( $raw, $now // $NOW ); }
sub one   { my ( $k, $n, $e ) = parse( slurp(shift) ); die "parse: $e" if $e; die 'not one key' unless @$k == 1; return ( $k->[0], $n ); }
# run $code as if it were this year: the rating of 256-bit curves depends on it,
# and from 2033 on that of RSA and the longer curves
sub in_year
{
    my ( $y, $code ) = @_;
    my ( $tier, $nist ) = ( \&_curve256_tier, \&_nist_key_status );
    no warnings qw(redefine once);
    local *main::_curve256_tier   = sub { return $tier->( $y, $_[1] ) };
    local *main::_nist_key_status = sub { my @a = @_[ 0 .. 2 ]; return $nist->( @a, $y ) };
    return $code->();
}
sub fp    { _pgp_hex( $_[0]{primary}{fp} ) }
sub selfok
{
    my $k = shift;
    my @s = _pgp_self_sigs($k);
    return ( scalar( grep { $_->[1]{ok} } @s ), scalar(@s) );
}
sub titles { return join ' | ', map { $_->{title} } _pgp_issues( $_[0] ); }

#--- armour, CRC-24 -----------------------------------------------------------
is( sprintf( '%06X', _pgp_crc24('') ), 'B704CE', 'CRC-24 of no data is the initial value 0xB704CE' );

#--- fingerprints and key IDs (v4 against GnuPG 2.4, v6 against OpenPGP.js 6) -
my %FP = (
    'alice.asc'         => '2E109CDAAFCBF2CA23301A8897BAB95D4F917A6F',
    'bob.asc'           => '712CB32D32A8A5DC986FEA65CB9BFBA2B43DAD68',
    'carol.asc'         => 'F5AF66A0625FDED561218E6D7976363120492841',
    'dave.asc'          => '1E908468D22A871944BF9B24C13BC0B0FCE6122E',
    'erin.asc'          => '28A0E4C19EBBC2A01ED72DDFC2C02180F5369929',
    'grace.asc'         => '82AED5F9D774A11420FFDA1FD020E34246E5F3CD',
    'heidi.asc'         => '569DAD7D9A50D78F967BBB5415E49BD8C15A6FC0',
    'ivan.asc'          => 'CCFC01F4DD5863FFD5F9595A1C2D2341C406CEBC',
    'legacy.asc'        => 'EEAF6AB8A22F4D4FB7E82F1E75BF80A71BB81A5C',
    'v6-curve25519.asc' => '19E2F4A7238231F975DA28FF292F020B18C0419CF935F15E72F0EB64B51379B8',
    'v6-curve448.asc'   => '0CDDBC194A8ECB77161F92F99F32257815209FB7B4A761ED9213609467D15A55',
    'v6-rsa3072.asc'    => '175B32AFE7D4ED973A2BC17B6BA2FADB16ABEDBA0E0C81F0BE62C66366C180D1',
);
for my $f ( sort keys %FP )
{
    my ($k) = one($f);
    is( fp($k), $FP{$f}, "$f: fingerprint" );
    my $kid = $k->{primary}{ver} >= 5 ? substr( $FP{$f}, 0, 16 ) : substr( $FP{$f}, -16 );
    is( _pgp_hex( $k->{primary}{keyid} ), $kid, "$f: key ID (" . ( $k->{primary}{ver} >= 5 ? 'first' : 'last' ) . ' 8 octets)' );
    my ( $ok, $n ) = selfok($k);
    ok( $n > 0 && $ok == $n, "$f: all $n self-signatures verify" );
}

#--- per-algorithm detail -----------------------------------------------------
{
    my ($k) = one('alice.asc');
    is( _pgp_alg_short( $k->{primary} ), 'Ed25519', 'alice: EdDSA legacy Ed25519 primary' );
    is( $k->{expires}, 1861564152, 'alice: expiry from the primary user ID self-signature' );
    my ($sig) = grep { $_->{needs_back} } @{ $k->{subs} };
    ok( $sig && $sig->{back}, 'alice: signing subkey carries a valid back-signature (0x19)' );
    my ($u) = @{ $k->{uids} };
    is( scalar @{ $u->{third} || [] }, 1, 'alice: one certification by another key, kept apart' );
    # 256-bit curves: good with a remark to the end of 2027, legacy from 2028 on, as in the SSH tools
    for my $y ( 2027, 2028 )
    {
        in_year( $y, sub {
            my ( $w, $l, $dims ) = _pgp_assessment($k);
            my $good = $y < 2028;
            is( $l, $good ? 'GOOD' : 'LEGACY - plan to replace this key', "alice, $y: Ed25519 / Cv25519: " . ( $good ? 'good' : 'legacy' ) );
            is( $dims->[0][2], 'Ed25519' . ( $good ? '; legacy after 2027 (NIST)' : '' ), '... the line of the primary key' . ( $good ? ' has the remark' : '' ) );
            is( $dims->[2][2], _pgp_alg_short( $k->{subs}[0] ) . ( $good ? '; legacy after 2027, as P-256 (NIST names no date for this curve)' : '' ),
                '... and that of the encryption subkey: Curve25519 has no NIST date, and the remark says so' );
            my @note = grep { $_->{desc} =~ /NIST deprecated/ } _pgp_issues($k);
            is( join( '|', map { $_->{title} } @note ), $good ? '256-bit elliptic curves' : 'Legacy key algorithms or sizes', '... one security note on it' );
            my $note = $note[0];
            like( $note->{desc}, qr/^NIST deprecated its elliptic curves below 384 bits \(P-256, Ed25519\) on 2026-12-30 and disallows them for new signatures and key agreement after 2027\. NSA, CISA and NIST advise to replace them quickly; their statement covers the other curves of this size as well \(Curve25519, brainpoolP256r1\), for which NIST names no date\. Existing signatures may still be verified\.$/,
                  '... which names NIST, the dates, and the curves NIST has no date for' );
            unlike( $note->{desc}, qr/112-bit/, '... and does not call a 128-bit key a 112-bit one' );
            is( scalar @{ $note->{affected} }, 3, '... and lists the three keys' );
            is( $note->{refs}[0][1], 'https://csrc.nist.gov/projects/crypto-transitions/timelines', '... with the timelines as the first reference' );
            is( $note->{sol}, 'Use NIST P-384 (or RSA 3072-bit and more) when the key is next replaced.', '... and P-384 or RSA as the way out' );
        } );
    }
    my ($kb) = one('alice.gpg');
    is( fp($kb), $FP{'alice.asc'}, 'binary .gpg input gives the same key as the armoured one' );
}
{
    my ($k) = one('bob.asc');
    like( _pgp_alg_short( $k->{primary} ), qr/^RSA 3072/, 'bob: RSA 3072' );
    ok( !$k->{expires}, 'bob: no expiry' );
    like( titles($k), qr/No expiry date/, 'bob: "No expiry date" note' );
}
{
    my ($k) = one('carol.asc');
    is( _pgp_alg_short( $k->{primary} ), 'ECDSA NIST P-256', 'carol: ECDSA NIST P-256' );
    is_deeply( [ _pgp_key_rating( $k->{primary}, $_ ) ], [ 'good', 128, 'legacy after 2027 (NIST)' ], "carol, $_: P-256 is good, with the remark" ) for 2026, 2027;
    is_deeply( [ _pgp_key_rating( $k->{primary}, $_ ) ], [ 'legacy', 128, '256-bit curve, disallowed by NIST after 2027' ], "carol, $_: P-256 is legacy" ) for 2028, 2035;
    is( ( _pgp_key_rating( $k->{primary} ) )[0], ( gmtime time )[5] + 1900 > 2027 ? 'legacy' : 'good', '... without a year the clock decides' );
    # every 256-bit curve, in the old and the new encoding; no other key changes with the year
    for my $c ( [ 22, 'ed25519', 255 ], [ 18, 'x25519', 255 ], [ 19, 'secp256r1', 256 ], [ 18, 'brainpoolp256r1', 256 ], [ 25, undef, 255 ], [ 27, undef, 255 ],
                [ 19, 'secp384r1', 384 ], [ 19, 'brainpoolp512r1', 512 ], [ 26, undef, 448 ], [ 28, undef, 448 ], [ 1, undef, 3072 ], [ 1, undef, 2048 ], [ 17, undef, 2048 ], [ 30, undef, 0 ], [ 35, undef, 0 ] )
    {
        my $key = { ver => 4, algo => $c->[0], cx => $c->[1], curve => $c->[1], bits => $c->[2] };
        my @t = map { ( _pgp_key_rating( $key, $_ ) )[0] } 2027, 2028;
        my $c256 = $c->[2] == 255 || $c->[2] == 256;
        is( _pgp_curve256($key) ? 1 : 0, $c256 ? 1 : 0, 'algorithm ' . $c->[0] . ' ' . ( $c->[1] // '' ) . ": 256-bit curve: " . ( $c256 ? 'yes' : 'no' ) );
        $c256 ? is( "@t", 'good legacy', '... good, legacy from 2028 on' ) : is( $t[0], $t[1], "... $t[0] in both years" );
    }
}
{
    # RSA from 3072 bits and the longer NIST curves: good as long as NIST accepts them for
    # new signatures, legacy from 2033 on, as in the SSH tools; the note has the dates of the year
    for my $c ( [ 1, undef, 3072 ], [ 1, undef, 8192 ], [ 19, 'secp384r1', 384 ], [ 18, 'secp521r1', 521 ], [ 22, 'ed448', 448 ], [ 28, undef, 448 ] )
    {
        my $key = { ver => 4, algo => $c->[0], cx => $c->[1], curve => $c->[1], bits => $c->[2] };
        my $what = 'algorithm ' . $c->[0] . ' ' . ( $c->[1] // $c->[2] );
        is( join( ' ', map { ( _pgp_key_rating( $key, $_ ) )[0] } 2027, 2028, 2029, 2032, 2033, 2040 ), 'good good good good legacy legacy', "$what: good to the end of 2032, legacy from 2033 on" );
        like( ( _pgp_key_rating( $key, 2028 ) )[2], qr/acceptable through 2028 \(NIST\)$/, '... 2028: acceptable' );
        like( ( _pgp_key_rating( $key, 2029 ) )[2], qr/deprecated since 2029, disallowed from 2033 \(NIST, planned\)$/, '... 2029: deprecated' );
        like( ( _pgp_key_rating( $key, 2033 ) )[2], qr/disallowed from 2033 on \(NIST timeline of 2026\)$/, '... 2033: disallowed' );
    }
    # no NIST date for them: the year changes nothing
    for my $c ( [ 19, 'brainpoolp384r1', 384 ], [ 19, 'brainpoolp512r1', 512 ], [ 26, undef, 448 ] )
    {
        my $key = { ver => 4, algo => $c->[0], cx => $c->[1], curve => $c->[1], bits => $c->[2] };
        is( join( ' ', map { ( _pgp_key_rating( $key, $_ ) )[0] } 2027, 2033, 2040 ), 'good good good', 'algorithm ' . $c->[0] . ' ' . ( $c->[1] // '' ) . ': good in every year' );
    }
    is( join( ' ', map { ( _pgp_key_rating( { ver => 4, algo => 1, bits => 2048 }, $_ ) )[0] } 2027, 2033 ), 'legacy legacy', 'RSA 2048: legacy in every year' );
    is( join( ' ', map { ( _pgp_key_rating( { ver => 4, algo => 1, bits => 1024 }, $_ ) )[0] } 2027, 2033 ), 'weak weak', 'RSA 1024: weak in every year' );

    my ($k) = one('bob.asc');                                   # RSA 3072, with an RSA 3072 subkey
    in_year( 2032, sub {
        my ( $w, $l ) = _pgp_assessment($k);
        is( $l, 'GOOD', 'bob, 2032: RSA 3072 is good' );
        ok( !( grep { $_->{title} =~ /^Legacy/ } _pgp_issues($k) ), '... no note on the algorithm' );
    } );
    in_year( 2033, sub {
        my ( $w, $l, $dims ) = _pgp_assessment($k);
        is( $l, 'LEGACY - plan to replace this key', 'bob, 2033: legacy' );
        my ($note) = grep { $_->{title} =~ /^Legacy/ } _pgp_issues($k);
        is( $note->{title}, 'Legacy key algorithms or sizes', '... one note for both keys' );
        is( $note->{desc}, 'NIST disallows RSA and the elliptic curves for new signatures and key agreement from 2033 on (timeline of 2026-12-30). Existing signatures may still be verified.',
            '... which gives the reason' );
        is( $note->{sol}, 'Use the quantum-safe algorithms of RFC 9980 when the key is next replaced.', '... and no longer names RSA or P-384 as the way out' );
        is( $note->{refs}[0][1], 'https://csrc.nist.gov/projects/crypto-transitions/timelines', '... with the timelines as the first reference' );
        unlike( join( ' ', map { "$_->{sol} $_->{desc}" } _pgp_issues($k) ), qr/P-384|RSA 3072-bit/, '... nor does any other note of this key' );
    } );
}
{
    my ($k) = one('dave.asc');
    is( _pgp_alg_short( $k->{primary} ), 'ECDSA brainpoolP384r1', 'dave: ECDSA brainpoolP384r1' );
    is( ( _pgp_key_rating( $k->{primary} ) )[0], 'good', 'dave: a 384-bit curve stays good' );
    my $i = join ' ', map { "$_->{sol} $_->{desc}" } map { _pgp_issues( ( one($_) )[0] ) } qw(alice.asc bob.asc carol.asc dave.asc erin.asc grace.asc legacy.asc);
    unlike( $i, qr/(?:Create|Use|move to)[^.]*25519/, 'no note recommends a 25519 key' );
}
{
    my ($k) = one('erin.asc');
    like( _pgp_alg_short( $k->{primary} ), qr/^DSA 2048/, 'erin: DSA 2048' );
    my ( $w, $l, $dims ) = _pgp_assessment($k);
    is( $w, 'legacy', 'erin: DSA 2048 / ElGamal 2048 assessed legacy' );
    like( titles($k), qr/Legacy key algorithms or sizes/, 'erin: the two legacy keys share one note' );
}
{
    my ($k) = one('grace.asc');
    my ( $w, $l ) = _pgp_assessment($k);
    is( $w, 'weak', 'grace: RSA 1024 is weak' );
    like( titles($k), qr/1024-bit RSA primary key/, 'grace: key-size note' );
}
{
    my ($k) = one('heidi.asc');
    ok( $k->{expired}, 'heidi: expired (2020)' );
    my ( $w, $l ) = _pgp_assessment($k);
    like( $l, qr/^EXPIRED/, 'heidi: assessed EXPIRED' );
    my ($k2) = @{ ( parse( slurp('heidi.asc'), 1577836800 ) )[0] };    # 2020-01-01
    ok( !$k2->{expired}, 'heidi: not yet expired on 2020-01-01' );
    # user IDs and subkeys end with their key
    is_deeply( [ map { _pgp_uid_status( $k, $_ ) } @{ $k->{uids} } ],   [ ('expired') x @{ $k->{uids} } ], 'heidi: the user IDs are expired too' );
    is_deeply( [ map { _pgp_uid_status( $k2, $_ ) } @{ $k2->{uids} } ], [ ('valid') x @{ $k2->{uids} } ],  'heidi: and valid on 2020-01-01' );
    my ($row) = _pgp_render_key( $k, 1, 1 ) =~ m{User IDs \(\d+\)</h3>(.*?)</table>}s;
    like( $row, qr{<span class="st-failed">expired</span></td></tr>}, 'heidi: the page says so' );
    unlike( $row, qr{<span class="st-success">valid</span></td></tr>}, '... and no user ID reads valid' );
}
{
    my ($k) = one('ivan.asc');
    ok( $k->{revoked}, 'ivan: key revocation (0x20) found and verified' );
    my ( $w, $l ) = _pgp_assessment($k);
    like( $l, qr/^REVOKED/, 'ivan: assessed REVOKED' );
    my @rev = grep { $_->{revoked} } @{ $k->{uids} };
    is( scalar(@rev), 1, 'ivan: the second user ID is revoked (0x30)' );
    is( $rev[0]{text}, 'Ivan Old <ivan.old@acme.com>', 'ivan: the revoked user ID is the old one' );
    is_deeply( [ map { _pgp_uid_status( $k, $_ ) } @{ $k->{uids} } ], [ 'revoked', 'revoked' ], 'ivan: no user ID of a revoked key is valid' );
}
{
    # [ key expiry, subkey expiry, key expired, subkey expired, key revoked, subkey revoked ] => [ end, status ]
    for my $c (
        [ [ undef, undef, 0, 0, 0, 0 ] => [ undef, '' ],        'neither ends' ],
        [ [ 200,   undef, 0, 0, 0, 0 ] => [ 200,   '' ],        'no date of its own: the one of the key' ],
        [ [ 200,   undef, 1, 0, 0, 0 ] => [ 200,   'expired' ], 'an expired key ends its subkeys' ],
        [ [ 200,   300,   1, 0, 0, 0 ] => [ 200,   'expired' ], 'the earlier date counts: the key' ],
        [ [ 1000,  900,   0, 1, 0, 0 ] => [ 900,   'expired' ], 'the earlier date counts: the subkey, by number and not by text' ],
        [ [ undef, 300,   0, 0, 1, 0 ] => [ 300,   'revoked' ], 'a revoked key revokes its subkeys' ],
        [ [ 200,   300,   1, 1, 0, 1 ] => [ 200,   'revoked' ], 'revoked goes before expired' ],
      )
    {
        my ( $ke, $se, $kx, $sx, $kr, $sr ) = @{ $c->[0] };
        is_deeply( [ _pgp_sub_expiry( { expires => $ke, expired => $kx, revoked => $kr }, { expires => $se, expired => $sx, revoked => $sr } ) ],
                   $c->[1], "subkey: $c->[2]" );
    }
    is( _pgp_uid_status( {}, { valid => 0 } ), 'invalid', 'user ID: without a valid self-signature it is invalid' );
}
{
    is_deeply( _pgp_pref_list( pack 'C*', 3, 2, 1, 0, 0, 0, 3 ), [ 3, 2, 1, 0 ], 'preferences: each algorithm once, in the order of the key' );
    is_deeply( _pgp_pref_list(undef), [], 'preferences: no data, no entries' );
    my ($k) = one('legacy.asc');
    local $k->{pref_sym} = [ 3, 2, 1, 0 ];
    my ($note) = grep { $_->{title} eq 'Cipher preferences without AES' } _pgp_issues($k);
    like( $note->{desc}, qr/^The key prefers CAST5, 3DES, IDEA\. /, 'security note: names the ciphers, "plaintext" is none' );
    my $h = _pgp_render_key( $k, 1, 1 );
    like( $h, qr/CAST5, 3DES, IDEA, plaintext &ndash; /, 'preferences: the row has every entry' );
}
{
    my ($k) = one('legacy.asc');
    my ( $w, $l ) = _pgp_assessment($k);
    is( $l, 'WEAK - replace this key', 'legacy: DSA 1024 / SHA-1 / CAST5 key assessed WEAK' );
    ok( $k->{usage_inferred}, 'legacy: usage inferred (no key-flags subpacket)' );
    is( titles($k),
        '1024-bit DSA primary key | SHA-1 self-signatures | Cipher preferences without AES | Legacy ElGamal encryption subkey | No expiry, key flags or features',
        'legacy: the five security notes, worst first' );
}
{
    my ($k) = one('v6-curve25519.asc');
    is( $k->{primary}{ver}, 6, 'v6-curve25519: key version 6' );
    is( _pgp_alg_short( $k->{primary} ), 'Ed25519', 'v6-curve25519: native Ed25519 (27)' );
    ok( !$k->{expires}, 'v6-curve25519: no expiry' );
    my ($s) = @{ $k->{subs} };
    is( _pgp_hex( $s->{fp} ), '204426938F5D0E102D14C0A08B3CDD9E50F0A070189219510987B3ED9DC8284B', 'v6-curve25519: X25519 subkey fingerprint' );
}
{
    my ($k) = one('v6-curve448.asc');
    is( _pgp_alg_short( $k->{primary} ), 'Ed448', 'v6-curve448: Ed448 (28)' );
    is( _pgp_alg_short( $k->{subs}[0] ), 'X448', 'v6-curve448: X448 subkey (26)' );
    is( _pgp_date( $k->{expires} ), '2028-12-27', 'v6-curve448: expiry taken from the direct-key signature' );
}
{
    my ($k) = one('v4-openpgpjs.asc');
    my ( $ok, $n ) = selfok($k);
    ok( $n > 0 && $ok == $n, 'v4 key made by OpenPGP.js: self-signatures verify' );
}

#--- tampering, damage, other inputs ------------------------------------------
{
    my $bin = slurp('alice.gpg');
    ( my $bad = $bin ) =~ s/alice\@acme\.com/alicf\@acme.com/ or die;
    my ( $keys, $notes, $err ) = parse($bad);
    my $k = $keys->[0];
    my ( $ok, $n ) = selfok($k);
    is( $n - $ok, 1, 'tampered user ID: its self-signature no longer verifies' );
    ok( !$k->{uids}[0]{valid}, 'tampered user ID: the user ID is not valid' );
    my ( $w, $l ) = _pgp_assessment($k);
    like( $l, qr/^NOT VALID/, 'tampered user ID: key assessed NOT VALID' );
    like( titles($k), qr/Self-signatures that do not verify/, 'tampered user ID: note' );
}
{
    ( my $arm = slurp('bob.asc') ) =~ s/^=[A-Za-z0-9+\/]{4}$/=AAAA/m or die;
    my ( $keys, $notes ) = parse($arm);
    is( scalar(@$keys), 1, 'bad armour checksum: the key is still shown' );
    like( "@$notes", qr/checksum of block 1 does not match/, 'bad armour checksum: noted' );
}
{
    my ( $keys, $notes, $err ) = parse( slurp('bob.asc') . "\n" . slurp('carol.asc') );
    is( scalar(@$keys), 2, 'two armoured keys pasted together: both decoded' );
    is( join( ',', map { fp($_) } @$keys ), "$FP{'bob.asc'},$FP{'carol.asc'}", 'two keys: in input order' );
}
{
    my ( $keys, $notes, $err ) = parse( substr( slurp('alice.gpg'), 0, 300 ) );
    is( scalar(@$keys), 1, 'truncated binary key: the complete packets are shown' );
    like( "@$notes", qr/runs past the end of the data/, 'truncated binary key: noted' );
}
{
    # a secret-key block: bob's public-key packet re-tagged as a secret key (5)
    my $bin = MIME::Base64::decode_base64( join '', grep { !/^(?:-----|=|\w+:|\s*$)/ } split /\n/, slurp('bob.asc') );
    my $c   = ord substr( $bin, 0, 1 );
    substr( $bin, 0, 1 ) = chr( ( $c & 0x40 ) ? ( $c & 0xC0 ) | 5 : ( $c & 0xC3 ) | ( 5 << 2 ) );
    my $arm = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n" . MIME::Base64::encode_base64($bin) . "-----END PGP PRIVATE KEY BLOCK-----\n";
    my ( $keys, $notes, $err ) = parse($arm);
    is( $err, 'secret', 'secret-key block: refused' );
    ok( !@{ $keys || [] }, 'secret-key block: nothing decoded' );
    ( $keys, $notes, $err ) = parse($bin);
    is( $err, 'secret', 'binary secret-key packet: refused too' );
}
{
    my ( $keys, $notes, $err ) = parse("hello world\n");
    like( $err, qr/No OpenPGP key found/, 'plain text: "No OpenPGP key found"' );
    ( $keys, $notes, $err ) = parse("-----BEGIN PGP MESSAGE-----\n\nhQEMA1234\n-----END PGP MESSAGE-----\n");
    like( $err, qr/OpenPGP message, not a public key/, 'PGP MESSAGE block: named and refused' );
    ( $keys, $notes, $err ) = parse("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQ!!bad\n-----END PGP PUBLIC KEY BLOCK-----\n");
    like( $err, qr/not valid base64/, 'broken base64: reported' );
}

#--- decoder hint -------------------------------------------------------------
ok( _looks_like_pgp( slurp('bob.asc') ),        '_looks_like_pgp: armoured public key' );
ok( _looks_like_pgp( slurp('alice.gpg') ),      '_looks_like_pgp: binary key' );
ok( !_looks_like_pgp("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"), '_looks_like_pgp: not for a PEM certificate' );

#--- HTML ---------------------------------------------------------------------
{
    my ($k) = one('legacy.asc');
    my $h = _pgp_render_key( $k, 1, 1 );
    like( $h, qr/Key 1 of 1 &ndash; Legacy Example &lt;legacy\@acme\.com&gt;/, 'html: key heading, escaped' );
    like( $h, qr/EEAF 6AB8 A22F 4D4F B7E8  2F1E 75BF 80A7 1BB8 1A5C/, 'html: grouped fingerprint' );
    like( $h, qr/Security notes \(5\)/,  'html: security notes section' );
    like( $h, qr/Packet structure/,      'html: packet structure shown directly' );
    like( $h, qr/CAST5, 3DES, IDEA/,     'html: preferences' );
    unlike( $h, qr/<script/i,            'html: no script' );
    my ($v6) = one('v6-curve448.asc');
    like( _pgp_render_key( $v6, 1, 1 ), qr/<div class="fp">[0-9A-F ]+<br>[0-9A-F ]+<\/div>/, 'html: a v6 subkey fingerprint is split over two lines' );
}

#--- assessment: one verdict per line -------------------------------------------
# The verdicts behind the assessment (primary key, self-signatures, subkeys,
# cipher preferences, status) used to be one run of text joined by middle dots.
# Each has its own line now, on the page and in the PDF report.
{
    my ($k) = one('alice.asc');
    my $h = in_year( 2027, sub { return _pgp_render_key( $k, 1, 1 ) } );
    like( $h, qr{<th>Rating</th><td><span class="tier-good">good</span> &ndash; ~128-bit security <span class="muted">\(legacy after 2027 \(NIST\)\)</span>}, 'page: the rating of the primary key with the remark' );
    like( in_year( 2028, sub { return _pgp_render_key( $k, 1, 1 ) } ), qr{<div class="cv-dim">&middot; Primary key <span class="tier-legacy">legacy</span> \(Ed25519\)</div>.*<th>Rating</th><td><span class="tier-legacy">legacy</span>}s, 'page: from 2028 on legacy' );
    my ($box) = $h =~ m{<div class="cv-dims">(.*?)</div></td></tr>}s;
    ok( defined $box, 'assessment: the box with the verdicts is there' );
    my @lines = ( $box // '' ) =~ m{<div class="cv-dim">(.*?)</div>}gs;
    is( scalar @lines, 6, 'assessment: six verdicts for this key, each in its own line element' );
    is( join( '', map { qq{<div class="cv-dim">$_</div>} } @lines ), $box, 'assessment: nothing stands between the lines' );
    ok( !( grep { !/^&middot; / } @lines ), 'assessment: every line starts with a middle dot' );
    ok( !( grep { /&middot;.*&middot;/ } @lines ), 'assessment: one verdict per line, no second middle dot' );
    like( $lines[0], qr{^&middot; Primary key <span class="tier-good">good</span> \(Ed25519; legacy after 2027 \(NIST\)\)$}, 'assessment: first line is the primary key' );
    like( $lines[-1], qr{^&middot; Status <span class="[^"]+">valid</span> \(expires \d{4}-\d\d-\d\d\)$}, 'assessment: last line is the status' );

    # the PDF report prints the same verdicts, one per line, as label, verdict
    # word and detail; the word is coloured by its state as on the page
    my ( undef, undef, $dims ) = in_year( 2027, sub { return _pgp_assessment($k) } );
    my @pp = _pgp_dim_parts($dims);
    is( scalar @pp, 6, 'pdf: the same six verdicts' );
    is_deeply( $pp[0], [ 'Primary key: ', 'good', ' (Ed25519; legacy after 2027 (NIST))', 'ok' ], 'pdf: label, verdict word, detail and state' );
    is( join( '', @{ $pp[-1] }[ 0, 1 ] ), 'Status: valid', 'pdf: the status line' );
    is( $pp[-1][3], 'ok', 'pdf: a valid status is green' );
    is_deeply( [ map { $_->[3] } _pgp_dim_parts( [ [ 'Primary key', 'good', 'x' ], [ 'Primary key', 'legacy', 'x' ], [ 'Primary key', 'weak', 'x' ],
                                                   [ 'Cipher preferences', 'none', '' ] ] ) ],
               [ 'ok', 'warn', 'bad', '' ], 'pdf: good is green, legacy amber, weak red, an unrated word plain' );
    is_deeply( [ map { $_->[3] } _pgp_dim_parts( [ map { [ 'Status', $_, '' ] } 'valid', 'expired', 'revoked', 'invalid', 'not certified', 'not yet valid' ] ) ],
               [ 'ok', 'bad', 'bad', 'bad', 'bad', 'warn' ], 'pdf: status valid is green, expired / revoked / invalid red, anything else amber' );
    is_deeply( [ _pgp_dim_parts( [ [ 'Status', 'revoked', '' ], [ 'X', 'good', undef ] ] ) ],
               [ [ 'Status: ', 'revoked', '', 'bad' ], [ 'X: ', 'good', '', 'ok' ] ], 'pdf: a verdict without a detail has no empty brackets' );
    is_deeply( [ _pgp_dim_parts(undef) ], [], 'pdf: no verdicts, no lines' );
    {
        # the states are the page's own classes, so page and report cannot drift
        my ($hk) = one('heidi.asc');
        my ( undef, undef, $hd ) = _pgp_assessment($hk);
        my ($st) = grep { $_->[0] eq 'Status: ' } _pgp_dim_parts($hd);
        is( "$st->[1] $st->[3]", 'expired bad', 'pdf: an expired key has a red status' );
        like( _pgp_render_key( $hk, 1, 1 ), qr{&middot; Status <span class="st-failed">expired</span>}, 'page: the same word is red there' );
        my ($lk) = one('legacy.asc');
        my ( undef, undef, $ld ) = _pgp_assessment($lk);
        is( join( ' ', map { $_->[3] } _pgp_dim_parts($ld) ), 'bad bad warn bad ok', 'pdf: the states of a weak key with a legacy subkey' );
    }
    my $src = tool_src();
    like( $src, qr/\$dimline->\(\@\$_\) for _pgp_dim_parts\(\$dims\);/, 'pdf: the report prints them one per line' );
    like( $src, qr/\[ \$word, \$C\{\$state\} \|\| \$C\{label\} \]/, 'pdf: the verdict word takes the colour of its state' );
    like( $src, qr/my \$dot = "\\x\{b7\} ";/, 'pdf: each line is led by a middle dot' );
    unlike( $src, qr/join\( '  \|  ', map/, 'pdf: the one-line form joined by bars is gone' );
  SKIP: {
    skip 'PDF::API2 not installed', 5 unless eval { require PDF::API2; 1 };
    local $HAVE_PDF = 1;
    my ($lk) = one('legacy.asc');
    my ($hk) = one('heidi.asc');
    my $pdf = pgp_report_pdf( [ $k, $lk, $hk ], {} );
    ok( defined $pdf && $pdf =~ /^%PDF-/, 'pdf: a report with good, weak and expired keys is produced' );

    # the texts of a report with a note on the input
    my @text;
    {
        no warnings 'redefine';
        my $draw = \&PDF::API2::Content::text;
        local *PDF::API2::Content::text = sub { push @text, $_[1]; goto &$draw };
        pgp_report_pdf( [ $k, $lk, $hk ], { notes => ['The input holds 60 keys; the first 3 are shown.'] } );
    }
    my @foot = map { /^key ([0-9A-F]{16})  -  page \d+$/ ? $1 : () } @text;
    my %seen;
    is_deeply( [ grep { !$seen{$_}++ } @foot ], [ map { _pgp_hex( $_->{primary}{keyid} ) } $k, $lk, $hk ],
               'pdf: the foot of each page names the key it shows, not always the first' );
    my $all = join "\n", @text;
    like( $all, qr/The input holds 60 keys; the first 3 are shown\..*Key 1 of 3/s, 'pdf: the notes on the input stand in front of the first key' );
    like( $all, qr/Key 3 of 3 - .*\nexpired\n/s, 'pdf: the user ID of an expired key reads expired' );
    my $doc = eval { PDF::API2->from_string($pdf) };
    ok( $doc && $doc->page_count >= 3, 'pdf: it opens' );
  }

    # a signature assessment is laid out the same way
    my ($v) = sigcheck( 'carol.asc', 'sig/release.txt.carol.asc', 'sig/release.txt' );
    my $sh = _pgp_render_sig( $v, 1, 1 );
    my $c256 = ( _curve256_tier() )[0];
    like( $sh, qr{Signing key <span class="tier-$c256">$c256</span> \(ECDSA NIST P-256@{[ $c256 eq 'good' ? '; legacy after 2027 \(NIST\)' : '' ]}\)}, 'html: the signing key with its rating and the remark' );
    my ($sbox) = $sh =~ m{<div class="cv-dims">(.*?)</div></td></tr>}s;
    my @sl = ( $sbox // '' ) =~ m{<div class="cv-dim">(.*?)</div>}gs;
    cmp_ok( scalar @sl, '>=', 4, 'signature assessment: its verdicts are lines as well (' . scalar(@sl) . ')' );
    ok( !( grep { !/^&middot; / || /&middot;.*&middot;/ } @sl ), 'signature assessment: one verdict per line, each led by a middle dot' );
    like( $sl[0], qr{^&middot; Signature <span class="[^"]+">valid</span>$}, 'signature assessment: first line is the signature' );
}

#--- PDF report ---------------------------------------------------------------
SKIP: {
    skip 'PDF::API2 not installed', 4 unless eval { require PDF::API2; 1 };
    local $HAVE_PDF = 1;
    my ($k1) = one('legacy.asc');
    my ($k2) = one('alice.asc');
    my $pdf = pgp_report_pdf( [ $k1, $k2 ], {} );
    ok( defined $pdf && $pdf =~ /^%PDF-/, 'pdf: a PDF is produced' );
    my $doc = eval { PDF::API2->from_string($pdf) };
    ok( $doc && $doc->page_count >= 2, 'pdf: it opens and has ' . ( $doc ? $doc->page_count : 0 ) . ' pages' );
    local $HAVE_PDF = 0;
    ok( !defined pgp_report_pdf( [$k1], {} ), 'pdf: undef without PDF::API2' );
    local $HAVE_PDF = 1;
    ok( !defined pgp_report_pdf( [], {} ), 'pdf: undef for no keys' );
}

#--- the report has the tables of the page, row by row ----------------------------
# Every row of every table of the page is looked up in the text the report
# draws: all words of the row have to stand together there (a table of the
# report draws a row line by line across its cells, so the words of two cells
# are mixed, but not those of two rows), and the rows follow each other as on
# the page. Only letters and digits of a word count, so that "valid, X" and
# "valid X" or a dash make no difference. A word that is cut inside a cell
# (a column that is too narrow for a date) is not found, which is wanted. The
# word "Assessment" is the badge at the top of a report and has no label there.
SKIP: {
    skip 'PDF::API2 not installed', 1 unless eval { require PDF::API2; 1 };
    local $HAVE_PDF = 1;
    my @text;
    no warnings 'redefine';
    my $draw = \&PDF::API2::Content::text;
    local *PDF::API2::Content::text = sub { push @text, $_[1]; goto &$draw };
    my $words = sub {
        my ( $s, $html ) = @_;
        if ($html)                                   # the page: without its tags and entities (the copy button is one)
        {
            $s =~ s/<[^>]+>/ /g;
            $s =~ s/&(?:#x?[0-9A-Fa-f]+|lt|gt|amp|quot|ndash|middot|nbsp|hellip);/ /g;
        }
        return grep { length } map { ( my $w = $_ ) =~ s/[^A-Za-z0-9]+//g; $w } split /\s+/, $s;
    };
    # the words @$row, all of them, within a window of the report that starts at or after $from: its start, or -1
    my $find = sub {
        my ( $rep, $from, $row ) = @_;
        my $span = @$row + 45;                       # room for the foot and head of a page break and the longer labels of the report
        for my $p ( $from .. $#$rep )
        {
            next unless $rep->[$p] eq $row->[0];
            my %have;
            $have{$_}++ for @{$rep}[ $p .. ( $p + $span > $#$rep ? $#$rep : $p + $span ) ];
            my $ok = 1;
            for my $w (@$row) { if ( $have{$w} ) { $have{$w}-- } else { $ok = 0; last } }
            return $p if $ok;
        }
        return -1;
    };
    my ( $files, $rows ) = ( 0, 0 );
    for my $f ( sort glob "$D/*.asc" )
    {
        ( my $name = $f ) =~ s{.*/}{};
        my ($keys) = parse( slurp($name) );
        next unless $keys && @$keys;
        $files++;
        my $n = 0;
        for my $key (@$keys)
        {
            $n++;
            next if $key->{primary}{err};
            my $html = _pgp_render_key( $key, 1, 1 );
            @text = ();
            pgp_report_pdf( [$key], {} );
            my @rep = $words->( join ' ', @text );
            my ( $pos, @miss ) = (0);
            for my $tr ( $html =~ m{<tr>(.*?)</tr>}gs )
            {
                my @row = grep { $_ ne 'Assessment' } map { $words->( $_, 1 ) } $tr =~ m{<t[hd][^>]*>(.*?)</t[hd]>}gs;
                next unless @row;
                $rows++;
                my $p = $find->( \@rep, $pos, \@row );
                if ( $p >= 0 ) { $pos = $p + 1 } else { push @miss, "@row" }
            }
            is( join( "\n", @miss ), '', "report of $name, key $n: every row of the page, with every word, in the order of the page" );
            like( join( ' ', @text ), qr/Parsed locally from the input; no key server was contacted\. The self-signatures were verified with the primary key\./,
                  '... and the line on how the key was read' ) if $n == 1;
        }
    }
    cmp_ok( $files, '>=', 13, "page against report: $files key files, $rows rows" );
    # the check itself: a row that is not there is not found, nor one that stands before the place reached
    my @r = qw(a b c d b x e);
    is( $find->( \@r, 0, [qw(b d c)] ),  1, 'the check: the words of a row in any order, from its first word' );
    is( $find->( \@r, 2, [qw(b x)] ),    4, '... a later place when the search starts behind the first' );
    is( $find->( \@r, 0, [qw(b b x)] ),  1, '... a word twice needs it twice' );
    is( $find->( \@r, 0, [qw(b z)] ),   -1, '... a word that is missing: not found' );
    is( $find->( \@r, 5, [qw(b x)] ),   -1, '... nor a row that stands before the place reached' );
    # the cells that were shorter in the report than on the page
    my ($k) = one('alice.asc');
    @text = ();
    pgp_report_pdf( [$k], {} );
    my $all = join "\n", @text;
    like( $all, qr/^User ID\nPrimary\nSelf-signature\nCreated\nExpires\nStatus$/m, 'user IDs: the columns of the page, with "Expires"' );
    like( $all, qr/^Key ID, fingerprint\nAlgorithm \/ size\nUsage\nCreated\nExpires\nBinding signature\nRating$/m, 'subkeys: the columns of the page, none cut' );
    like( $all, qr/^User ID\nSigner\nType\nCreated\nAlgorithm \/ hash$/m, 'certifications by other keys: the columns of the page' );
    like( $all, qr/^Fingerprint \(v4, SHA-1\)$/m, 'the label of the fingerprint names the key version, as on the page' );
    like( $all, qr/^valid, EdDSA \(legacy\) \/ SHA-512\n(?:.*\n){0,6}?\(0x13\)$/m, 'a self-signature is shown with its algorithm, hash and type' );
    like( $all, qr/^valid, EdDSA \(legacy\) \/\n(?:.*\n){0,8}?SHA-512 \(0x18\),$/m, '... and so is a binding signature' );
    like( $all, qr/^back-signature valid$/m, 'the back-signature of a signing subkey in the words of the page' );
    unlike( $all, qr/^\d{4}-\d\d-\d$/m, 'no date is cut by a column that is too narrow' );
    # the longest word of each narrow column has to fit into it
    {
        my $sk = $k->{subs}[0];
        local $sk->{usage} = 'Authenticate';
        @text = ();
        pgp_report_pdf( [$k], {} );
        my $t = join "\n", @text;
        like( $t, qr/^Authenticate$/m, 'subkeys: the usage "Authenticate" is not cut' );
        like( $t, qr/^(?:good|legacy|weak)$/m, '... nor is the rating' );
    }
    my $src = tool_src();
    my ($pdfsub) = $src =~ /^(sub pgp_report_pdf\b.*?^\})/ms;
    my ($pgsub)  = $src =~ /^(sub _pgp_render_key\b.*?^\})/ms;
    for my $h (qw(_pgp_uid_sig _pgp_uid_expiry))
    {
        like( $pdfsub, qr/\b$h\(/, "the report takes it from $h" );
        like( $pgsub,  qr/\b$h\(/, "... and so does the page" );
    }
    like( $pdfsub, qr/_pgp_sig_what\(\$s\)/, 'the report words a signature with _pgp_sig_what' );
    like( $src, qr/^sub _pgp_sig_status_html\b.*?my \$what = _pgp_sig_what\(\$s\);/ms, '... as the page does' );
}

#--- signatures ----------------------------------------------------------------
sub sigcheck
{
    my ( $keyfile, $sigfile, $datafile ) = @_;
    my ( $keys ) = $keyfile ? parse( slurp($keyfile) ) : ( [] );
    my $sigin = pgp_parse_sigs( slurp($sigfile) );
    die $sigin->{err} if $sigin->{err};
    my $data = defined $datafile ? slurp($datafile) : undef;
    return map { _pgp_sig_evaluate( $_, $sigin, $keys, $data, $datafile, $NOW ) } @{ $sigin->{sigs} };
}
{
    my ($v) = sigcheck( 'carol.asc', 'sig/release.txt.carol.asc', 'sig/release.txt' );
    is( $v->{verdict}, 'VALID', 'detached armoured signature (gpg, ECDSA P-256): VALID' );
    is( $v->{is_sub}, 0, 'signed by the primary key' );
    is( $v->{data_size}, 32, 'signed data size' );
    ($v) = sigcheck( 'carol.asc', 'sig/release.txt.carol.sig', 'sig/release.txt' );
    is( $v->{verdict}, 'VALID', 'detached binary .sig: VALID' );
    ( my $bad = slurp('sig/release.txt') ) .= 'x';
    my ($keys) = parse( slurp('carol.asc') );
    my $sigin = pgp_parse_sigs( slurp('sig/release.txt.carol.asc') );
    ($v) = map { _pgp_sig_evaluate( $_, $sigin, $keys, $bad, 'release.txt', $NOW ) } @{ $sigin->{sigs} };
    is( $v->{verdict}, 'FAILED', 'changed file: FAILED' );
    like( $v->{verify_txt}, qr/file was changed/, 'changed file: reason given' );
    ($v) = sigcheck( undef, 'sig/release.txt.carol.asc', 'sig/release.txt' );
    is( $v->{verdict}, 'NOT CHECKED', 'no key: NOT CHECKED' );
    like( $v->{verify_txt}, qr/key is not in the input/, 'no key: reason given' );
    ($v) = sigcheck( 'carol.asc', 'sig/release.txt.carol.asc', undef );
    like( $v->{verify_txt}, qr/signed file was not given/, 'no file: not checked' );
    ($v) = sigcheck( 'bob.asc', 'sig/release.txt.carol.asc', 'sig/release.txt' );
    is( $v->{verdict}, 'NOT CHECKED', 'another key: NOT CHECKED' );
}
{
    my ($v) = sigcheck( 'carol.asc', 'sig/notes.txt.asc', 'sig/notes.txt' );
    is( $v->{s}{type}, 1, 'text-mode signature (type 0x01)' );
    is( $v->{verdict}, 'VALID', 'text-mode signature over mixed line endings: VALID' );
    ($v) = sigcheck( 'carol.asc', 'sig/SHA256SUMS.asc', undef );
    is( $v->{kind}, 'cleartext', 'cleartext-signed message recognised' );
    is( $v->{verdict}, 'VALID', 'cleartext-signed message (gpg, dash-escaped line): VALID' );
    like( $v->{cleartext}, qr/^release\.txt  sha256 [0-9a-f]{64}\r\n- a line starting with a dash$/, 'cleartext: canonical text (dash-escaping and trailing spaces removed)' );
    ($v) = sigcheck( 'sig/v6-signer.asc', 'sig/release.txt.asc', 'sig/release.txt' );
    is( $v->{s}{ver}, 6, 'v6 signature (OpenPGP.js)' );
    is( $v->{verdict}, 'VALID', 'v6 detached signature (salted, Ed25519): VALID' );
    ($v) = sigcheck( 'sig/v6-signer.asc', 'sig/SHA256SUMS-v6.asc', undef );
    is( $v->{verdict}, 'VALID', 'v6 cleartext-signed message: VALID' );
    ($v) = sigcheck( 'sig/weakhash.asc', 'sig/sha1.txt.asc', 'sig/release.txt' );
    is( $v->{verdict}, 'WEAK', 'SHA-1 signature: WEAK' );
    like( join( ' | ', map { $_->{title} } @{ $v->{issues} } ), qr/SHA-1 signature/, 'SHA-1 signature noted' );
}
#--- signatures: what RFC 9580 tells a verifier to refuse -----------------------
{
    # a weak signing key (RSA 1024-bit): the signature matches, the verdict is WEAK
    my ($v) = sigcheck( 'sig/small-key.asc', 'sig/small.txt.asc', 'sig/small.txt' );
    is( $v->{verify}, 'valid', 'RSA-1024 signature verifies' );
    is( $v->{verdict}, 'WEAK', 'RSA-1024 signing key: verdict WEAK, not VALID' );
    like( join( ' | ', map { $_->{title} } @{ $v->{issues} } ), qr/Weak signing key/, 'weak signing key noted' );

    # cleartext message with a header line that is not a Hash header (section 7.1)
    my ($keys) = parse( slurp('carol.asc') );
    ( my $ct = slurp('sig/SHA256SUMS.asc') ) =~ s/^(Hash: [^\n]*\n)/$1Comment: not covered by the signature\n/m or die 'no Hash header in the fixture';
    my $sigin = pgp_parse_sigs($ct);
    is_deeply( $sigin->{bad_hdr}, ['Comment: not covered by the signature'], 'cleartext: a non-Hash header line is recorded' );
    ($v) = map { _pgp_sig_evaluate( $_, $sigin, $keys, undef, undef, $NOW ) } @{ $sigin->{sigs} };
    is( $v->{verdict}, 'NOT VALID', 'cleartext with an extra header: not validated (RFC 9580, 7.1)' );
    is( $v->{verify}, 'declined', 'cleartext with an extra header: verification declined' );
    like( join( ' | ', map { $_->{title} } @{ $v->{issues} } ), qr/Unsigned header lines/, 'unsigned header lines noted' );
    like( _pgp_render_sig( $v, 1, 1 ), qr/tier-weak">NOT VALID/, 'html: NOT VALID for a declined cleartext message' );
    ( $ct = slurp('sig/SHA256SUMS.asc') ) =~ s/^(Hash: [^\n]*\n)/Hash: SHA256, SHA512\n$1/m;
    is( scalar @{ pgp_parse_sigs($ct)->{bad_hdr} }, 0, 'cleartext: several well-formed Hash headers are accepted' );
    ( $ct = slurp('sig/SHA256SUMS.asc') ) =~ s/^(Hash: [^\n]*)\n/Hash: SHA256; x\n/m;
    is( scalar @{ pgp_parse_sigs($ct)->{bad_hdr} }, 1, 'cleartext: a malformed Hash header counts as another header' );
    ( $ct = slurp('sig/SHA256SUMS.asc') ) =~ s/^- - a line/-a line/m or die 'no dash-escaped line in the fixture';
    like( join( ' ', @{ pgp_parse_sigs($ct)->{notes} } ), qr/not dash-escaped/, 'cleartext: an unescaped "-" line is noted (section 7.2)' );

    # PGP_MAX_KEY_COUNT: keys read per request, default 50, range 1 - 250
    is( $PGP_MAX_KEY_COUNT, 50, 'PGP_MAX_KEY_COUNT: default 50' );
    is( _pgp_max_keys(), 50, '_pgp_max_keys: default' );
    for my $c ( [ 1, 1 ], [ 7, 7 ], [ 100, 100 ], [ 250, 250 ], [ 0, 1 ], [ -5, 1 ], [ 251, 250 ], [ 9999, 250 ], [ 'abc', 50 ], [ '', 50 ], [ '7.5', 50 ], [ undef, 50 ] )
    {
        local $PGP_MAX_KEY_COUNT = $c->[0];
        is( _pgp_max_keys(), $c->[1], '_pgp_max_keys: ' . ( defined $c->[0] ? "'$c->[0]'" : 'undef' ) . " -> $c->[1]" );
    }
    {
        my $sixty = slurp('carol.asc') x 60;
        my ( $k, $n ) = parse($sixty);
        is( scalar @$k, 50, '60 keys in the input: 50 are read by default' );
        like( join( ' ', @$n ), qr/The input holds 60 keys; the first 50 are shown\./, 'key cap is reported' );
        local $PGP_MAX_KEY_COUNT = 100;
        ( $k, $n ) = parse($sixty);
        is( scalar @$k, 60, 'PGP_MAX_KEY_COUNT = 100: all 60 keys are read' );
        unlike( join( ' ', @$n ), qr/The input holds/, 'no cap note below the limit' );
        local $PGP_MAX_KEY_COUNT = 3;
        ( $k, $n ) = parse($sixty);
        is( scalar @$k, 3, 'PGP_MAX_KEY_COUNT = 3: three keys are read' );
        like( join( ' ', @$n ), qr/holds 60 keys; the first 3 are shown\./, 'PGP_MAX_KEY_COUNT = 3: note' );
        local $PGP_MAX_KEY_COUNT = 1;
        ( $k, $n ) = parse($sixty);
        like( join( ' ', @$n ), qr/holds 60 keys; only the first is shown\./, 'PGP_MAX_KEY_COUNT = 1: note in the singular' );
    }
    # The packet limit follows the key limit, so that PGP_MAX_KEY_COUNT decides
    # how much of a keyring is shown (a key with many certifications has dozens
    # of packets); the checks of self-signatures have a limit of their own.
    is( $PGP_MAX_PACKETS, 2000, 'packets per input: at least 2000' );
    for my $c ( [ 1, 2000, 1000 ], [ 5, 2000, 1000 ], [ 50, 20000, 1000 ], [ 100, 40000, 2000 ], [ 250, 100000, 5000 ] )
    {
        local $PGP_MAX_KEY_COUNT = $c->[0];
        is( _pgp_max_packets(), $c->[1], "PGP_MAX_KEY_COUNT = $c->[0]: up to $c->[1] packets per input" );
        is( _pgp_max_verify(),  $c->[2], "PGP_MAX_KEY_COUNT = $c->[0]: up to $c->[2] self-signature checks per request" );
    }
    {
        # a keyring whose keys have many packets: 60 keys of 45 packets each
        # (2700 packets) was cut off at 2000 packets, i.e. after 44 keys
        my $bytes = sub {
            my ( $streams ) = _pgp_streams( slurp(shift) );
            my $d = $streams->[0]{data};
            my ( $pk ) = _pgp_packets($d);
            return map { substr( $d, $_->{off}, $_->{hlen} + $_->{len} ) } @$pk;
        };
        my $raw = sub { join '', @_ };
        my ( $pub, $uid, $sig, @rest ) = $bytes->('carol.asc');
        my $third = ( $bytes->('bob.asc') )[2];            # a certification by another key: listed, not checked
        my $big   = $raw->( $pub, $uid, $sig ) . ( $raw->($third) x 40 ) . $raw->(@rest);
        my ( $k, $n ) = parse( $big x 60 );
        is( scalar @$k, 50, '60 keys of 45 packets each: the key limit decides (50), not the packet count' );
        unlike( join( ' ', @$n ), qr/too many packets/, 'no "too many packets" note' );
        ok( !( grep { !$_->{uids}[0]{self} } @$k ), 'every key shown has its verified self-certification' );
        is( scalar @{ $k->[0]{uids}[0]{third} }, 40, 'the certifications by other keys are listed' );
        my $page = _pgp_render_key( $k->[0], 1, 1 );
        like( $page, qr/Listed, not verified: only the self-signatures of a key are checked\./, '... and the page says why they are not verified' );
        unlike( main::tool_src(), qr/keys are not part of the input/, '... not that the signer is missing, which may be wrong' );

        # the packet limit itself still holds, and the note names it
        local $PGP_MAX_KEY_COUNT = 1;
        ( $k, $n ) = parse( $raw->( $pub, $uid, $sig ) . ( $raw->($third) x 2100 ) . $raw->(@rest) );
        like( join( ' ', @$n ), qr/more than 2000 packets; only the first 2000 were read\. The limit grows with PGP_MAX_KEY_COUNT\./,
              'more packets than the limit: the note says what the limit is and what raises it' );
        like( join( ' ', @$n ), qr/Key 1 may be incomplete: the packet limit was reached there\./, '... and which key was cut' );
        unlike( join( ' ', @$n ), qr/The input holds/, '... one key: nothing about a number of keys' );

        # a keyring beyond the packet limit: the number of keys is not known
        ( $k, $n ) = parse( $big x 60 );
        like( join( ' ', @$n ), qr/The input holds at least 45 keys; only the first is shown - aborted reading after packet limit reached\./,
              '60 keys, cut in the 45th: "at least"' );
        unlike( join( ' ', @$n ), qr/may be incomplete/, '... the key shown is complete' );
        {
            local $PGP_MAX_KEY_COUNT = 3;
            ( $k, $n ) = parse( $big x 60 );
            like( join( ' ', @$n ), qr/holds at least 45 keys; the first 3 are shown - aborted reading after packet limit reached\./, 'the same for several keys' );
        }
        {
            local $PGP_MAX_KEY_COUNT = 250;
            no warnings 'redefine';
            local *main::_pgp_max_packets = sub { 50 };
            ( $k, $n ) = parse( $big x 3 );
            like( join( ' ', @$n ), qr/only the first 50 were read\. Key 2 may be incomplete/, 'no advice to raise a setting that is at its maximum' );
        }

        # self-signature checks are limited per request: the ones beyond the
        # limit are shown as not checked, the first ones are verified
        local $PGP_MAX_KEY_COUNT = 50;
        ( $k, $n ) = parse( $raw->( $pub, $uid ) . ( $raw->($sig) x 1100 ) . $raw->(@rest) );
        my @s = @{ $k->[0]{uids}[0]{sigs} };
        is( scalar( grep { $_->{ok} } @s ), 1000, '1100 self-signatures: 1000 are checked' );
        is( scalar( grep { !defined $_->{ok} && ( $_->{why} // '' ) =~ /^not checked: the limit of self-signature checks/ } @s ), 100,
            'and 100 are shown as not checked' );
        like( join( ' ', @$n ), qr/The input holds more than 1000 self-signatures; the ones beyond that number were not checked/, 'with a note' );
        ok( $k->[0]{uids}[0]{self}, 'the user ID is still valid: its self-certification was among those checked' );
        ok( !defined $PGP_VERIFY_LEFT, 'the allowance belongs to one request and is gone afterwards' );
    }

    # the key is in the whitelist of the config file, as an integer
    like( main::tool_src(), qr/^\s*PGP_MAX_KEY_COUNT\s*=>\s*'i',/m, 'PGP_MAX_KEY_COUNT is a config key (integer)' );

    # more signatures than $PGP_MAX_SIGS: only the first ones are checked
    my $one = pgp_parse_sigs( slurp('sig/release.txt.carol.sig') );
    my $many = pgp_parse_sigs( slurp('sig/release.txt.carol.sig') x ( $PGP_MAX_SIGS + 5 ) );
    is( scalar @{ $many->{sigs} }, $PGP_MAX_SIGS, 'signature count is capped' );
    like( join( ' ', @{ $many->{notes} } ), qr/holds 25 signatures; the first 20 are checked/, 'cap is reported' );

    # version pairing (section 5.2.5), creation time (5.2.3.11), hash size (5.2.3.2 - 5.2.3.5)
    my $s4 = $one->{sigs}[0];
    my $k4 = $keys->[0]{primary};
    my ( $ok, $why ) = _pgp_verify( $s4, { %$k4, ver => 6 }, slurp('sig/release.txt') );
    ok( defined $ok && !$ok && $why =~ /version 4 signature cannot come from a version 6 key/, 'a v4 signature by a v6 key is refused' );
    ( $ok, $why ) = _pgp_verify( { %$s4, ver => 6, salt => 'x' x 16 }, $k4, slurp('sig/release.txt') );
    ok( defined $ok && !$ok && $why =~ /version 6 signature cannot come from a version 4 key/, 'a v6 signature by a v4 key is refused' );
    ( $ok, $why ) = _pgp_verify( { %$s4, created => undef }, $k4, slurp('sig/release.txt') );
    ok( defined $ok && !$ok && $why =~ /no signature creation time/, 'a signature without a hashed creation time is refused' );
    is( _pgp_hash_too_short( { hash => 8 }, { algo => 19, bits => 256 } ), undef, 'ECDSA P-256 with SHA-256: long enough' );
    like( _pgp_hash_too_short( { hash => 8 }, { algo => 19, bits => 384 } ), qr/SHA-256 hash \(256 bits\) is shorter than this key requires \(384 bits\)/, 'ECDSA P-384 with SHA-256: too short' );
    is( _pgp_hash_too_short( { hash => 10 }, { algo => 19, bits => 521 } ), undef, 'ECDSA P-521 with SHA-512: allowed' );
    like( _pgp_hash_too_short( { hash => 2 }, { algo => 27, bits => 255 } ), qr/requires \(256 bits\)/, 'Ed25519 with SHA-1: too short' );
    like( _pgp_hash_too_short( { hash => 8 }, { algo => 28, bits => 448 } ), qr/requires \(512 bits\)/, 'Ed448 with SHA-256: too short' );
    is( _pgp_hash_too_short( { hash => 2 }, { algo => 17, bits => 1024, qbits => 160 } ), undef, 'DSA with a 160-bit q and SHA-1: long enough' );
    like( _pgp_hash_too_short( { hash => 2 }, { algo => 17, bits => 2048, qbits => 256 } ), qr/requires \(256 bits\)/, 'DSA with a 256-bit q and SHA-1: too short' );
    is( _pgp_hash_too_short( { hash => 2 }, { algo => 1, bits => 2048 } ), undef, 'RSA: no hash-size rule' );
    ( $ok, $why ) = _pgp_verify( { %$s4, hash => 2 }, { %$k4, bits => 384 }, slurp('sig/release.txt') );
    ok( defined $ok && !$ok && $why =~ /shorter than this key requires/, '_pgp_verify refuses a hash too short for the key' );

    # a failure that is not a changed file says what it is
    my ($v2) = sigcheck( 'carol.asc', 'sig/release.txt.carol.asc', 'sig/release.txt' );
    my $sig2 = pgp_parse_sigs( slurp('sig/release.txt.carol.asc') );
    $sig2->{sigs}[0]{unknown_crit} = [99];
    ($v2) = map { _pgp_sig_evaluate( $_, $sig2, $keys, slurp('sig/release.txt'), 'release.txt', $NOW ) } @{ $sig2->{sigs} };
    is( $v2->{verdict}, 'FAILED', 'unknown critical subpacket: FAILED' );
    is( $v2->{verdict_txt}, 'unknown critical subpacket', 'unknown critical subpacket: the verdict names the reason, not a changed file' );
}
{
    # security-note texts: one sentence per weak hash, shared by keys and signatures
    like( _pgp_weak_hash_text(1), qr/^MD5 collisions/, 'weak-hash text: MD5' );
    like( _pgp_weak_hash_text(2), qr/chosen-prefix collisions/, 'weak-hash text: SHA-1' );
    like( _pgp_weak_hash_text(3), qr/80-bit collision resistance/, 'weak-hash text: RIPEMD-160' );
    my ($v) = sigcheck( 'sig/weakhash.asc', 'sig/sha1.txt.asc', 'sig/release.txt' );
    my ($n) = grep { $_->{title} eq 'SHA-1 signature' } @{ $v->{issues} };
    like( $n->{desc}, qr/section 9\.5/, 'SHA-1 note cites RFC 9580, section 9.5' );
    like( $n->{desc}, qr/GnuPG still accepts such a data signature/, 'SHA-1 note: GnuPG accepts SHA-1 data signatures' );
    unlike( $n->{desc}, qr/rejects them by default/, 'SHA-1 note no longer claims GnuPG rejects them' );
}
{
    my $r = pgp_parse_sigs("-----BEGIN PGP MESSAGE-----\n\nowGbwMvMwCE=\n-----END PGP MESSAGE-----\n");
    like( $r->{err}, qr/inline-signed or encrypted/, 'PGP MESSAGE refused with a pointer' );
    $r = pgp_parse_sigs( slurp('bob.asc') );
    like( $r->{err}, qr/public key block, not a signature/, 'a key in the signature field is refused' );
    my ($v) = sigcheck( 'carol.asc', 'sig/release.txt.carol.asc', 'sig/release.txt' );
    my ($k) = parse( slurp('carol.asc') );
    my $h = _pgp_render_sig( $v, 1, 1 );
    like( $h, qr/Signature 1 of 1 &ndash; Carol Example/, 'html: signature heading' );
    like( $h, qr/tier-good">VALID/, 'html: VALID verdict' );
  SKIP: {
    skip 'PDF::API2 not installed', 1 unless eval { require PDF::API2; 1 };
    local $HAVE_PDF = 1;
    my $pdf = pgp_report_pdf( $k, { sigs => [$v] } );
    ok( defined $pdf && $pdf =~ /^%PDF-/, 'pdf: report with a signature' );
    my $pdf2 = pgp_report_pdf( [], { sigs => [$v] } );
    ok( defined $pdf2 && $pdf2 =~ /^%PDF-/, 'pdf: signature-only report' ) ;
  }
}

done_testing();
