#!/usr/bin/perl
#
# t/157-tls12-key-exchange.t - the key exchange of TLS 1.2 and older in the
# online check: which curves and Diffie-Hellman primes a server accepts, how the
# agencies rate them, and the security note for a small prime.
#
# Checked here:
#   - the name of a key exchange, from what s_client prints (_gov_kx_name),
#   - the search (_tls_enum_kx_legacy) against model servers: one that takes the
#     first entry of the offer, one that picks by its own order, one with an
#     ECDSA certificate, which needs the curve of its key in every offer, one
#     with a prime of its own and one that negotiates the group (RFC 7919); and
#     what the search says when the list may be incomplete,
#   - the rows of the scan, the line on the page and in the PDF report,
#   - the security notes for a prime below 1024 and below 2048 bits,
#   - the rules of the agencies for the key exchange, with their years, and the
#     row of the rating,
#   - the other rules that follow TR-02102-1 and the NIST catalog: ML-DSA and
#     ML-KEM alone, curves below 250 bits, P-224, P-192, HMAC-SHA-1 with a
#     pre-shared key.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();

our ( @GOV_AGENCY, $GOV_RULES, %GOV_PARSED, $GOV_ASOF, $GOV_INTRO, $NIST_TIMELINE_REF, %CIPHER_ATTRS_MEM );
our ( $HAVE_OPENSSL, $TLS_ENUM_MAX_CIPHERS, @TLS_ENUM_PROTOS, @TLS13_SUITES ) = ( 1, 128 );
{
    # the tables are plain assignments in the tool: take them as they stand there
    my ($t) = $src =~ /^(\$GOV_ASOF = .*?^GOV\n)/ms or die 'the rule table was not found';
    $t =~ s/^our //mg;
    eval "$t; 1" or die $@;                          ## no critic
}
our ( $budget, $LEGACY, $KNOWN, %CAP ) = ( 1e9, '', '', pq => 1 );
{
    no warnings qw(redefine once);
    *main::_req_over_budget    = sub { return $budget-- <= 0 };
    *main::_tls_groups_legacy  = sub { return $LEGACY };
    *main::_tls_groups_known   = sub { return $KNOWN };
    *main::openssl_cap         = sub { return $CAP{ $_[0] } };
    *main::_tls_enum_vet       = sub { return { route => 'direct', host => 'www.acme.com', ip => '192.0.2.1', port => 443 } };
    *main::_tls_proto_compiled = sub { return 1 };
    *main::_tls_more_groups    = sub { return () };
}
main::load_decls( '@TLS_ENUM_PROTOS', '$NIST_TIMELINE_REF', map { "sub $_" } qw(_gov_rules _gov_rate _gov_group_name _gov_kx_name _gov_rows gov_rating
    _tls_enum_kx_legacy _tls_enum_kx_text _tls_enum_ciphers_legacy _tls_enum_cipher_spec tls_enumerate _cipher_attrs _cipher_broken _tls_issue_defs
    _tls_issues server_report_rows _fmt_secs) );
my %ag = map { $_->{id} => $_ } @GOV_AGENCY;
my $rate = sub { my ( $a, $k, $v, $y ) = @_; return ( _gov_rate( $ag{$a}, $k, $v, $y // 2027 ) )[0] };
my $text = sub { my ( $a, $k, $v, $y ) = @_; return ( _gov_rate( $ag{$a}, $k, $v, $y // 2027 ) )[1] };

#--- 1. the name of a key exchange ---------------------------------------------------------------
is( _gov_kx_name( $_->[0] ), $_->[1], "s_client prints \"$_->[0]\": $_->[1]" ) for
    [ 'X25519, 253 bits', 'X25519' ], [ 'X448, 448 bits', 'X448' ], [ 'ECDH, prime256v1, 256 bits', 'secp256r1' ], [ 'ECDH, P-256, 256 bits', 'secp256r1' ],
    [ 'ECDH, secp384r1, 384 bits', 'secp384r1' ], [ 'ECDH, P-521, 521 bits', 'secp521r1' ], [ 'ECDH, P-224, 224 bits', 'secp224r1' ],
    [ 'ECDH, K-283, 283 bits', 'sect283k1' ], [ 'ECDH, brainpoolP384r1, 384 bits', 'brainpoolP384r1' ], [ 'DH, 1024 bits', 'DH-1024' ],
    [ 'DH, 3072 bits', 'DH-3072' ];
is( _gov_group_name('DH, 3072 bits'), 'ffdhe3072', 'in TLS 1.3 a Diffie-Hellman group has the name of RFC 7919' );
is( _gov_group_name($_), 'X25519', "the name OpenSSL lists ($_) and the one it prints are one group" ) for qw(x25519 X25519);

#--- 2. the search, against model servers ----------------------------------------------------------
# curves: what the server accepts, in its order; order: "client" takes the first
# entry of the offer it accepts, "server" the first of its own list; cert: the
# curve of its ECDSA key; dh: the bits of its own prime, or the groups it negotiates
my ( %srv, @asked );
my %print = ( x25519 => 'X25519, 253 bits', x448 => 'X448, 448 bits', map { $_ => "ECDH, $_, 0 bits" } qw(secp256r1 secp384r1 secp521r1 brainpoolP384r1) );
{
    no warnings qw(redefine once);
    *main::_tls_enum_ask = sub {
        my ( undef, undef, $x ) = @_;
        my %a = @$x[ 1 .. $#$x ];
        push @asked, $a{'-groups'} // '';
        return ( $srv{fail}, {} ) if $srv{fail};
        my @offer = map { lc } split /:/, $a{'-groups'} // '';
        my %offer = map { $_ => 1 } @offer;
        if ( $a{'-cipher'} =~ /^ECDHE-/ )
        {
            return ( 'refused', {} ) if $srv{cert} && !$offer{ lc $srv{cert} };
            my @have = map { lc } @{ $srv{curves} };
            my %have = map { $_ => 1 } @have;
            my ($g) = $srv{order} eq 'client' ? grep { $have{$_} } @offer : grep { $offer{$_} } @have;
            return defined $g ? ( 'ok', { tls_cipher => 'x', tls_group => $print{$g} } ) : ( 'refused', {} );
        }
        return ( 'ok', { tls_cipher => 'x', tls_group => "DH, $srv{dh} bits" } ) unless ref $srv{dh};
        my %have = map { $_ => 1 } @{ $srv{dh} };
        my ($g) = grep { $have{$_} } @offer;
        return defined $g ? ( 'ok', { tls_cipher => 'x', tls_group => 'DH, ' . ( $g =~ /(\d+)/ )[0] . ' bits' } ) : ( 'refused', {} );
    };
}
$LEGACY = 'secp256r1:secp384r1:secp521r1:brainpoolP384r1:x25519:x448';
$KNOWN  = 'secp256r1:x25519:ffdhe2048:ffdhe3072:ffdhe4096:MLKEM768';
my @rsa   = qw(ECDHE-RSA-AES256-GCM-SHA384 AES256-GCM-SHA384);
my @ecdsa = qw(ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-ECDSA-AES128-GCM-SHA256);
my $find = sub {
    my ( $suites, %s ) = @_;
    %srv = ( order => 'client', %s ); @asked = ();
    my ( $n, $part ) = _tls_enum_kx_legacy( {}, '', '-tls1_2', $suites, 5 );
    return join( ' ', @$n ) . ( length $part ? " ($part)" : '' ) . ' [' . @asked . ']';
};

is( $find->( \@rsa, curves => [qw(X25519 secp256r1 secp384r1)] ), 'secp256r1 secp384r1 X25519 [4]',
    'RSA certificate: every curve is found, one connection for each and one for the end' );
is( $asked[0], $LEGACY, '... the first offer has every curve this OpenSSL lists for TLS 1.2' );
is( $asked[1], 'secp384r1:secp521r1:brainpoolP384r1:x25519:x448', '... the next one is without the curve the server took' );
is( $find->( \@rsa, curves => [qw(X25519 secp256r1 secp384r1)], order => 'server' ), 'X25519 secp256r1 secp384r1 [4]',
    '... a server that picks by its own order: the same, in its order' );
is( $find->( \@ecdsa, curves => [qw(X25519 secp256r1 secp384r1)], cert => 'secp256r1' ), 'secp256r1 secp384r1 X25519 [5]',
    'ECDSA certificate: the offer without the curve of the key is refused, with it as the last entry the search goes on' );
is( $asked[-1], 'secp521r1:brainpoolP384r1:x448:secp256r1', '... the kept curve is the last entry of the offer' );
is( $find->( \@ecdsa, curves => [qw(X25519 secp384r1 secp256r1)], cert => 'secp384r1' ), 'secp256r1 secp384r1 X25519 [6]',
    '... the curve that makes the server answer is searched among the ones found' );
is( $find->( \@ecdsa, curves => [qw(X25519 secp256r1 secp384r1)], cert => 'secp256r1', order => 'server' ), 'X25519 secp256r1 (cert) [7]',
    '... a server that picks by its own order prefers the kept curve: what it accepts beside it is not seen, and the list says so' );
is( $find->( \@ecdsa, curves => [qw(secp256r1)], cert => 'secp256r1' ), 'secp256r1 (cert) [3]', '... one curve only: it cannot be told whether that is all' );
is( $find->( \@ecdsa, curves => [qw(X25519 secp256r1)], cert => 'secp256r1' ), 'secp256r1 X25519 [4]',
    '... it chose another curve before the kept one: it takes the first entry of the offer, the list is complete' );
$LEGACY = 'x25519:secp256r1:secp384r1:secp521r1:brainpoolP384r1:x448';
is( $find->( \@ecdsa, curves => [qw(X25519 secp256r1)], cert => 'secp256r1' ), 'X25519 secp256r1 [7]',
    '... the kept curve was the last one found: two curves offered in both orders show that the server takes the first entry' );
is_deeply( [ @asked[ -2, -1 ] ], [ 'x25519:secp256r1', 'secp256r1:x25519' ], '... these are the two offers' );
is( $find->( \@ecdsa, curves => [qw(X25519 secp256r1 secp384r1)], cert => 'secp256r1', order => 'server' ), 'X25519 secp256r1 (cert) [7]',
    '... the same two offers, answered alike: the server picks by its own order, the list may be incomplete' );
$LEGACY = 'secp256r1:secp384r1:secp521r1:brainpoolP384r1:x25519:x448';
is( $find->( [ @rsa, @ecdsa ], curves => [qw(X25519 secp256r1)] ), 'secp256r1 X25519 [3]', 'both certificates: no offer is refused for the curve of a key' );
is( $find->( [ @rsa, @ecdsa ], curves => [qw(X25519 secp256r1)], order => 'server' ), 'X25519 secp256r1 [3]', '... whatever the order of the server' );

is( $find->( ['DHE-RSA-AES256-GCM-SHA384'], dh => 2048 ), 'DH-2048 [2]', 'Diffie-Hellman with a prime of its own: the same answer to every offer, the search ends' );
is( $asked[0], 'ffdhe2048:ffdhe3072:ffdhe4096', '... offered are the groups of RFC 7919 this OpenSSL lists' );
is( $find->( ['DHE-RSA-AES256-GCM-SHA384'], dh => 1024 ), 'DH-1024 [2]', '... a prime that is no group of RFC 7919' );
is( $find->( ['DHE-RSA-AES256-GCM-SHA384'], dh => [qw(ffdhe2048 ffdhe3072)] ), 'DH-2048 DH-3072 [3]', '... a server that negotiates the group: every group it accepts' );
is( $find->( [ @rsa, 'DHE-RSA-AES256-GCM-SHA384' ], curves => ['secp384r1'], dh => 3072 ), 'secp384r1 DH-3072 [4]', 'curves and Diffie-Hellman are searched one after the other' );
is( $find->( ['AES256-GCM-SHA384'] ), ' [0]', 'RSA key transport only: nothing to search for' );

$LEGACY = '';
is( $find->( \@rsa, curves => ['X25519'] ), ' (old) [0]', 'an OpenSSL that cannot list its groups: nothing is searched, and the result says so' );
$LEGACY = 'secp256r1:secp384r1:secp521r1:brainpoolP384r1:x25519:x448';
$budget = 1;
is( $find->( \@rsa, curves => [qw(X25519 secp256r1)] ), 'secp256r1 (budget) [1]', 'the time of the request is used up: the list is marked' );
$budget = 1e9;
is( $find->( \@rsa, fail => 'failed' ), ' (failed) [1]', 'connections fail: marked as well' );

#--- 3. the scan ---------------------------------------------------------------------------------
{
    no warnings qw(redefine once);
    my @answers = ( [ 'ECDHE-RSA-AES256-GCM-SHA384', 'X25519, 253 bits' ], [ 'DHE-RSA-AES256-GCM-SHA384', 'DH, 2048 bits' ],
                    [ 'ECDHE-RSA-AES128-GCM-SHA256', 'X25519, 253 bits' ], [ 'AES256-GCM-SHA384', undef ] );
    local *main::_tls_enum_ask = sub {
        my $a = shift @answers or return ( 'refused', {} );
        return ( 'ok', { tls_cipher => $a->[0], ( defined $a->[1] ? ( tls_group => $a->[1] ) : () ) } );
    };
    my ( $cs, $part, $kx ) = _tls_enum_ciphers_legacy( {}, '', '-tls1_2', 5 );
    is( scalar @$cs, 4, 'cipher scan: four suites' );
    is_deeply( $kx, [qw(X25519 DH-2048)], '... with the key exchanges the server chose, each once' );
    is( ref scalar( _tls_enum_ciphers_legacy( {}, '', '-tls1_2', 5 ) ), 'ARRAY', '... scalar context still gives the list of the suites' );

    local *main::_tls_enum_ask            = sub { return ( 'refused', {} ) };
    local *main::_tls_enum_ciphers_legacy = sub { return $_[2] eq '-tls1_2' ? ( ['ECDHE-RSA-AES256-GCM-SHA384'], '', ['X25519'] ) : ( [], '', [] ) };
    local *main::_tls_enum_kx_legacy      = sub { return ( [qw(X25519 secp384r1)], 'cert' ) };
    my ( $rows, $err ) = tls_enumerate( 'www.acme.com', 443, '', 0, 5, 0 );
    my ($r12) = grep { $_->{id} eq 'tls1_2' } @$rows;
    is_deeply( $r12->{kx}, [qw(X25519 secp384r1)], 'scan: the row of TLS 1.2 has what the cipher scan saw and what the search found, each once' );
    is( $r12->{kx_partial}, 'cert', '... and whether the list may be incomplete' );
    ok( !exists $_->{kx}, "... $_->{label}, $_->{status}: no key exchange" ) for grep { $_->{id} ne 'tls1_2' } @$rows;
}
is( _tls_enum_kx_text( { kx => [qw(X25519 secp384r1 DH-2048)] } ), 'Key exchange: X25519, secp384r1, DH with a prime of 2048 bits', 'page: the line of a version' );
is( _tls_enum_kx_text( { kx => [] } ), '', '... none for suites with RSA key transport only' );
is( _tls_enum_kx_text( {} ), '', '... none for TLS 1.3' );
like( _tls_enum_kx_text( { kx => ['X25519'], kx_partial => $_->[0] } ), $_->[1], "... $_->[0]: the reason is given" ) for
    [ 'budget', qr/\(the list may be incomplete: the request time budget was reached\)$/ ], [ 'failed', qr/connections to the server failed/ ],
    [ 'cert', qr/needs the curve of its certificate in every offer and may prefer it/ ], [ 'old', qr/it may accept more\. To search for them OpenSSL 3\.5 or later is needed\)$/ ];
{
    my ($page) = $src =~ /^(sub tls_enum_section\b.*?^\})/ms;
    my ($pdf)  = $src =~ /^(sub report_pdf\b.*?^\})/ms;
    like( $page, qr/my \$kt = _tls_enum_kx_text\(\$r\);/, 'page: the line comes from _tls_enum_kx_text' );
    like( $pdf, qr/_tls_enum_kx_text\(\$r\)/, 'PDF report: the same text' );
}

#--- 4. security notes ---------------------------------------------------------------------------
{
    my $rows = [ { id => 'tls1_2', label => 'TLS 1.2', status => 'accepted', ciphers => ['DHE-RSA-AES256-GCM-SHA384'], kx => [qw(X25519 DH-1024)] },
                 { id => 'tls1',   label => 'TLS 1.0', status => 'accepted', ciphers => ['DHE-RSA-AES256-SHA'], kx => [qw(DH-1024 DH-512)] },
                 { id => 'ssl3',   label => 'SSLv3',   status => 'refused',  ciphers => [], kx => ['DH-768'] } ];
    my %by = map { $_->{id} => $_ } _tls_issues( $rows, undef );
    is( $by{dhsmall}{sev}, 'warn', 'a prime of 1024 bits: a note, rated as a caution' );
    is_deeply( $by{dhsmall}{affected}, ['Diffie-Hellman prime of 1024 bits (TLS 1.2, TLS 1.0)'], '... with the versions it was seen in' );
    is( $by{dhweak}{sev}, 'weak', 'a prime of 512 bits: weak' );
    is_deeply( $by{dhweak}{affected}, ['Diffie-Hellman prime of 512 bits (TLS 1.0)'], '... a version the server refused does not count' );
    $rows->[0]{kx} = [qw(X25519 DH-2048 secp256r1)]; $rows->[1]{kx} = ['DH-3072'];
    %by = map { $_->{id} => $_ } _tls_issues( $rows, undef );
    ok( !$by{dhsmall} && !$by{dhweak}, 'a prime of 2048 bits and the curves: no note' );
    my @kx = grep { $_->{kind} eq 'kx' } _tls_issue_defs();
    ok( !( grep { ref $_->{test} ne 'CODE' || ref $_->{affected} ne 'CODE' || !@{ $_->{refs} } } @kx ), 'each of these notes has its test, its text and a reference' );
    for my $bits ( 512, 768, 1023, 1024, 1536, 2047, 2048, 4096 )
    {
        my @hit = map { $_->{id} } grep { $_->{test}->("DH-$bits") } @kx;
        is( "@hit", $bits < 1024 ? 'dhweak' : $bits < 2048 ? 'dhsmall' : '', "$bits bits: " . ( "@hit" || 'no note' ) );
    }
}
{
    my @r = server_report_rows( { tls_version => 'TLSv1.2', tls_cipher => 'DHE-RSA-AES256-GCM-SHA384', tls_group => 'DH, 1024 bits', served => 2 }, host => 'www.acme.com', port => 443 );
    my ($kx) = grep { $_->[0] eq 'Key exchange' } @r;
    is( $kx->[2], 'warn', 'server box: a prime of 1024 bits is marked' );
    for my $g ( 'DH, 2048 bits', 'X25519, 253 bits', 'X25519MLKEM768' )
    {
        @r = server_report_rows( { tls_version => 'TLSv1.2', tls_cipher => 'x', tls_group => $g, served => 2 }, host => 'www.acme.com', port => 443 );
        ($kx) = grep { $_->[0] eq 'Key exchange' } @r;
        is( $kx->[2], '', "... $g is not" );
    }
    @r = server_report_rows( { tls_version => 'TLSv1', tls_cipher => 'x', served => 2, hs_weak => 'it speaks no TLS version from 1.2 on' }, host => 'www.acme.com', port => 443 );
    my ($hs) = grep { $_->[0] eq 'Handshake' } @r;
    is( $hs->[1], 'completed only with weak parameters accepted (OpenSSL security level 0); with the default settings it failed: it speaks no TLS version from 1.2 on',
        'server box: a handshake that needed weak parameters is named as such' );
    is( $hs->[2], 'warn', '... and marked' );
    is( "$r[2][0], $r[3][0]", 'Handshake, TLS protocol', '... in front of the values of the handshake' );
    @r = server_report_rows( { tls_version => 'TLSv1.2', served => 2, hs_failed => 'OpenSSL reports "bad dh value"' }, host => 'www.acme.com', port => 443 );
    ($hs) = grep { $_->[0] eq 'Handshake' } @r;
    like( $hs->[1], qr/^not completed: OpenSSL reports "bad dh value"\. The certificates arrived before it failed and are assessed; cipher, key exchange and signature of the handshake are not known$/,
          'server box: a handshake that was not completed' );
    @r = server_report_rows( { tls_version => 'TLSv1.3', tls_cipher => 'x', served => 2 }, host => 'www.acme.com', port => 443 );
    ok( !( grep { $_->[0] eq 'Handshake' } @r ), '... no such row after a normal handshake' );
}

#--- 5. the rules for the key exchange -----------------------------------------------------------
my $steps = sub { my ( $a, $v ) = @_; return join ' ', map { $rate->( $a, 'kx12', $v, $_ ) } 2027, 2028, 2029, 2030, 2031, 2032, 2033 };
# TR-02102-2: tables 5 and 6 (curves, until 2031 as TLS 1.2 itself), 3.3.1.1 and table 13 (DHE until 2029, 3000 bits)
is( $steps->( 'bsi', $_ ), 'ok ok ok ok ok bad bad', "BSI, $_: as long as TLS 1.2" ) for qw(secp384r1 secp521r1 brainpoolP384r1 brainpoolP512r1);
is( $steps->( 'bsi', $_ ), 'warn warn warn warn warn bad bad', "BSI, $_: with the advice to replace 256-bit curves" ) for qw(secp256r1 brainpoolP256r1);
is( $steps->( 'bsi', $_ ), 'ok ok ok bad bad bad bad', "BSI, $_: DHE until the end of 2029" ) for qw(DH-3072 DH-4096 DH-3000);
is( $steps->( 'bsi', $_ ), 'bad bad bad bad bad bad bad', "BSI, $_: below 3000 bits" ) for qw(DH-2999 DH-2048 DH-1024);
is( $steps->( 'bsi', $_ ), 'bad bad bad bad bad bad bad', "BSI, $_: below 250 bits" ) for qw(secp224r1 secp192r1 sect233k1 brainpoolP224r1);
is( $rate->( 'bsi', 'kx12', $_ ), 'none', "BSI, $_: not in the tables" ) for qw(X25519 X448 secp256k1);
# NIST: SP 800-52r2 3.3.1 with the dates of the catalog
is( $steps->( 'nist', $_ ), 'warn bad bad bad bad bad bad', "NIST, $_: disallowed after 2027" ) for qw(secp256r1 secp224r1 sect233k1 sect283r1);
is( $steps->( 'nist', $_ ), 'ok ok warn warn warn warn bad', "NIST, $_: acceptable through 2028, disallowed from 2033" ) for qw(secp384r1 secp521r1);
is( $steps->( 'nist', $_ ), 'warn warn warn warn warn warn bad', "NIST, $_: deprecated, disallowed after 2032" ) for qw(sect409k1 sect571r1);
is( $steps->( 'nist', $_ ), 'warn warn warn warn warn warn bad', "NIST, $_: the size is approved, the group is not checked" ) for qw(DH-2048 DH-3072 DH-8192);
like( $text->( 'nist', 'kx12', 'DH-2048' ), qr/only the groups of RFC 7919 and RFC 3526, which prime the server uses is not checked here/, '... and the text says so' );
is( $steps->( 'nist', $_ ), 'bad bad bad bad bad bad bad', "NIST, $_: disallowed" ) for qw(DH-2047 DH-1024 secp192r1 sect163k1 X25519 X448);
is( $rate->( 'nist', 'kx12', 'brainpoolP384r1' ), 'none', 'NIST, brainpoolP384r1: not listed' );
# CNSA 1.0 (RFC 9151): P-384, or DH from 3072 bits; only until CNSA 2.0 is required
is( $steps->( 'cnsa', $_ ), 'warn warn warn warn warn bad bad', "CNSA, $_: an interim step" ) for qw(secp384r1 secp521r1 DH-3072 DH-4096);
is( $steps->( 'cnsa', $_ ), 'bad bad bad bad bad bad bad', "CNSA, $_: fails" ) for qw(secp256r1 X25519 DH-2048 brainpoolP384r1);
is( $rate->( 'ncsc', 'kx12', 'secp256r1' ), 'ok', 'NCSC, secp256r1: in the recommended profiles' );
is( $rate->( 'ncsc', 'kx12', $_ ), 'none', "NCSC, $_: not in the profiles" ) for qw(X25519 secp384r1 DH-2048);

{
    my %f = ( protos => ['TLSv1.2'], suites => ['ECDHE-RSA-AES256-GCM-SHA384'], kx12 => [qw(secp384r1 DH-2048)], keys => ['RSA-3072'], csigs => ['RSA-PKCS1-SHA-256'],
              hsig => 'rsa_pss_rsae_sha256', year => 2027 );
    my %r = map { $_->{agency}{id} => $_ } gov_rating( \%f );
    my ($row) = grep { $_->[0] eq 'Key exchange (TLS 1.2 and older)' } @{ $r{bsi}{rows} };
    ok( $row, 'rating: a row for the key exchange of TLS 1.2 and older' );
    is_deeply( [ map { "$_->[0] @{ $_->[1] }" } @{ $row->[1] } ], [ 'bad DH-2048', 'ok secp384r1' ], '... the worst value first' );
    is( $r{bsi}{level}, 'bad', '... and it counts for the result of the agency' );
    my @labels = map { $_->[0] } @{ $r{bsi}{rows} };
    is_deeply( \@labels, [ 'Protocol versions', 'Key exchange (TLS 1.2 and older)', 'Cipher suites', 'Keys of the certificates', 'Signatures of the certificates', 'Signature of the handshake' ],
               '... it stands behind the versions' );
    delete $f{kx12};
    %r = map { $_->{agency}{id} => $_ } gov_rating( \%f );
    ok( !( grep { $_->[0] =~ /TLS 1\.2 and older/ } @{ $r{bsi}{rows} } ), '... no row when the server has no such key exchange' );
}
{
    my ($run) = $src =~ /^(sub _gov_run\b.*?^\})/ms;
    no warnings qw(redefine once);
    local *main::_gov_cert_facts  = sub { return ( ['RSA-3072'], ['RSA-PKCS1-SHA-256'], {} ) };
    local *main::_tls_enum_groups = sub { return ( ['X25519'], '' ) };
    our %FACTS;
    local *main::gov_rating = sub { %FACTS = %{ $_[0] }; return };
    eval "$run; 1" or die $@;                              ## no critic
    my $rows = [ { id => 'tls1_3', label => 'TLS 1.3', status => 'accepted', ciphers => ['TLS_AES_256_GCM_SHA384'] },
                 { id => 'tls1_2', label => 'TLS 1.2', status => 'accepted', ciphers => ['x'], kx => [qw(X25519 DH-2048)], kx_partial => '' },
                 { id => 'tls1',   label => 'TLS 1.0', status => 'accepted', ciphers => ['x'], kx => [qw(DH-1024)], kx_partial => '' },
                 { id => 'ssl3',   label => 'SSLv3',   status => 'refused',  ciphers => [] } ];
    my ( undef, $remark ) = _gov_run( $rows, [], {} );
    is_deeply( $FACTS{kx12}, [qw(X25519 DH-2048 DH-1024)], 'rating: the facts have the key exchanges of every accepted version up to TLS 1.2' );
    is( $remark, '', '... no remark when the lists are complete' );
    $rows->[1]{kx_partial} = 'cert';
    ( undef, $remark ) = _gov_run( $rows, [], {} );
    is( $remark, 'the list of the key exchanges of TLS 1.2 and older may be incomplete', '... a remark when one may be incomplete' );
}

#--- 6. the other rules --------------------------------------------------------------------------
# TR-02102-1, 5.3.4: ML-DSA only together with a classical signature; SLH-DSA may stand alone
for my $k ( [ 'key', 'ML-DSA-65' ], [ 'key', 'ML-DSA-87' ], [ 'csig', 'ML-DSA-65' ], [ 'csig', 'ML-DSA-87' ], [ 'hsig', 'mldsa65' ], [ 'hsig', 'mldsa87' ] )
{
    is( $rate->( 'bsi', @$k ), 'none', "BSI, $k->[0] $k->[1]: not listed alone" );
    like( $text->( 'bsi', @$k ), qr/recommends ML-DSA only together with a classical signature/, '... with the reason' );
}
is( $rate->( 'cnsa', 'key', 'ML-DSA-87' ), 'pq', 'CNSA 2.0: ML-DSA-87 alone is what it requires' );
# TR-02102-1, 2.4.3 and table 2.7: ML-KEM-768 and -1024
like( $text->( 'bsi', 'group', 'MLKEM512' ), qr/recommends ML-KEM-768 and ML-KEM-1024 only/, 'BSI, ML-KEM-512: not a recommended parameter set' );
like( $text->( 'bsi', 'group', $_ ), qr/^the BSI recommends ML-KEM only as a hybrid$/, "BSI, $_: only as a hybrid" ) for qw(MLKEM768 MLKEM1024);
is( $rate->( 'bsi', 'group', $_ ), 'none', "... $_ is not listed alone" ) for qw(MLKEM512 MLKEM768 MLKEM1024);
# TR-02102-2, table 14: 250 bits for elliptic curves
is( $rate->( 'bsi', 'key', $_ ), 'bad', "BSI, key $_: below 250 bits" ) for 'EC-secp224r1', 'EC-secp192r1', 'EC-brainpoolP224r1', 'EC-brainpoolP160r1';
is( $rate->( 'bsi', 'key', 'EC-secp256r1' ), 'warn', 'BSI, key EC-secp256r1: listed, with the advice' );
is( $rate->( 'bsi', 'key', $_ ), 'ok', "BSI, key $_: listed" ) for 'EC-secp384r1', 'EC-secp521r1', 'EC-brainpoolP512r1';
# NIST catalog: P-224 as P-256, P-192 disallowed
is( join( ' ', map { $rate->( 'nist', 'key', 'EC-secp224r1', $_ ) } 2027, 2028 ), 'warn bad', 'NIST, key EC-secp224r1: deprecated, disallowed after 2027' );
is( $rate->( 'nist', 'key', 'EC-secp192r1' ), 'bad', 'NIST, key EC-secp192r1: disallowed' );
{
    my ($facts) = $src =~ /^(sub _gov_cert_facts\b.*?^\})/ms;
    like( $facts, qr/'NIST P-192' => 'secp192r1', 'NIST P-224' => 'secp224r1'/, '... and the key of a certificate is named that way' );
}
# NIST catalog: HMAC-SHA-1 is disallowed after 2030; SP 800-52r2 appendix C lists these suites
for my $s (qw(PSK-AES128-CBC-SHA PSK-AES256-CBC-SHA DHE-PSK-AES128-CBC-SHA DHE-PSK-AES256-CBC-SHA ECDHE-PSK-AES128-CBC-SHA ECDHE-PSK-AES256-CBC-SHA))
{
    is( join( ' ', map { $rate->( 'nist', 'suite', $s, $_ ) } 2030, 2031 ), 'warn bad', "NIST, $s: HMAC-SHA-1 ends with 2030" );
}
is( join( ' ', map { $rate->( 'nist', 'suite', $_, 2031 ) } qw(PSK-AES128-CBC-SHA256 DHE-PSK-AES256-CBC-SHA384 ECDHE-PSK-AES128-CBC-SHA256 PSK-AES128-GCM-SHA256 DHE-PSK-AES128-CCM) ),
    'warn warn warn warn warn', '... the suites with SHA-2 or an AEAD cipher stay' );

done_testing();
