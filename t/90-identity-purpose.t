#
# t/90-identity-purpose.t - two decode_cer building blocks:
#   * identity matching - _ip_eq (IPv4/IPv6 equality across spellings),
#     _looks_like_ip, host_matches / identity_match (hostname vs SAN/CN,
#     wildcards);
#   * _purpose_verdict - EKU purpose suitability for a target purpose
#     (serverAuth): the leaf's EKU/KeyUsage and chain-nested EKU constraints
#     decide suitable / not, with a human-readable detail. No EKU is
#     unrestricted, anyExtendedKeyUsage is suitable, and an absent KeyUsage
#     imposes no limit.
#
use strict;
use warnings;
use Test::More;
use FindBin;
require "$FindBin::Bin/testlib.pl";

# esc() is used by _purpose_verdict; stub it to identity for these unit tests.
sub esc { my $s = shift; defined $s ? $s : '' }

load_decls( limit_decls() );
load_decls(
    'sub _ip_eq', 'sub _looks_like_ip', 'sub host_matches',
    'sub identity_match', 'sub _purpose_verdict', 'sub _chain_surviving_eku',
    'sub _idna_to_ascii', 'sub _punycode_encode',
    'sub _puny_digit', 'sub _puny_adapt',
    'sub _combined_verdict_model',
    'sub _combined_verdict_html', 'sub _combine_revocation',
    '%PURPOSE_OID', '%PURPOSE_KU', '%KU_BIT',
);

# The verdict model/renderer call _fp() (fingerprint) and esc() (HTML escape);
# stub them so the verdict logic can be exercised without the full app.
our %REQ_LEAF_VERDICTS;                  # the stash the verdict model reads
# what trust_section does: build the model, then render it
sub box { _combined_verdict_html( _combined_verdict_model(@_) ) }
{
  no warnings 'redefine';
  *main::_fp  = sub { $_[0] };          # identity: the "DER" is its own key
  *main::esc  = sub { my $s = shift; $s =~ s/&/&amp;/g; $s };
}

# --- _ip_eq ----------------------------------------------------------------
ok(  _ip_eq('127.0.0.1','127.0.0.1'),            'IPv4 equal' );
ok(  _ip_eq('::1','0:0:0:0:0:0:0:1'),            'IPv6 different spellings equal' );
ok( !_ip_eq('192.0.2.1','192.0.2.2'),            'IPv4 different not equal' );
ok( !_ip_eq('127.0.0.1','::1'),                  'IPv4 vs IPv6 not equal' );

# --- identity_match: DNS ---------------------------------------------------
is_deeply([identity_match('www.example.com',['www.example.com'],[],undef,0)],
          [1,'san-dns'], 'DNS exact via SAN');
is_deeply([identity_match('a.example.com',['*.example.com'],[],undef,0)],
          [1,'san-dns'], 'single-label wildcard matches one label');
is((identity_match('a.b.example.com',['*.example.com'],[],undef,0))[0],
          0, 'wildcard does NOT match two labels');
is((identity_match('example.com',['*.example.com'],[],undef,0))[0],
          0, 'wildcard does NOT match the bare domain');

# --- identity_match: IP ----------------------------------------------------
is_deeply([identity_match('192.0.2.10',[],['192.0.2.10'],undef,0)],
          [1,'san-ip'], 'IPv4 via IP SAN');
is_deeply([identity_match('::1',[],['0:0:0:0:0:0:0:1'],undef,0)],
          [1,'san-ip'], 'IPv6 via IP SAN (normalised)');
is((identity_match('192.0.2.10',['192.0.2.10'],[],undef,0))[0],
          0, 'IP reference never matches a DNS SAN');
is((identity_match('192.0.2.10',[],['192.0.2.11'],undef,0))[0],
          0, 'IP reference does not match a different IP SAN');

# --- identity_match: CN fallback + strict ----------------------------------
is_deeply([identity_match('legacy.example.com',[],[],'legacy.example.com',0)],
          [0,'cn-ref'], 'CN is never a positive match (browser behaviour); reported as a reference only');
is((identity_match('legacy.example.com',[],[],'legacy.example.com',1))[0],
          0, 'strict mode disables the CN fallback');
is((identity_match('other.example.net',['www.example.com'],[],'cn.example.com',0))[0],
          0, 'no match reported when nothing matches');

# --- _purpose_verdict ------------------------------------------------------
my $SA = '1.3.6.1.5.5.7.3.1';   # serverAuth
my $CA = '1.3.6.1.5.5.7.3.2';   # clientAuth
{
  my ($ok,$d) = _purpose_verdict({$SA=>1},{$SA=>1},{digitalsignature=>1},'serverAuth');
  ok($ok, 'serverAuth: asserted, survives, KU ok -> suitable');
  like($d, qr/suitable for serverAuth/, '  detail says suitable');
}
{
  my ($ok,$d) = _purpose_verdict({$CA=>1},{$CA=>1},{digitalsignature=>1},'serverAuth');
  ok(!$ok, 'serverAuth: leaf asserts only clientAuth -> not suitable');
  like($d, qr/does not assert serverAuth/, '  detail names the missing EKU');
}
{
  my ($ok,$d) = _purpose_verdict({$SA=>1},{$CA=>1},{digitalsignature=>1},'serverAuth');
  ok(!$ok, 'serverAuth dropped by chain nesting -> not suitable');
  like($d, qr/excluded by an intermediate/, '  detail names nesting');
}
{
  my ($ok,$d) = _purpose_verdict({$SA=>1},{$SA=>1},{crlsign=>1},'serverAuth');
  ok(!$ok, 'serverAuth: KU has only cRLSign -> not suitable');
  like($d, qr/KeyUsage asserts none/, '  detail names the KU mismatch');
}
{
  my ($ok,$d) = _purpose_verdict(undef,{},{digitalsignature=>1},'serverAuth');
  ok($ok, 'no EKU extension -> unrestricted, suitable');
  like($d, qr/no EKU extension/, '  detail notes absent EKU');
}
{
  my ($ok,$d) = _purpose_verdict({'2.5.29.37.0'=>1},{},{digitalsignature=>1},'serverAuth');
  ok($ok, 'anyExtendedKeyUsage -> suitable');
  like($d, qr/anyExtendedKeyUsage/, '  detail notes anyEKU');
}
{
  my ($ok) = _purpose_verdict({$SA=>1},{$SA=>1},undef,'serverAuth');
  ok($ok, 'no KeyUsage extension -> KU imposes no limit, suitable');
}

# --- _chain_surviving_eku (A1: the purpose verdict is now chain-aware) ------
# Stub _cert_eku_set so the nesting walk can be unit-tested without building real
# certificates: each "DER" here is just a token mapped to an EKU set.
my %EKU_OF = (
  leaf_sa_ca => { $SA => 1, $CA => 1 },        # leaf asserts serverAuth + clientAuth
  int_sa     => { $SA => 1 },                  # intermediate allows only serverAuth
  int_any    => { '2.5.29.37.0' => 1 },        # intermediate asserts anyEKU
  int_noeku  => undef,                         # intermediate with no EKU extension
);
no warnings 'redefine';
*_cert_eku_set = sub { $EKU_OF{ $_[0] } };
use warnings 'redefine';
{
  my $sv = _chain_surviving_eku([ 'leaf_sa_ca', 'int_sa' ]);
  ok( $sv->{$SA} && !$sv->{$CA}, 'surviving set: serverAuth-only intermediate drops clientAuth' );
  my ($no, $ndetail) = _purpose_verdict( $EKU_OF{leaf_sa_ca}, $sv, {digitalsignature=>1}, 'clientAuth' );
  ok( !$no,  'end-to-end: clientAuth NOT suitable once an intermediate excludes it' );
  like( $ndetail, qr/excluded by an intermediate/, '  detail names the nesting exclusion' );
  my ($yes) = _purpose_verdict( $EKU_OF{leaf_sa_ca}, $sv, {digitalsignature=>1}, 'serverAuth' );
  ok( $yes,  'end-to-end: serverAuth still suitable (survives the chain)' );
}
{
  my $sv = _chain_surviving_eku([ 'leaf_sa_ca', 'int_any' ]);
  ok( $sv->{$SA} && $sv->{$CA}, 'anyEKU intermediate drops nothing' );
  my $sv2 = _chain_surviving_eku([ 'leaf_sa_ca', 'int_noeku' ]);
  ok( $sv2->{$SA} && $sv2->{$CA}, 'no-EKU intermediate drops nothing' );
}
{
  is( _chain_surviving_eku([ 'int_noeku' ]), undef, 'leaf with no EKU -> undef (no restriction)' );
  is( _chain_surviving_eku([ 'int_any' ]),   undef, 'leaf asserting anyEKU -> undef' );
}

# --- C2: IDNA / punycode (U-label host matches A-label dNSName SAN) ---------
# Reference vectors from RFC 3492 / common IDN tables.
is( _punycode_encode("b\x{fc}cher"),  'bcher-kva', 'punycode: bucher' );
is( _punycode_encode("m\x{fc}nchen"), 'mnchen-3ya', 'punycode: munchen' );
is( _punycode_encode("\x{e9}"),       '9ca',       'punycode: e-acute' );
is( _punycode_encode("\x{4f8b}\x{3048}"), 'r8jz45g', 'punycode: Japanese label' );

is( _idna_to_ascii("m\x{fc}nchen.example.de"), 'xn--mnchen-3ya.example.de',
    'IDNA: only the non-ASCII label is punycoded' );
is( _idna_to_ascii('plain.example.com'), 'plain.example.com',
    'IDNA: pure-ASCII host left untouched' );
is( _idna_to_ascii("*.m\x{fc}nchen.de"), '*.xn--mnchen-3ya.de',
    'IDNA: wildcard label survives conversion' );

# End-to-end: a Unicode host matches the A-label dNSName the cert actually carries.
is_deeply(
  [ identity_match("m\x{fc}nchen.example.de", ['xn--mnchen-3ya.example.de'], [], undef, 0) ],
  [ 1, 'san-dns' ], 'U-label host matches A-label SAN' );
is_deeply(
  [ identity_match("www.m\x{fc}nchen.de", ['*.xn--mnchen-3ya.de'], [], undef, 0) ],
  [ 1, 'san-dns' ], 'U-label host matches A-label wildcard SAN' );
is( (identity_match("m\x{fc}nchen.example.de", ['xn--other-xyz.example.de'], [], undef, 0))[0],
    0, 'U-label host does not match an unrelated A-label SAN' );
# UTF-8 octet input (as a CGI param arrives, undecoded) must convert too.
{
  my $octets = "m\x{fc}nchen.example.de"; utf8::encode($octets);
  is_deeply(
    [ identity_match($octets, ['xn--mnchen-3ya.example.de'], [], undef, 0) ],
    [ 1, 'san-dns' ], 'UTF-8 octet host is decoded then matched' );
}

# --- C4: combined validation verdict box -----------------------------------
{
  # All green: trusted chain + every leaf check passing -> VALID.
  local %REQ_LEAF_VERDICTS = ( 'leafA' => {
      identity => 'pass', purpose => 'pass', revocation => 'good',
      ct => 'compliant', validity => 'valid' } );
  my $html = box( 'leafA', [ { verdict => 'TRUSTED' } ], '' );
  like( $html,   qr/Overall assessment/,        'combined: box is rendered' );
  like( $html,   qr/all checks passed/,         'combined: all-pass verdict' );
  like( $html,   qr/st-success[^>]*cv-verdict/, 'combined: success class on verdict' );
  unlike( $html, qr/st-failed/,                 'combined: nothing failing' );
}
{
  # A revoked leaf forces NOT VALID regardless of the rest.
  local %REQ_LEAF_VERDICTS = ( 'leafB' => {
      identity => 'pass', revocation => 'revoked', validity => 'valid' } );
  my $html = box( 'leafB', [ { verdict => 'TRUSTED' } ], '' );
  like( $html, qr/NOT VALID/,  'combined: revoked -> NOT VALID' );
  like( $html, qr/REVOKED/,    'combined: names the revocation' );
}
{
  # CT below policy is advisory only -> caution, not failure.
  local %REQ_LEAF_VERDICTS = ( 'leafC' => {
      ct => 'noncompliant', validity => 'valid' } );
  my $html = box( 'leafC', [ { verdict => 'TRUSTED' } ], '' );
  like( $html,   qr/VALID WITH CAUTIONS/, 'combined: CT shortfall -> caution' );
  unlike( $html, qr/NOT VALID/,           'combined: CT shortfall is not a failure' );
}
{
  # Chain-wide validity failure dominates the trust dimension.
  local %REQ_LEAF_VERDICTS = ( 'leafD' => { validity => 'valid' } );
  my $html = box( 'leafD', [ { verdict => 'TRUSTED' } ], 'expired' );
  like( $html, qr/NOT VALID/,    'combined: expired chain -> NOT VALID' );
  like( $html, qr/chain expired/, 'combined: names the chain validity failure' );
}
{
  # A dimension that was not evaluated must not appear among the chips.
  local %REQ_LEAF_VERDICTS = ( 'leafE' => { validity => 'valid' } );
  my $html = box( 'leafE', [ { verdict => 'UNTRUSTED' } ], '' );
  unlike( $html, qr/Identity:/, 'combined: unchecked identity is omitted' );
  unlike( $html, qr/Purpose:/,  'combined: unchecked purpose is omitted' );
  like(   $html, qr/Trust:/,    'combined: trust is always shown' );
}

# --- C4 model (the shape report_pdf consumes) ------------------------------
{
  local %REQ_LEAF_VERDICTS = ( 'leafM' => {
      identity => 'pass', purpose => 'pass', revocation => 'good',
      ct => 'compliant', validity => 'valid' } );
  my $m = _combined_verdict_model( 'leafM', [ { verdict => 'TRUSTED' } ], '' );
  is( $m->{worst}, 2,                        'model: all-pass worst score is 2 (ok)' );
  is( $m->{label}, 'VALID - all checks passed', 'model: plaintext label (no HTML entities)' );
  is( scalar @{ $m->{dims} }, 6,             'model: six dimensions evaluated' );
  is( $m->{dims}[0][0], 'Trust',             'model: trust is the first dimension' );
  ok( ( grep { $_->[0] eq 'Revocation' && $_->[2] eq 'not revoked' && $_->[1] == 2 }
        @{ $m->{dims} } ), 'model: revocation dim carries score + plaintext detail' );
}
{
  # Worst score drives the verdict; a revoked leaf is score 0 / NOT VALID.
  local %REQ_LEAF_VERDICTS = ( 'leafN' => { revocation => 'revoked', validity => 'valid' } );
  my $m = _combined_verdict_model( 'leafN', [ { verdict => 'TRUSTED' } ], '' );
  is( $m->{worst}, 0,          'model: revoked -> worst 0' );
  is( $m->{label}, 'NOT VALID', 'model: revoked -> NOT VALID label' );
}
{
  # No dimensions at all (no leaf verdicts, no results, no validity) still yields
  # the always-present Trust dim, so the model is defined; a truly empty result
  # set gives Trust = "no trusted path" (caution).
  local %REQ_LEAF_VERDICTS = ();
  my $m = _combined_verdict_model( 'leafO', [], '' );
  ok( defined $m,            'model: defined even with only the trust dimension' );
  is( $m->{dims}[0][0], 'Trust', 'model: trust dimension present' );
  is( $m->{worst}, 1,        'model: empty result set -> caution' );
}

# --- _combine_revocation (fold CRL + OCSP; not-published vs could-not-check) -
# A good from EITHER source clears it; revoked from either is authoritative.
is( _combine_revocation( crl => 'unknown', crl_dp => 0, ocsp => 'good', ocsp_ep => 1 ),
    'good', 'revocation: OCSP good wins over absent CRL (the Sectigo case)' );
is( _combine_revocation( crl => 'good', crl_dp => 1, ocsp => 'none', ocsp_ep => 0 ),
    'good', 'revocation: CRL good is enough' );
is( _combine_revocation( crl => 'good', crl_dp => 1, ocsp => 'revoked', ocsp_ep => 1 ),
    'revoked', 'revocation: a revoked from either source is authoritative' );
is( _combine_revocation( crl => 'unknown', crl_dp => 0, ocsp => 'none', ocsp_ep => 0 ),
    'not_published', 'revocation: no CRL DP and no OCSP endpoint -> not published' );
is( _combine_revocation( crl => 'unknown', crl_dp => 1, ocsp => undef, ocsp_ep => 0 ),
    'unchecked', 'revocation: CRL DP present but no answer -> could not be determined' );
is( _combine_revocation( crl => undef, crl_dp => 0, ocsp => 'unknown', ocsp_ep => 1 ),
    'unchecked', 'revocation: OCSP endpoint present but no answer -> could not be determined' );
is( _combine_revocation( crl => 'unknown', crl_dp => 0, ocsp => 'none', ocsp_ep => 0,
                         muststaple => 1 ),
    'unchecked', 'revocation: no endpoint but must-staple -> caution, not "not published"' );
# A handshake staple is unauthenticated: it can lower the verdict, never raise it.
is( _combine_revocation( crl => undef, crl_dp => 0, ocsp => undef, ocsp_ep => 0, staple => 'good' ),
    'not_published', 'revocation: a stapled GOOD is ignored (no endpoint -> not published)' );
is( _combine_revocation( crl => undef, crl_dp => 0, ocsp => undef, ocsp_ep => 1, staple => 'good' ),
    'unchecked', 'revocation: a stapled GOOD does not answer for an unqueried OCSP endpoint' );
is( _combine_revocation( crl => 'good', crl_dp => 1, staple => 'revoked' ),
    'revoked', 'revocation: a bound stapled REVOKED lowers the verdict' );

# --- the model renders the folded states correctly -------------------------
{
  # The Sectigo case end to end: OCSP good folded in -> VALID, no caution.
  local %REQ_LEAF_VERDICTS = ( 'leafS' => {
      revocation => 'good', ct => 'compliant', validity => 'valid' } );
  my $m = _combined_verdict_model( 'leafS', [ { verdict => 'TRUSTED' } ], '' );
  is( $m->{worst}, 2,                        'model: good revocation -> VALID (no caution)' );
  is( $m->{label}, 'VALID - all checks passed', 'model: all green stays "all checks passed"' );
}
{
  # No endpoint published: informational, not a caution -> VALID (but not the
  # stronger "all checks passed", because a check was not applicable).
  local %REQ_LEAF_VERDICTS = ( 'leafP' => {
      revocation => 'not_published', ct => 'compliant', validity => 'valid' } );
  my $m = _combined_verdict_model( 'leafP', [ { verdict => 'TRUSTED' } ], '' );
  is( $m->{worst}, 2,     'model: not_published does not drag the verdict to caution' );
  is( $m->{label}, 'VALID', 'model: an n/a check softens the label to plain VALID' );
  my ($rev) = grep { $_->[0] eq 'Revocation' } @{ $m->{dims} };
  is( $rev->[2], 'no revocation endpoint published', 'model: not_published wording' );
  ok( $rev->[3], 'model: not_published carries the info flag' );
}
{
  # Could-not-determine is a real caution.
  local %REQ_LEAF_VERDICTS = ( 'leafU' => {
      revocation => 'unchecked', validity => 'valid' } );
  my $m = _combined_verdict_model( 'leafU', [ { verdict => 'TRUSTED' } ], '' );
  is( $m->{worst}, 1,                 'model: unchecked -> caution' );
  is( $m->{label}, 'VALID WITH CAUTIONS', 'model: unchecked -> VALID WITH CAUTIONS' );
}

# --- trust dimension: active distrust is a failure, not an "unknown root" ----
{
  local %REQ_LEAF_VERDICTS = ( L => { validity => 'valid' } );
  my $m = _combined_verdict_model( 'L', [ { verdict => 'DISTRUSTED' }, { verdict => 'UNTRUSTED' } ], '' );
  is( $m->{worst}, 0,           'trust: distrusted by every store that knows the root -> NOT VALID' );
  is( $m->{label}, 'NOT VALID', 'trust: distrusted -> NOT VALID label' );
  like( $m->{dims}[0][2], qr/DISTRUSTED/, 'trust: says distrusted, not "unknown root"' );
  # the machine state wins over a store-specific verdict label
  $m = _combined_verdict_model( 'L', [ { verdict => 'Chrome SCTNotAfter', vstate => 'distrusted' } ], '' );
  is( $m->{worst}, 0, 'trust: vstate=distrusted is honoured whatever the label text' );
  $m = _combined_verdict_model( 'L', [ { verdict => 'TRUSTED' }, { verdict => 'DISTRUSTED' } ], '' );
  is( $m->{worst}, 1, 'trust: trusted by one store, distrusted by another -> caution' );
  $m = _combined_verdict_model( 'L', [ { verdict => 'UNTRUSTED' } ], '' );
  is( $m->{worst}, 1, 'trust: reaches no anchor anywhere (internal CA) -> caution' );
  like( $m->{dims}[0][2], qr{internal/unknown root}, 'trust: internal/unknown root wording kept for that case' );
}

# --- standard length limits (RFC 1035 / X.520 / RFC 5321) --------------------
is( _dns_name_problem('www.example.com'),  '', 'dns: ordinary name ok' );
is( _dns_name_problem('www.example.com.'), '', 'dns: trailing root dot ok' );
is( _dns_name_problem( ( 'a' x 63 ) . '.example' ), '', 'dns: 63-character label ok' );
like( _dns_name_problem( ( 'a' x 64 ) . '.example' ), qr/label longer than 63/, 'dns: 64-character label rejected' );
is( _dns_name_problem( join( '.', ( 'a' x 61 ) x 4 ) . '.abcde' ), '', 'dns: 253-character name ok' );
like( _dns_name_problem( join( '.', ( 'a' x 61 ) x 4 ) . '.abcdef' ), qr/name longer than 253/,
      'dns: 254-character name rejected' );
like( _dns_name_problem('a..b'), qr/empty label/, 'dns: empty label rejected' );
like( _dns_name_problem(''),     qr/empty name/,  'dns: empty name rejected' );
ok(  _mail_addr_len_ok('user@example.com'),                 'mail: ordinary address ok' );
ok(  _mail_addr_len_ok( ( 'l' x 64 ) . '@example.com' ),    'mail: 64-character local part ok' );
ok( !_mail_addr_len_ok( ( 'l' x 65 ) . '@example.com' ),    'mail: 65-character local part rejected' );
ok( !_mail_addr_len_ok( 'u@' . ( 'd' x 64 ) . '.example' ), 'mail: over-long domain label rejected' );
ok( !_mail_addr_len_ok( ( 'l' x 60 ) . '@' . join( '.', ( 'd' x 60 ) x 4 ) ), 'mail: address over 254 rejected' );

# identity matching refuses names outside the DNS limits - and does so cheaply
{
  is_deeply( [ identity_match( ( 'a' x 64 ) . '.example', ['x.example'], [], undef, 0 ) ],
             [ 0, 'invalid' ], 'identity: label > 63 is an invalid name, not a mismatch' );
  is_deeply( [ identity_match( join( '.', ( 'a' x 50 ) x 6 ), ['x.example'], [], undef, 0 ) ],
             [ 0, 'invalid' ], 'identity: name > 253 is invalid' );
  # a 60-character U-label encodes to more than 63 ASCII characters
  my $u = join( '', map { chr( 0x4E00 + $_ ) } 1 .. 60 ) . '.example';
  is( _idna_to_ascii($u), undef, 'idna: U-label whose A-label exceeds 63 -> undef' );
  is_deeply( [ identity_match( $u, ['x.example'], [], undef, 0 ) ], [ 0, 'invalid' ],
             'identity: such an IDN name is invalid' );
  # the former quadratic case: a huge label must be rejected without encoding it
  my $huge = join( '', map { chr( 0x4E00 + ( $_ % 20000 ) ) } 1 .. 200_000 ) . '.example';
  utf8::encode($huge);
  my $t0 = time;
  my @r = identity_match( $huge, ['x.example'], [], undef, 0 );
  is_deeply( \@r, [ 0, 'invalid' ], 'identity: 600 KB host name rejected' );
  cmp_ok( time - $t0, '<=', 2, '... without running the punycode encoder on it' );
  # CN fallback only for a CN within the X.520 bound
  my $longcn = ( 'c' x 60 ) . '.example';                    # 68 characters
  is( ( identity_match( $longcn, [], [], $longcn, 0 ) )[1], 'none',
      'identity: a CN over 64 characters is not used for the legacy fallback' );
  is( ( identity_match( 'host.example', [], [], 'host.example', 0 ) )[1], 'cn-ref',
      'identity: an in-bounds CN is reported as a reference (cn-ref), not a match' );
  is( ( identity_match( 'host.example', [], [], 'host.example', 0 ) )[0], 0,
      'identity: a CN-only would-be match is NOT a match' );
}

done_testing();
