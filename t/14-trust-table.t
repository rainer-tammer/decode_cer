#
# t/14-trust-table.t - trust_section() renders a per-leaf table of TRUSTED /
# UNTRUSTED against every available store, honours the "Validate trust" flag,
# folds a global validity problem into every cell, and shows the browser-
# distrust note once. The crypto-bearing helpers are stubbed so the rendering
# logic can be exercised without CryptX.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( 'sub trust_section' );

# --- stubs for everything trust_section calls -------------------------------
no warnings 'redefine', 'once';
our $HAVE_PK = 1;
our $VALIDATE_TRUST = 1;
our ( $stub_validity, $stub_info ) = ( '', { msg => '', active => 0, stores => {} } );

*main::cert_is_ca   = sub { ( $_[0] // '' ) =~ /CA/ ? 1 : 0 };   # markers containing "CA" are CAs
*main::esc          = sub { my $s = shift; $s = '' unless defined $s; $s };
*main::row          = sub { "<tr><th>$_[0]</th><td>$_[1]</td></tr>\n" };
*main::chain_label  = sub { $_[0] };
*main::_fp          = sub { $_[0] };
# The combined "Overall assessment" box has its own coverage in t/90; stub it out
# here so this file stays focused on the per-store trust table.
*main::_combined_verdict_model = sub { undef };
*main::_issuer_present_but_unverified = sub { 0 };
*main::_combined_verdict_html  = sub { '' };
*main::_sct_timestamps = sub { () };
*main::trust_store_ders = sub { [ $_[0] ] };          # marker = the store path
*main::chain_validity   = sub { $stub_validity };
*main::chain_distrust_info = sub { $stub_info };
our $stub_mpnote = '';
*main::_multipurpose_eku_note = sub { $stub_mpnote };
# Dual-use-EKU note stubs. Default EKU set is empty, so the note stays off for
# every other test; block 12 overrides $stub_eku to exercise it. _ymd and
# $CLIENTAUTH_SUNSET are package-level in the tool (not grabbed by load_decls),
# so provide them here.
our $stub_eku = {};
*main::_cert_eku_set = sub { $stub_eku };
*main::_ymd = sub { my @t = gmtime( $_[0] // 0 );
                    sprintf '%04d-%02d-%02d', $t[5]+1900, $t[4]+1, $t[3]; };
our $CLIENTAUTH_SUNSET = '2027-03-15';
# Over-length validity check: return no cap so it adds no note (block 12's leaves
# carry dates, which the default @meta did not, so this branch now runs).
*main::validity_cap_for = sub { ( undef, undef ) };
*main::_validity_msg    = sub { '' };
*main::trust_stores = sub {
    ( { key=>'mozilla',   label=>'Mozilla (CCADB)',   path=>'m'  },
      { key=>'chrome',    label=>'Chrome Root Store', path=>'c'  },
      { key=>'microsoft', label=>'Microsoft (CCADB)', path=>'ms' } );
};
# reached for every store except Microsoft (marker 'ms')
*main::verify_trust_store = sub {
    my ( $leaf, $others, $ders ) = @_;
    my $reached = ( $ders->[0] eq 'ms' ) ? 0 : 1;
    return ( $reached, ['LEAF'] );
};

my @meta = ( { der=>'LEAF', cn=>'www.example.com',
               selfsigned=>0, subject=>'CN=www.example.com', issuer=>'CN=Issuing CA' } );

# --- 1. normal render: 3 store rows, right verdicts -------------------------
my $html = main::trust_section( \@meta );
like( $html, qr/Trust verification/,          'section header present' );
like( $html, qr/<th>Trust store<\/th><th>Result<\/th>/, 'table header row' );
like( $html, qr/Mozilla \(CCADB\).*?TRUSTED/s,   'Mozilla -> TRUSTED' );
like( $html, qr/Chrome Root Store.*?TRUSTED/s,   'Chrome -> TRUSTED' );
like( $html, qr/Microsoft \(CCADB\).*?UNTRUSTED/s, 'Microsoft -> UNTRUSTED' );
( my $table_part = $html ) =~ s{<ul class="rev-detail trust-legend">.*}{}s;  # drop the static legend
is( scalar( () = $table_part =~ /st-success/g ), 2, 'two TRUSTED cells styled success' );

# --- 1b. legend: self-contained wording, verdict terms colour-matched to the
#        table badges (st-success / rev-unknown / st-failed), CA-capability note
like( $html, qr{<ul class="rev-detail trust-legend">},
      'the legend renders as a bulleted list' );
like( $html, qr{<li><span class="st-success">TRUSTED</span> &mdash; a signature-verified},
      'TRUSTED: success colour + self-contained wording' );
like( $html, qr{<li><span class="rev-unknown">UNTRUSTED</span> &mdash; no path from this},
      'UNTRUSTED: warn colour + self-contained wording' );
like( $html, qr{<li><span class="st-failed">DISTRUSTED</span> &mdash; an anchor for this},
      'DISTRUSTED: danger colour + self-contained wording' );
like( $html, qr{<li><span class="st-failed">REJECTED</span> &mdash; a signature path},
      'REJECTED: danger colour + self-contained wording' );
like( $html, qr{CA capability \(<code>basicConstraints cA:TRUE</code> with <code>keyCertSign</code>\)},
      'closing note states CA capability precisely' );
unlike( $html, qr/CA key usage/, 'the looser "CA key usage" wording is gone' );
like( $html, qr/certificate-policy processing and CT-log enforcement are not performed/,
      'closing note keeps the policy / CT caveat' );

# --- 2. checkbox off -> no section ------------------------------------------
{
  local $VALIDATE_TRUST = 0;
  is( main::trust_section( \@meta ), '', 'Validate trust off -> section hidden' );
}

# --- 3. a global validity problem folds into every cell ---------------------
{
  local $stub_validity = 'expired';
  my $h = main::trust_section( \@meta );
  ( my $cells = $h ) =~ s{<ul class="rev-detail trust-legend">.*}{}s;   # drop the static legend
  unlike( $cells, qr/st-success|rev-unknown/, 'no trusted/untrusted cell styling when expired' );
  is( scalar( () = $h =~ /EXPIRED/g ), 3, 'all three cells show EXPIRED' );
  like( $h, qr/Chain validity: expired/, 'validity note shown once' );
}

# --- 4. browser-distrust note shown once ------------------------------------
{
  local $stub_info = { msg => 'USERTrust RSA ... distrusted in Chrome',
                       active => 0, stores => {} };
  my $h = main::trust_section( \@meta );
  like( $h, qr/Browser distrust: USERTrust RSA/, 'distrust note rendered' );
}

# --- 5. active SCTNotAfter distrust downgrades ONLY the Chrome cell ----------
{
  local $stub_info = { msg => 'SCTNotAfter ... distrusted in Chrome',
                       active => 1, label => 'DISTRUSTED (Chrome 153+)',
                       stores => { chrome => 1 } };
  my $h = main::trust_section( \@meta );
  like( $h, qr/Chrome Root Store.*?DISTRUSTED \(Chrome 153\+\)/s,
        'Chrome cell -> DISTRUSTED (Chrome 153+)' );
  like( $h, qr/Mozilla \(CCADB\).*?TRUSTED/s,   'Mozilla unaffected -> TRUSTED' );
  like( $h, qr/Microsoft \(CCADB\).*?UNTRUSTED/s, 'Microsoft still UNTRUSTED (no anchor)' );
  unlike( $h, qr/Mozilla \(CCADB\)<\/th><td>[^<]*<span[^>]*>DISTRUSTED/,
          'Mozilla not downgraded by a Chrome-only distrust' );
}

# --- 6. a full chain (leaf + intermediate CA + root CA) -> ONE table, the leaf -
# intermediates/roots are CAs and must not get their own trust row, even when a
# cache-completed cert's DN would not match the leaf's issuer-DN string.
{
  my @chain = (
    { der=>'LEAF',    cn=>'www.example.com', selfsigned=>0, subject=>'CN=www.example.com', issuer=>'CN=Inter CA' },
    { der=>'INTERCA', cn=>'Inter CA',        selfsigned=>0, subject=>'O=X, CN=Inter CA',   issuer=>'CN=Root CA' },
    { der=>'ROOTCA',  cn=>'Root CA',         selfsigned=>1, subject=>'CN=Root CA',         issuer=>'CN=Root CA' },
  );
  my $h = main::trust_section( \@chain );
  like( $h, qr/Trust verification/, 'section renders for a full chain' );
  # one table only: the end-entity leaf. The intermediate (CA) and root
  # (self-signed CA) must NOT each get their own trust table.
  is( scalar( () = $h =~ /<th>Trust store<\/th>/g ), 1,
      'exactly one trust table (only the end-entity leaf, not the CAs)' );
}

# --- 7. a duplicated leaf (PKCS#12 keystore leaf + chain copy) -> ONE table ---
# A PFX bag can carry the same end-entity twice; the chain graphic keeps both,
# but the trust table judges a certificate, so the duplicate must collapse to a
# single row block (dedup by fingerprint; _fp is identity in this harness).
{
  my @dup = (
    { der=>'LEAF', cn=>'www.example.com', selfsigned=>0, subject=>'CN=www.example.com', issuer=>'CN=Inter CA' },
    { der=>'LEAF', cn=>'www.example.com', selfsigned=>0, subject=>'CN=www.example.com', issuer=>'CN=Inter CA' },
  );
  my $h = main::trust_section( \@dup );
  is( scalar( () = $h =~ /<th>Trust store<\/th>/g ), 1,
      'duplicated leaf collapses to exactly one trust table' );
}

# --- 8. the multi-purpose / single-purpose-root advisory renders when present -
{
  local $stub_mpnote = 'This certificate is multi-purpose (serverAuth plus Intel AMT).';
  my $h = main::trust_section( \@meta );
  like( $h, qr/This certificate is multi-purpose/,
        'the multi-purpose EKU advisory is rendered in the trust notes' );
}
{
  local $stub_mpnote = '';
  my $h = main::trust_section( \@meta );
  unlike( $h, qr/multi-purpose/, 'no advisory rendered when the note is empty' );
}

# --- 9. cross-sign: distrust is judged on each store's OWN path, not the union -
# A leaf that validates via a trusted modern root (R46) in Chrome but also has a
# cross-signed path to a distrusted legacy root (USERTRUST) in another store must
# NOT show Chrome as DISTRUSTED - Chrome's own best path reached R46. The old
# union-of-chains logic tainted Chrome from USERTRUST appearing anywhere.
sub _verdict_of {
    my ( $h, $label ) = @_;
    return $h =~ m{<th>\Q$label\E</th><td><span[^>]*>([^<]+)</span>} ? $1 : '?';
}
{
    no warnings 'redefine';
    # Chrome's path -> R46 (trusted); Mozilla/Microsoft -> USERTRUST (legacy)
    local *main::verify_trust_store = sub {
        my ( $leaf, $others, $ders ) = @_;
        my $chain = ( $ders->[0] eq 'c' ) ? [ 'LEAF', 'R46' ] : [ 'LEAF', 'USERTRUST' ];
        return ( 1, $chain );
    };
    local *main::chain_distrust_info = sub {
        my ( $chain, $sct ) = @_;
        return { active => 1, label => 'DISTRUSTED (Chrome)', stores => { chrome => 1 },
                 msg => 'USERTrust RSA ... distrusted in Chrome' }
            if grep { $_ eq 'USERTRUST' } @$chain;
        return { active => 0, stores => {}, msg => '' };
    };
    my $h = main::trust_section( \@meta );
    is( _verdict_of( $h, 'Chrome Root Store' ), 'TRUSTED',
        'cross-sign: Chrome (its own path reaches R46) stays TRUSTED, not tainted by USERTRUST elsewhere' );
    is( _verdict_of( $h, 'Mozilla (CCADB)' ), 'TRUSTED',
        'cross-sign: Mozilla path to USERTRUST is SCTNotAfter (Chrome-only), so Mozilla stays TRUSTED' );
}
{
    no warnings 'redefine';
    # The reverse: Chrome's own path runs to USERTRUST -> Chrome IS distrusted.
    local *main::verify_trust_store = sub {
        my ( $leaf, $others, $ders ) = @_;
        my $chain = ( $ders->[0] eq 'c' ) ? [ 'LEAF', 'USERTRUST' ] : [ 'LEAF', 'R46' ];
        return ( 1, $chain );
    };
    local *main::chain_distrust_info = sub {
        my ( $chain, $sct ) = @_;
        return { active => 1, label => 'DISTRUSTED (Chrome)', stores => { chrome => 1 },
                 msg => 'USERTrust RSA ... distrusted in Chrome' }
            if grep { $_ eq 'USERTRUST' } @$chain;
        return { active => 0, stores => {}, msg => '' };
    };
    my $h = main::trust_section( \@meta );
    is( _verdict_of( $h, 'Chrome Root Store' ), 'DISTRUSTED (Chrome)',
        'when Chrome\'s own path reaches USERTRUST it is correctly DISTRUSTED' );
    is( _verdict_of( $h, 'Mozilla (CCADB)' ), 'TRUSTED',
        'Mozilla (its own path reaches R46) stays TRUSTED' );
}

# --- 10. fork advisory: fires on >=2 distinct roots with a distrusted one ------
{
    no warnings 'redefine';
    local *main::verify_trust_store = sub {
        my ( $leaf, $others, $ders ) = @_;
        my $chain = ( $ders->[0] eq 'c' ) ? [ 'LEAF', 'R46' ] : [ 'LEAF', 'USERTRUST' ];
        return ( 1, $chain );
    };
    local *main::chain_distrust_info = sub {
        my ( $chain, $sct ) = @_;
        return { active => 1, label => 'DISTRUSTED (Chrome)', stores => { chrome => 1 },
                 msg => 'USERTrust RSA ... distrusted in Chrome' }
            if grep { $_ eq 'USERTRUST' } @$chain;
        return { active => 0, stores => {}, msg => '' };
    };
    my $h = main::trust_section( \@meta );
    like( $h, qr/more than one trust path/,
          'fork advisory fires when paths end at two different roots, one distrusted' );
}
# --- 11. no fork advisory for a single distrusted root (no trusted alternative) -
{
    no warnings 'redefine';
    local *main::verify_trust_store = sub { return ( 1, [ 'LEAF', 'USERTRUST' ] ) };
    local *main::chain_distrust_info = sub {
        my ( $chain, $sct ) = @_;
        return { active => 1, label => 'DISTRUSTED (Chrome)', stores => { chrome => 1 },
                 msg => 'USERTrust RSA ... distrusted in Chrome' }
            if grep { $_ eq 'USERTRUST' } @$chain;
        return { active => 0, stores => {}, msg => '' };
    };
    my $h = main::trust_section( \@meta );
    unlike( $h, qr/more than one trust path/,
            'no fork advisory when every path ends at the same (single) distrusted root' );
}

# --- 12. dual-use EKU (serverAuth + clientAuth) on a publicly-anchored leaf -----
# clientAuth is being removed from public TLS server certs (CA/B Forum SC-081 /
# Chrome Root Program). The note fires only when the leaf carries BOTH EKUs AND is
# publicly anchored; its wording is date-aware against $CLIENTAUTH_SUNSET.
use Time::Local qw(timegm);
my $SA = '1.3.6.1.5.5.7.3.1';   # serverAuth
my $CA_EKU = '1.3.6.1.5.5.7.3.2';   # clientAuth
my $before_sunset = timegm( 0,0,0, 1, 0, 2024 );   # 2024-01-01
my $after_sunset  = timegm( 0,0,0, 1, 5, 2027 );   # 2027-06-01
{
    local $stub_eku = { $SA => 1, $CA_EKU => 1 };
    my @m = ( { der=>'LEAF', cn=>'www.example.com', selfsigned=>0,
                subject=>'CN=www.example.com', issuer=>'CN=Issuing CA',
                not_before=>$after_sunset, not_after=>$after_sunset+86400 } );
    my $h = main::trust_section( \@m );
    like( $h, qr/Dual-use EKU/, 'dual-use note fires for serverAuth+clientAuth, public anchor' );
    like( $h, qr/issued on or after 2027-03-15.*Chrome rejects/s,
          'post-sunset leaf: present-tense "Chrome rejects" wording' );
}
{
    local $stub_eku = { $SA => 1, $CA_EKU => 1 };
    my @m = ( { der=>'LEAF', cn=>'www.example.com', selfsigned=>0,
                subject=>'CN=www.example.com', issuer=>'CN=Issuing CA',
                not_before=>$before_sunset, not_after=>$before_sunset+86400 } );
    my $h = main::trust_section( \@m );
    like( $h, qr/Dual-use EKU/, 'dual-use note fires for a pre-sunset dual-use leaf too' );
    like( $h, qr/future reissue will drop clientAuth/,
          'pre-sunset leaf: forward-looking "future reissue" wording' );
    unlike( $h, qr/Chrome rejects one that still/,
            'pre-sunset leaf does NOT claim Chrome rejects it today' );
}
{
    local $stub_eku = { $SA => 1 };   # serverAuth only -> compliant
    my $h = main::trust_section( \@meta );
    unlike( $h, qr/Dual-use EKU/, 'no dual-use note for a serverAuth-only leaf' );
}
{
    # Dual-use EKU but NOT publicly anchored -> legitimate (e.g. internal mTLS).
    no warnings 'redefine';
    local $stub_eku = { $SA => 1, $CA_EKU => 1 };
    local *main::verify_trust_store = sub { return ( 0, [] ) };   # no store reached
    my $h = main::trust_section( \@meta );
    unlike( $h, qr/Dual-use EKU/,
            'no dual-use note when the leaf is not publicly anchored (internal mTLS is fine)' );
}

done_testing();
