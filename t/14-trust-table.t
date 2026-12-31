#
# t/14-trust-table.t - trust_section() renders a per-leaf table of TRUSTED /
# UNTRUSTED against every available store, honours the "Validate trust" flag,
# judges the validity dates on the path of each store (and folds a chain-wide
# validity problem into every cell), and shows the browser-distrust note once. The crypto-bearing helpers are stubbed so the rendering
# logic can be exercised without CryptX.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( 'sub trust_section', 'sub _html_plain', '%EKU_NAME', '%STD_EKU_PURPOSE', '$SERVERAUTH_ONLY_FROM',
    map { "sub $_" } qw(_eku_extras _eku_short _eku_label _eku_desc _and_list _eku_private_use _p256_ca_name _validity_days) );

# --- stubs for everything trust_section calls -------------------------------
no warnings 'redefine', 'once';
our $HAVE_PK = 1;
our $VALIDATE_TRUST = 1;
our ( $stub_validity, $stub_info ) = ( '', { msg => '', active => 0, stores => {} } );

*main::cert_is_ca   = sub { ( $_[0] // '' ) =~ /CA/ ? 1 : 0 };   # markers containing "CA" are CAs
*main::esc          = sub { my $s = shift; $s = '' unless defined $s; $s };
*main::row          = sub { "<tr><th>$_[0]</th><td>$_[1]</td></tr>\n" };
*main::chain_label  = sub { $_[0] };
*main::_cn_of_der   = sub { $_[0] };          # markers are their own names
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
*main::_ec_curve_info = sub { return () };            # no CA key on P-256 here
# EKU stubs. The default EKU set is empty, so the EKU caution stays off for every
# other test; block 12 overrides $stub_eku to exercise it.
our $stub_eku = {};
*main::_cert_eku_set = sub { $stub_eku };
*main::_ymd = sub { my @t = gmtime( $_[0] // 0 );
                    sprintf '%04d-%02d-%02d', $t[5]+1900, $t[4]+1, $t[3]; };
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
# D2a: right under the heading the section says what the table is, and what it is not
like( $html, qr{<h2 class="tool-section-title">Trust verification</h2>\n<p class="rev-detail trust-scope">Store membership of the chain\. Identity, purpose, revocation and CT are judged in the Overall assessment\.</p>},
      'under the heading: the table shows store membership, the rest is judged in the Overall assessment' );
is( scalar( () = $html =~ /Store membership of the chain\./g ), 1, '... once per trust section' );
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
like( $html, qr/Certificate policies are evaluated and reported but never reject a chain, and CT logging is not enforced/,
      'closing note keeps the policy / CT caveat' );
like( $html, qr/for RFC 5280 name constraints, path length, CA capability .{0,90} and critical extensions, and for Extended Key Usage nesting/s,
      'closing note names every check of the path validation panel' );
like( $html, qr{A row shows <span class="st-failed">EXPIRED</span> or <span class="rev-unknown">NOT YET VALID</span> instead of one of these four results when a certificate on the path of that store is outside its validity dates\.},
      'the legend explains the EXPIRED / NOT YET VALID rows: the path of that store' );
like( $html, qr{a certificate of the input that it does not need does not count\. When no store has a path within its dates, every row shows it\.},
      '... a certificate a store does not need does not count, and when every row shows it' );
like( $html, qr{A certificate whose validity dates cannot be read is not within them: <span class="st-failed">DATES UNREADABLE</span>\.},
      '... and the third result, for dates that cannot be read' );

# --- 2. checkbox off -> no section ------------------------------------------
{
  local $VALIDATE_TRUST = 0;
  is( main::trust_section( \@meta ), '', 'Validate trust off -> section hidden' );
}

# --- 3. a chain-wide validity problem folds into every cell -----------------
{
  local $stub_validity = 'expired';
  my $h = main::trust_section( \@meta );
  ( my $cells = $h ) =~ s{<ul class="rev-detail trust-legend">.*}{}s;   # drop the static legend
  unlike( $cells, qr/st-success|rev-unknown/, 'no trusted/untrusted cell styling when expired' );
  is( scalar( () = $cells =~ /EXPIRED/g ), 3, 'all three cells show EXPIRED' );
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

# --- 7b. two server certificates -> two tables, and the PDF report gets both ----
{
  our @PDF_LEAVES = ();
  my @two = (
    { der=>'LEAF', cn=>'a.example.com', selfsigned=>0, subject=>'CN=a.example.com', issuer=>'CN=Inter CA' },
    { der=>'LEAF2', cn=>'b.example.com', selfsigned=>0, subject=>'CN=b.example.com', issuer=>'CN=Inter CA' },
  );
  my $h = main::trust_section( \@two );
  is( scalar( () = $h =~ /<th>Trust store<\/th>/g ), 2, 'two server certificates: two trust tables' );
  is_deeply( [ map { $_->{cn} } @PDF_LEAVES ], [ 'a.example.com', 'b.example.com' ],
      'PDF: the results of each server certificate, not only of the last one' );
  is( scalar( grep { @{ $_->{trust} } == 3 } @PDF_LEAVES ), 2, 'PDF: ... each with its own trust rows' );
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

# --- 12. more than serverAuth on a publicly-anchored leaf -----------------------
# Chrome Root Program Policy: from $SERVERAUTH_ONLY_FROM on a public TLS
# certificate may carry serverAuth only. The caution is for a leaf issued from
# that day on; for one issued before, trust_section hands the purposes to the
# Outlook of the Overall assessment (t/87).
use Time::Local qw(timegm);
our %REQ_LEAF_VERDICTS;
my $SA  = '1.3.6.1.5.5.7.3.1';          # serverAuth
my $CLA = '1.3.6.1.5.5.7.3.2';          # clientAuth
my $AMT = '2.16.840.1.113741.1.2.3';    # Intel AMT
my $before = timegm( 0, 0, 0, 1, 0, 2024 );   # 2024-01-01
my $after  = timegm( 0, 0, 0, 1, 5, 2027 );   # 2027-06-01
sub _dated { return ( { der => 'LEAF', cn => 'www.example.com', selfsigned => 0, subject => 'CN=www.example.com', issuer => 'CN=Issuing CA',
                        not_before => $_[0], not_after => $_[0] + 86400 } ) }
{
    local $stub_eku = { $SA => 1, $CLA => 1 };
    my $h = main::trust_section( [ _dated($after) ] );
    like( $h, qr{<div class="conv-caution">&#9888; EKU: this certificate asserts clientAuth besides serverAuth and was issued on or after 2027-03-15\.},
          'issued after the start date: a caution' );
    like( $h, qr/the Chrome Root Program Policy \(section 1\.3\.2\) allows only serverAuth/, '... with its source' );
    unlike( $h, qr/SC-081|Chrome rejects/, '... and neither SC-081 nor "Chrome rejects"' );
    like( $h, qr/Reissue it with serverAuth only\. For mutual TLS, use a CA outside the browser root programs\./, '... and what to do' );
}
{
    local $stub_eku = { $SA => 1, $AMT => 1 };
    like( main::trust_section( [ _dated($after) ] ), qr/asserts Intel AMT Remote Configuration \(ACM\) besides serverAuth.*For Intel AMT, use a CA/s,
          'a vendor purpose without clientAuth breaks the rule as well' );
}
{
    local $stub_eku = { $SA => 1, $CLA => 1 };
    my $h = main::trust_section( [ _dated($before) ] );
    unlike( $h, qr/EKU: this certificate/, 'issued before the start date: no caution' );
    is_deeply( $REQ_LEAF_VERDICTS{LEAF}{outlook}{extra}, [$CLA], '... the Outlook gets the purpose' );
}
{
    local $stub_eku = { $SA => 1 };
    unlike( main::trust_section( [ _dated($after) ] ), qr/EKU: this certificate/, 'serverAuth only: no caution' );
}
{
    # not publicly anchored -> clientAuth is in order (internal mTLS)
    no warnings 'redefine';
    local $stub_eku = { $SA => 1, $CLA => 1 };
    local *main::verify_trust_store = sub { return ( 0, [] ) };   # no store reached
    delete $REQ_LEAF_VERDICTS{LEAF};
    unlike( main::trust_section( [ _dated($after) ] ), qr/EKU: this certificate/, 'not publicly anchored: no caution' );
    ok( !$REQ_LEAF_VERDICTS{LEAF}{outlook}, '... and no Outlook' );
}
{
    # Chrome does not trust the chain, another store does: Chrome's rule does not apply
    no warnings 'redefine';
    local $stub_eku = { $SA => 1, $CLA => 1 };
    local *main::verify_trust_store = sub { return $_[2][0] eq 'm' ? ( 1, ['LEAF'] ) : ( 0, [] ) };
    unlike( main::trust_section( [ _dated($after) ] ), qr/EKU: this certificate/, 'only Mozilla trusts the chain: no caution' );
    is( $REQ_LEAF_VERDICTS{LEAF}{outlook}{chrome}, 0, '... and the Outlook knows that Chrome does not trust it' );
}

# --- 12b. the browser-distrust note is red only when it applies -------------------
{
    local $stub_info = { msg => '"USERTrust RSA" has a date ahead', active => 0, stores => {} };
    our @PDF_TRUST_NOTES;
    my $h = main::trust_section( \@meta );
    like( $h, qr{<div class="rev-detail distrust-info">&#9432; Browser distrust: "USERTrust RSA" has a date ahead\.</div>}, 'the date does not concern the certificate yet: information' );
    unlike( $h, qr{conv-caution">Browser distrust}, '... not red' );
    is( $PDF_TRUST_NOTES[0][1], 'info', '... and the same in the PDF' );
}
{
    # Mozilla's path runs to the old root, Chrome's own to a good one; the date
    # (SCTNotAfter) is a matter of Chrome alone
    no warnings 'redefine';
    local *main::verify_trust_store = sub { return ( 1, [ 'LEAF', $_[2][0] eq 'c' ? 'R46' : 'USERTRUST' ] ) };
    local *main::chain_distrust_info = sub {
        return ( grep { $_ eq 'USERTRUST' } @{ $_[0] } )
            ? { active => 1, label => 'DISTRUSTED (Chrome)', stores => { chrome => 1 }, msg => 'USERTrust RSA' } : { active => 0, stores => {}, msg => '' } };
    my $h = main::trust_section( \@meta );
    like( $h, qr{distrust-info">&#9432; Browser distrust: USERTrust RSA}, 'Chrome ends at a good root: information' );
}

# --- 13. a cross-certificate in the input: where each store really ends --------
# The served chain holds a cross-certificate (R46X: name and key of the new root
# R46, issued by the legacy root). Mozilla and Chrome have the self-signed R46 in
# their store and end there; Microsoft (marker 'ms', no anchor in this fixture)
# climbs input + cache up to the legacy root. The table must say where each
# store ends, and the legacy root's distrust must not be reported as this
# certificate's under a table that says Chrome: TRUSTED.
our ( @PDF_TRUST_NOTES, @PDF_TRUST_ROWS );
{
    no warnings 'redefine';
    my $legacy = sub {
        my ( $chain, $sct ) = @_;
        return { active => 1, label => 'DISTRUSTED (Chrome)', stores => { chrome => 1 }, cn => 'USERTrust RSA',
                 msg => '"USERTrust RSA" ... is distrusted in Chrome' }
            if grep { $_ eq 'USERTRUST' } @$chain;
        return { active => 0, stores => {}, msg => '' };
    };
    local *main::chain_distrust_info    = $legacy;
    # the store's own root is its path marker ('m', 'c'); it has the key of R46X
    local *main::cert_is_ca = sub { ( $_[0] // '' ) ne 'LEAF' };      # every marker but the leaf is a CA
    local *main::_cn_of_der = sub { $_[0] =~ /^(?:m|c|ms|R46X)$/ ? 'R46' : $_[0] };
    local *main::_spki_fp   = sub { $_[0] =~ /^(?:m|c|ms|R46X)$/ ? 'KEY46' : "key-of-$_[0]" };
    local *main::verify_trust_store = sub {
        my ( $leaf, $others, $ders ) = @_;
        return ( 0, [ 'LEAF', 'R46X', 'USERTRUST' ] ) if $ders->[0] eq 'ms';
        return ( 1, [ 'LEAF', 'SUBCA', $ders->[0] ] );
    };
    my @bundle = ( @meta,
        { der => 'SUBCA', cn => 'Issuing CA', idx => 2, selfsigned => 0, subject => 'CN=Issuing CA', issuer => 'CN=R46' },
        { der => 'R46X',  cn => 'R46', issuer_cn => 'USERTrust RSA', idx => 3, selfsigned => 0,
          subject => 'CN=R46', issuer => 'CN=USERTrust RSA' } );
    my $h = main::trust_section( \@bundle );
    is( _verdict_of( $h, 'Chrome Root Store' ), 'TRUSTED',   'cross-certificate in the input: Chrome TRUSTED' );
    is( _verdict_of( $h, 'Microsoft (CCADB)' ), 'UNTRUSTED', 'the store without an anchor is UNTRUSTED' );
    like( $h, qr{<th>Chrome Root Store</th><td><span[^>]*>TRUSTED</span><br><span class="rev-detail">chain ends at this store's own root "R46"; cross-certificate #3 in the input and the chain above it are ignored</span>}i,
          'the Chrome row says where Chrome ends and what it ignores' )
        or diag( ( $h =~ m{(<th>Chrome Root Store</th>.{0,300})}s )[0] );
    unlike( $h, qr{<th>Microsoft \(CCADB\)</th><td><span[^>]*>UNTRUSTED</span><br>}, 'a store without an anchor has no such line' );
    unlike( $h, qr/Browser distrust/,    'no red "Browser distrust" note from a store that reached no anchor' );
    unlike( $h, qr/more than one trust path/, 'no fork advisory: the trusting stores end at one root' );
    like( $h, qr{<div class="conv-caution conv-caution--warn"><strong>&#9888; The input contains a cross-certificate\. Browsers ignore it and the chain above it\.</strong><ul>},
          'an amber caution with a headline that says what browsers do' );
    like( $h, qr{<li><strong>The chain as supplied:</strong> Certificate #3 "R46" is not the self-signed root of that name\. It is a cross-certificate issued by "USERTrust RSA", so the supplied chain \(completed from the CA cache where needed\) ends at "USERTrust RSA"\.</li>}i,
          'it names the cross-certificate and where the supplied chain ends' );
    like( $h, qr{<li><strong>What a browser does:</strong> It has the self-signed root "R46" in its own store, ends the chain there and ignores certificate #3 and everything above it\.}i,
          'it says that the browser ends at its own root and ignores the supplied tail' );
    like( $h, qr{<li><strong>Who uses the supplied chain:</strong> Only a client that does not have the self-signed root "R46"\. On that path this applies: "USERTrust RSA" \.\.\. is distrusted in Chrome\.</li>}i,
          'it gives the Chrome verdict for the supplied path' );
    like( $h, qr{<li><strong>What to do:</strong> Nothing for current browsers\.}, 'and what to do' );
    is( scalar( grep { $_->[1] eq 'warn' } @PDF_TRUST_NOTES ), 5, 'PDF: headline and four points, as cautions' );
    is( $PDF_TRUST_NOTES[0][0], 'The input contains a cross-certificate. Browsers ignore it and the chain above it.', 'PDF: the headline' );
    like( $PDF_TRUST_NOTES[2][0], qr/^- What a browser does: It has the self-signed root "R46" in its own store/, 'PDF: the points as text' );
    is_deeply( [ grep { $_->[0] eq 'Chrome Root Store' } @PDF_TRUST_ROWS ],
               [ [ 'Chrome Root Store', 'TRUSTED', 'R46 (own root; skips #3+)' ] ], 'PDF: the trust row says where the chain ends' );

    # the same without a cross-certificate that can be named: generic wording
    $h = main::trust_section( \@meta );
    like( $h, qr{<strong>&#9888; The certificates in the input lead on to "USERTrust RSA"\. The stores above do not use that path\.</strong>}i,
          'no cross-certificate identified: generic headline' );
    like( $h, qr{chain ends at this store's own root "R46"</span>}i, 'and the row names the root without an "ignored" clause' );

    # no store reaches an anchor at all: the walk that found the legacy root is
    # all there is, so its note is shown as before
    local *main::verify_trust_store = sub { return ( 0, [ 'LEAF', 'R46X', 'USERTRUST' ] ) };
    $h = main::trust_section( \@bundle );
    like(   $h, qr/Browser distrust: "USERTrust RSA"/, 'no store trusts the certificate: the distrust note stays' );
    unlike( $h, qr/conv-caution--warn/,                'and there is no cross-certificate caution' );

    # a trusting store's own path runs to the legacy root: red note, also in the PDF
    local *main::_cn_of_der = sub { $_[0] };
    local *main::verify_trust_store = sub { return ( 1, [ 'LEAF', 'R46X', 'USERTRUST' ] ) };
    $h = main::trust_section( \@bundle );
    is( _verdict_of( $h, 'Chrome Root Store' ), 'DISTRUSTED (Chrome)', 'Chrome path through the legacy root: DISTRUSTED' );
    like( $h, qr/Browser distrust: "USERTrust RSA"/, 'the distrust note is shown' );
    like( $h, qr{<th>Chrome Root Store</th><td><span[^>]*>DISTRUSTED \(Chrome\)</span><br><span class="rev-detail">chain ends at "USERTRUST" of the input}i,
          'the distrusted row says where it ends too' );
    ok( scalar( grep { $_->[1] eq 'bad' && $_->[0] =~ /^Browser distrust: "USERTrust RSA"/ } @PDF_TRUST_NOTES ),
        'PDF: the distrust note is in the report' );
    ok( !( grep { $_->[1] eq 'warn' } @PDF_TRUST_NOTES ), 'PDF: no cross-certificate caution then' );
}

# --- 14. a revoked issuing CA on the path lowers the overall assessment --------
# The revocation input of the Overall assessment used to be the leaf alone: a
# leaf that is "good" under an intermediate CA its root has revoked read VALID.
# trust_section now asks the CA certificates between the leaf and each store's
# anchor too, records the result for the model and explains it under the table.
main::load_decls('sub _path_ca_revocation');
our ( $OCSP_PRIME_WANTED, $OCSP_TIME, %OCSP_ASKED );
{
    no warnings 'redefine';
    local *main::_combine_revocation = sub { my %a = @_; return $a{crl} // 'unchecked' };
    local *main::_must_staple        = sub { 0 };
    local *main::_now                = sub { 0 };
    local *main::ocsp_check          = sub { $OCSP_ASKED{ $_[0] }++; return ( $_[0] eq 'OCSPREV' ? 'revoked' : 'good', '' ) };
    local *main::cert_is_ca          = sub { ( $_[0] // '' ) ne 'LEAF' };
    local *main::_spki_fp            = sub { "key-of-$_[0]" };
    local *main::verify_trust_store  = sub {
        my ( $leaf, $others, $ders ) = @_;
        return ( 0, ['LEAF'] ) if $ders->[0] eq 'ms';
        return ( 1, [ 'LEAF', ( grep { $_ ne 'LEAF' } map { $_ } @$others ), $ders->[0] ] );
    };
    my $bundle = sub {
        my ( $ica, $state ) = @_;
        return [ @meta, { der => $ica, cn => 'Issuing CA', idx => 2, selfsigned => 0, revocation => $state,
                          subject => 'CN=Issuing CA', issuer => 'CN=Root' } ];
    };

    # CRL says the intermediate is revoked; the leaf's own CRL result is good
    local %REQ_LEAF_VERDICTS = ( LEAF => { rev_crl_dp => 1, rev_crl => 'good' } );
    local $OCSP_PRIME_WANTED = 0;
    @PDF_TRUST_NOTES = ();
    my $h = main::trust_section( $bundle->( 'SUBCA', 'revoked' ) );
    is( _verdict_of( $h, 'Chrome Root Store' ), 'TRUSTED', 'revoked issuing CA: the store rows stay membership results' );
    is_deeply( $REQ_LEAF_VERDICTS{LEAF}{rev_ca},
               { cn => 'Issuing CA', src => 'CRL', all => 1, stores => [ 'Mozilla (CCADB)', 'Chrome Root Store' ] },
               'revoked issuing CA: recorded for the Overall assessment' );
    is( $REQ_LEAF_VERDICTS{LEAF}{revocation}, 'good', 'the leaf keeps its own result' );
    like( $h, qr{<div class="conv-caution">&#9888; Revoked issuing CA: "Issuing CA" is revoked \(CRL\)\. A certificate issued under a revoked CA must not be accepted, whatever its own revocation status\.</div>},
          'revoked issuing CA: a note under the table says so' );
    unlike( $h, qr/This CA is on the path of/, 'every deciding store is affected: no list of stores' );
    is_deeply( $PDF_TRUST_NOTES[0], [ 'Revoked issuing CA: "Issuing CA" is revoked (CRL). A certificate issued under a revoked CA must not be accepted, whatever its own revocation status.', 'bad' ],
               'PDF: the note leads the trust notes' );
    ok( !%OCSP_ASKED, 'OCSP not requested: no OCSP query for the CA' );

    # OCSP says the intermediate is revoked (the CRL had no entry for it)
    local %REQ_LEAF_VERDICTS = ( LEAF => { rev_crl_dp => 0, rev_ocsp_ep => 1 } );
    $OCSP_PRIME_WANTED = 1; %OCSP_ASKED = ();
    $h = main::trust_section( $bundle->( 'OCSPREV', 'good' ) );
    is( $REQ_LEAF_VERDICTS{LEAF}{rev_ca}{src}, 'OCSP', 'revoked issuing CA: found by OCSP as well' );
    like( $h, qr/Revoked issuing CA: "Issuing CA" is revoked \(OCSP\)/, 'the note names the source' );
    ok( !$OCSP_ASKED{m} && !$OCSP_ASKED{c}, 'the anchors of the stores are not asked' );

    # nothing revoked: no note, nothing recorded
    local %REQ_LEAF_VERDICTS = ( LEAF => { rev_crl_dp => 1, rev_crl => 'good' } );
    $h = main::trust_section( $bundle->( 'SUBCA', 'good' ) );
    ok( !exists $REQ_LEAF_VERDICTS{LEAF}{rev_ca}, 'no revoked CA: nothing recorded' );
    unlike( $h, qr/Revoked issuing CA/, 'no revoked CA: no note' );

    # no revocation check was asked for: the CAs are not judged either
    local %REQ_LEAF_VERDICTS = ();
    $h = main::trust_section( $bundle->( 'SUBCA', 'revoked' ) );
    unlike( $h, qr/Revoked issuing CA/, 'no revocation check requested: no statement about the CAs' );
}

# --- 14. validity dates are judged on the path of each store ---------------------
# One result over the certificates of all stores' paths marked every row EXPIRED
# as soon as one store's path (or the walk of a store that reaches nothing) held
# an expired certificate. Each store answers for its own path now.
{
    no warnings 'redefine';
    # the path of Mozilla ends at a root in date, the path of Chrome runs over
    # OLDX, Microsoft reaches nothing and walks over OLDX as well
    local *main::verify_trust_store = sub {
        my $k = $_[2][0];
        return $k eq 'm' ? ( 1, [ 'LEAF', 'NEWROOT' ] ) : $k eq 'c' ? ( 1, [ 'LEAF', 'OLDX', 'OLDROOT' ] ) : ( 0, [ 'LEAF', 'OLDX' ] );
    };
    my $state = 'expired';
    local *main::chain_validity = sub { my ($bad) = grep { $_ eq 'OLDX' } @{ $_[0] }; return $bad ? ( $state, $bad ) : ( '', undef ) };
    local %REQ_LEAF_VERDICTS = ();
    my $h = main::trust_section( \@meta );
    is( _verdict_of( $h, 'Mozilla (CCADB)' ),   'TRUSTED',   'per store: a path within its dates stays TRUSTED' );
    is( _verdict_of( $h, 'Chrome Root Store' ), 'EXPIRED',   'per store: the store whose own path holds the certificate is EXPIRED' );
    is( _verdict_of( $h, 'Microsoft (CCADB)' ), 'UNTRUSTED', 'per store: a store without a path stays UNTRUSTED' );
    like( $h, qr{Chrome Root Store</th><td><span class="st-failed">EXPIRED</span><br><span class="rev-detail">the certificate "OLDX" on the path of this store is expired</span>},
          'the EXPIRED row names the certificate of its path' );
    like( $h, qr{<div class="conv-caution">Chain validity: expired on the path of Chrome Root Store \(the certificate "OLDX"\)\. The other stores do not use this certificate: their path is within its dates\.</div>},
          'the note names the store and the certificate' );
    is( scalar( () = $h =~ /Chain validity:/g ), 1, '... once' );
    is_deeply( [ map { $_->[1] } @PDF_TRUST_ROWS ], [ 'TRUSTED', 'EXPIRED', 'UNTRUSTED' ], 'PDF: the same three results' );
    is( $PDF_TRUST_NOTES[0][1], 'bad', 'PDF: the note is there, as a failure' );
    like( $PDF_TRUST_NOTES[0][0], qr/^Chain validity: expired on the path of Chrome Root Store/, '... with the same text' );

    $state = 'not yet valid';
    $h = main::trust_section( \@meta );
    is( _verdict_of( $h, 'Chrome Root Store' ), 'NOT YET VALID', 'per store: NOT YET VALID on the path of one store' );
    is( _verdict_of( $h, 'Mozilla (CCADB)' ),   'TRUSTED',       '... the other one stays TRUSTED' );
    like( $h, qr{Chain validity: not yet valid on the path of Chrome Root Store}, '... and the note says so' );
    $state = 'expired';

    # only the walk of a store that reaches nothing holds the certificate
    local *main::verify_trust_store = sub { return $_[2][0] eq 'ms' ? ( 0, [ 'LEAF', 'OLDX' ] ) : ( 1, [ 'LEAF', 'NEWROOT' ] ) };
    $h = main::trust_section( \@meta );
    is( _verdict_of( $h, 'Mozilla (CCADB)' ),   'TRUSTED',   'a certificate only a store without a path walks over: Mozilla TRUSTED' );
    is( _verdict_of( $h, 'Chrome Root Store' ), 'TRUSTED',   '... Chrome TRUSTED' );
    is( _verdict_of( $h, 'Microsoft (CCADB)' ), 'UNTRUSTED', '... and that store UNTRUSTED, not EXPIRED' );
    unlike( $h, qr/Chain validity:/, '... no validity note' );

    # every store that has a path runs over it: chain-wide, the store without a path follows
    local *main::verify_trust_store = sub { return $_[2][0] eq 'ms' ? ( 0, ['LEAF'] ) : ( 1, [ 'LEAF', 'OLDX', 'OLDROOT' ] ) };
    $h = main::trust_section( \@meta );
    is_deeply( [ map { _verdict_of( $h, $_ ) } 'Mozilla (CCADB)', 'Chrome Root Store', 'Microsoft (CCADB)' ], [ ('EXPIRED') x 3 ],
               'every deciding path holds it: chain-wide, all rows EXPIRED' );
    like( $h, qr{<div class="conv-caution">Chain validity: expired \(the certificate "OLDX"\)\.</div>}, '... one note, with the certificate' );
    unlike( $h, qr/on the path of this store is expired/, '... and no per-row line, the rows agree' );

    # no store reaches an anchor: the walk of each store is all there is
    local *main::verify_trust_store = sub { return ( 0, [ 'LEAF', $_[2][0] eq 'c' ? 'OLDX' : 'SUBCA' ] ) };
    $h = main::trust_section( \@meta );
    is_deeply( [ map { _verdict_of( $h, $_ ) } 'Mozilla (CCADB)', 'Chrome Root Store', 'Microsoft (CCADB)' ], [ 'UNTRUSTED', 'EXPIRED', 'UNTRUSTED' ],
               'no store reaches an anchor: each walk is judged on its own' );
    local *main::verify_trust_store = sub { return ( 0, [ 'LEAF', 'OLDX' ] ) };
    $h = main::trust_section( \@meta );
    is_deeply( [ map { _verdict_of( $h, $_ ) } 'Mozilla (CCADB)', 'Chrome Root Store', 'Microsoft (CCADB)' ], [ ('EXPIRED') x 3 ],
               'no store reaches an anchor and every walk holds it: all rows EXPIRED' );

    # a certificate whose dates cannot be read: its own result, in the failure colour
    $state = 'dates unreadable';
    local *main::verify_trust_store = sub {
        my $k = $_[2][0];
        return $k eq 'm' ? ( 1, [ 'LEAF', 'NEWROOT' ] ) : $k eq 'c' ? ( 1, [ 'LEAF', 'OLDX', 'OLDROOT' ] ) : ( 0, ['LEAF'] );
    };
    $h = main::trust_section( \@meta );
    like( $h, qr{Chrome Root Store</th><td><span class="st-failed">DATES UNREADABLE</span><br><span class="rev-detail">the certificate "OLDX" on the path of this store has validity dates that cannot be read</span>},
          'dates unreadable: the row says so, in the failure colour, and names the certificate' );
    is( _verdict_of( $h, 'Mozilla (CCADB)' ), 'TRUSTED', '... the other store stays TRUSTED' );
    like( $h, qr{Chain validity: dates unreadable on the path of Chrome Root Store \(the certificate "OLDX"\)}, '... and the note names the store' );
    local *main::verify_trust_store = sub { return ( 1, [ 'LEAF', 'OLDX', 'OLDROOT' ] ) };
    $h = main::trust_section( \@meta );
    is_deeply( [ map { _verdict_of( $h, $_ ) } 'Mozilla (CCADB)', 'Chrome Root Store', 'Microsoft (CCADB)' ], [ ('DATES UNREADABLE') x 3 ],
               'dates unreadable on every path: every row' );
    like( $h, qr{<div class="conv-caution">Chain validity: dates unreadable \(the certificate "OLDX"\)\.</div>}, '... with one note' );
}

# --- 15. a path search that ran into its step limit says so ------------------------
# verify_trust_store returns the limit as fourth value when a search was stopped.
# The row is then not a finding: it has to say that the result is incomplete.
{
    no warnings 'redefine';
    local *main::verify_trust_store = sub { return $_[2][0] eq 'm' ? ( 1, [ 'LEAF', 'ROOT' ], undef, 0 ) : ( 0, [ 'LEAF', 'X' ], undef, 400 ) };
    local %REQ_LEAF_VERDICTS = ();
    my $h = main::trust_section( \@meta );
    is( _verdict_of( $h, 'Mozilla (CCADB)' ),   'TRUSTED',   'search stopped for two stores: the store that found its path is TRUSTED' );
    is( _verdict_of( $h, 'Chrome Root Store' ), 'UNTRUSTED', '... a stopped search is not a path: UNTRUSTED' );
    like( $h, qr{Chrome Root Store</th><td><span class="rev-unknown">UNTRUSTED</span><br><span class="rev-detail">the search for a path was stopped after 400 steps: this result is incomplete</span>},
          '... and the row says that the result is incomplete' );
    unlike( $h, qr{Mozilla \(CCADB\)</th><td>[^\n]*search for a path was stopped}, '... not the row of the store that found its path' );
    like( $h, qr{<div class="conv-caution conv-caution--warn">&#9888; The search for a path was stopped after 400 steps for Chrome Root Store and Microsoft \(CCADB\): the input holds too many CA certificates that sign each other\. The result of these stores is incomplete\. Decode the certificate with the CA certificates of its own chain only\.</div>},
          'a note under the table names the stores and says what to do' );
    is( $REQ_LEAF_VERDICTS{LEAF}{walk_stopped}, 2, 'it is recorded for the Overall assessment' );
    is_deeply( [ map { $_->[2] } @PDF_TRUST_ROWS ], [ 'ROOT (by key)', ('search stopped after 400 steps') x 2 ], 'PDF: the rows say it in the last column' );
    ok( ( grep { $_->[0] =~ /^The search for a path was stopped after 400 steps/ && $_->[1] eq 'warn' } @PDF_TRUST_NOTES ), 'PDF: the note is there' );

    local *main::verify_trust_store = sub { return ( 1, [ 'LEAF', 'ROOT' ], undef, 0 ) };
    local %REQ_LEAF_VERDICTS = ();
    $h = main::trust_section( \@meta );
    unlike( $h, qr/search for a path was stopped/, 'no search stopped: no such line' );
    ok( !$REQ_LEAF_VERDICTS{LEAF}{walk_stopped}, '... and nothing recorded' );
}

done_testing();
