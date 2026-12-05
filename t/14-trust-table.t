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
*main::_sct_timestamps = sub { () };
*main::trust_store_ders = sub { [ $_[0] ] };          # marker = the store path
*main::chain_validity   = sub { $stub_validity };
*main::chain_distrust_info = sub { $stub_info };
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

done_testing();
