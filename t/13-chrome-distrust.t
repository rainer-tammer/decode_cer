#
# t/13-chrome-distrust.t - _distrust_entry()/_distrust_msg() consume the primed
# chrome_distrust.tsv (sha256_hex -> epoch): the authoritative SCTNotAfter date
# overrides the curated %CT_DISTRUST date for a flagged root, keyed by the
# anchor's fingerprint; the curated CN list still gates which roots are flagged.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

# curated table with the OLD (forecast) date, to prove the TSV overrides it
our %CT_DISTRUST = (
  'USERTrust RSA Certification Authority' => { sct => '2026-06-15', off => '2027-04-15' },
);
# primed authoritative dates (sha256_hex -> epoch). 1790812799 = 2026-09-30 UTC.
our %CHROME_SCT_NA  = ( ('a' x 64) => 1790812799 );
our %CHROME_SCT_VER = ( ('a' x 64) => '153' );        # primed min_version (major)

main::load_decls( 'sub _ymd', 'sub _distrust_entry', 'sub _distrust_info' );

# app reads _distrust_info(...)->{msg} directly; thin wrapper for the assertions
sub _distrust_msg { return _distrust_info(@_)->{msg} }

# fp present in the TSV -> authoritative date wins over the curated 2026-06-15
my $e = _distrust_entry( 'USERTrust RSA Certification Authority', 'A' x 64 );
is( $e->{sct}, '2026-09-30', 'TSV fingerprint overrides the curated SCTNotAfter date' );
is( $e->{off}, '2027-04-15', 'full-distrust date still comes from the curated table' );

# message reflects the authoritative date
like( _distrust_msg( 'USERTrust RSA Certification Authority', '2026-11-25', undef, 'a' x 64 ),
      qr/SCTNotAfter date of 2026-09-30/, 'warning uses the authoritative date' );

# a flagged root whose fp is NOT in the TSV keeps the curated date
my $e2 = _distrust_entry( 'USERTrust RSA Certification Authority', 'f' x 64 );
is( $e2->{sct}, '2026-06-15', 'unknown fingerprint -> curated date retained' );

# a root NOT in the curated list is not flagged, even if a fp is supplied
is( _distrust_entry( 'Some Healthy Root', 'a' x 64 ), undef,
    'curated CN list gates which roots are flagged (no noise)' );

# precise verdict against the authoritative cutoff: SCT 2026-11-01 is after it
like( _distrust_msg( 'USERTrust RSA Certification Authority', '2026-11-25',
                     1793491200, 'a' x 64 ),   # 2026-11-01
      qr/is after it, so it is distrusted in Chrome/, 'Nov-01 SCT is after 2026-09-30 -> distrusted' );

# the primed min_version drives the cell label (data-driven, not hard-coded)
is( _distrust_entry( 'USERTrust RSA Certification Authority', 'a' x 64 )->{sct_ver}, '153',
    'primed min_version flows into the distrust entry' );
my $info = _distrust_info( 'USERTrust RSA Certification Authority', '2026-11-25', 1793491200, 'a' x 64 );
is( $info->{label}, 'DISTRUSTED (Chrome 153+)', 'label uses the primed Chrome version' );

# without a primed version, the label falls back to a generic qualifier
{
  local %CHROME_SCT_VER = ();
  my $i2 = _distrust_info( 'USERTrust RSA Certification Authority', '2026-11-25', 1793491200, 'a' x 64 );
  is( $i2->{label}, 'DISTRUSTED (newer Chrome)', 'no primed version -> generic label' );
}

done_testing();
