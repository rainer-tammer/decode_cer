#
# t/08-distrust.t - _distrust_msg(): browser-distrust warning logic for legacy
# roots (Chrome SCTNotAfter / full TLS distrust), driven by the current date.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

our %CT_DISTRUST = (
  'USERTrust RSA Certification Authority' => { sct => '2026-06-15', off => '2027-04-15' },
  'AAA Certificate Services'              => { off => '2025-04-15' },
);
main::load_decls( 'sub _ymd', 'sub _distrust_entry', 'sub _distrust_info' );

# The app reads _distrust_info(...)->{msg} directly; this thin wrapper keeps the
# assertions below focused on the message text.
sub _distrust_msg { return _distrust_info(@_)->{msg} }

# before the SCTNotAfter date -> informational, not "already distrusted"
my $m1 = _distrust_msg( 'USERTrust RSA Certification Authority', '2026-01-01' );
like( $m1, qr/SCTNotAfter date of 2026-06-15/, 'pre-SCT: mentions the SCTNotAfter date' );
unlike( $m1, qr/already distrusted/, 'pre-SCT: not yet flagged as distrusted' );

# after SCTNotAfter, before full distrust -> "already distrusted in Chrome"
my $m2 = _distrust_msg( 'USERTrust RSA Certification Authority', '2026-11-25' );
like( $m2, qr/are distrusted in Chrome/, 'post-SCT: newer certs distrusted in Chrome' );

# after full distrust -> hard distrust message
my $m3 = _distrust_msg( 'USERTrust RSA Certification Authority', '2027-05-01' );
like( $m3, qr/distrusted for TLS in Chrome\/Mozilla as of 2027-04-15/, 'post-off: full distrust' );

# AAA: only a full-distrust date, already past
is( _distrust_msg( 'AAA Certificate Services', '2026-11-25' ) =~ /distrusted for TLS/ ? 1 : 0, 1,
    'AAA: full distrust in effect' );

# unknown CN -> no warning
is( _distrust_msg( 'Some Other Root CA', '2026-11-25' ), '', 'unconstrained root: no warning' );
is( _distrust_msg( '', '2026-11-25' ), '', 'empty CN: no warning' );


# precise verdict using the leaf's earliest SCT (3rd arg, epoch seconds)
like( _distrust_msg( 'USERTrust RSA Certification Authority', '2026-11-25', 1795000000 ),
      qr/earliest SCT .* is after it, so it is distrusted/, 'SCT after cutoff -> distrusted' );
like( _distrust_msg( 'USERTrust RSA Certification Authority', '2026-11-25', 1700000000 ),
      qr/is before it, so it is still accepted/, 'SCT before cutoff -> accepted' );

# provenance: a verdict from the curated fallback table (no primed fingerprint)
# is flagged builtin, so the UI can caveat a possibly-stale fallback date.
is( _distrust_info( 'USERTrust RSA Certification Authority', '2026-11-25', 1795000000 )->{builtin},
    1, 'curated-fallback verdict is flagged builtin' );

done_testing();
