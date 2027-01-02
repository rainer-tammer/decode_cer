#
# t/91-ct-policy.t - ct_policy_verdict(): the Chrome-style Certificate
# Transparency compliance check. Enough qualified SCTs from DISTINCT log
# operators for the certificate's lifetime (<=180 days needs 2, longer needs 3),
# ignoring rejected / signature-invalid SCTs. An SCT of a log that was retired
# after it was issued counts, as in Chrome, next to one from a log accepted today.
# Returns compliant, noncompliant (naming the shortfall - count or operator
# diversity), or indeterminate when the SCTs are not checkable, the CT log list is
# not primed or lacks a date or an operator, or there are no embedded SCTs.
#
use strict;
use warnings;
use Test::More;
use FindBin;
require "$FindBin::Bin/testlib.pl";

# ct_policy_verdict reads _ct_logs(), $VERIFY_SCT, $HAVE_PK, $CT_POLICY_MIN_OPERATORS.
our $STUB_LOGS = {};
*main::_ct_logs = sub { $STUB_LOGS };
our ( $VERIFY_SCT, $HAVE_PK, $CT_POLICY_MIN_OPERATORS ) = ( 1, 1, 2 );

load_decls('sub ct_policy_verdict');

# log ids (64 hex) and a log table with state + operator
my ($A,$B,$C,$R) = ('a' x 64,'b' x 64,'c' x 64,'d' x 64);
my %logs_div = (
  $A => { state=>'usable',   operator=>'Google',     desc=>'LogA' },
  $B => { state=>'usable',   operator=>'Cloudflare', desc=>'LogB' },
  $C => { state=>'usable',   operator=>'Google',     desc=>'LogC' },  # same op as A
  $R => { state=>'retired',  operator=>'Sectigo',    desc=>'LogR' },
);
sub res { map { { e => { log_id_hex => $_->[0] }, v => $_->[1] } } @_ }

# --- compliant: 3 SCTs, 3 logs, 2 operators, long-lived (needs 3) -----------
{
  local $STUB_LOGS = \%logs_div;
  my $v = ct_policy_verdict( [ res([$A,'valid'],[$B,'valid'],[$C,'valid']) ], 365 );
  is( $v->{verdict}, 'compliant', 'compliant: 3 qualified logs across 2 operators, long-lived' );
}
# --- short-lived needs only 2 ----------------------------------------------
{
  local $STUB_LOGS = \%logs_div;
  my $v = ct_policy_verdict( [ res([$A,'valid'],[$B,'valid']) ], 90 );
  is( $v->{verdict}, 'compliant', 'compliant: 2 SCTs / 2 operators suffice for <=180 days' );
}
# --- too few SCTs for a long-lived cert ------------------------------------
{
  local $STUB_LOGS = \%logs_div;
  my $v = ct_policy_verdict( [ res([$A,'valid']) ], 365 );
  is( $v->{verdict}, 'noncompliant', 'noncompliant: 1 SCT, long-lived needs 3' );
  like( $v->{detail}, qr/needs 3/, '  detail names the required count' );
}
# --- enough SCTs but only one operator -------------------------------------
{
  local $STUB_LOGS = \%logs_div;
  my $v = ct_policy_verdict( [ res([$A,'valid'],[$C,'valid']) ], 90 );
  is( $v->{verdict}, 'noncompliant', 'noncompliant: 2 logs but same operator' );
  like( $v->{detail}, qr/distinct log operator/, '  detail names the diversity failure' );
}
# --- a retired log does not count toward qualification ----------------------
{
  local $STUB_LOGS = \%logs_div;
  my $v = ct_policy_verdict( [ res([$A,'valid'],[$B,'valid'],[$R,'valid']) ], 90 );
  is( $v->{verdict}, 'compliant', 'compliant: retired SCT ignored, 2 qualified remain' );
  like( $v->{detail}, qr/retired/, '  detail notes the retired/rejected SCT' );
}
# --- signature-INVALID SCTs don't count; too few -> not-compliant ----------
{
  local $STUB_LOGS = \%logs_div;
  my $v = ct_policy_verdict( [ res([$A,'valid'],[$B,'invalid']) ], 90 );
  is( $v->{verdict}, 'noncompliant', 'noncompliant: 1 valid + 1 signature-invalid, needs 2' );
  like( $v->{detail}, qr/signature-invalid/, '  detail names the invalid SCT' );
}
# --- genuinely too few verified SCTs, none unverifiable --------------------
{
  local $STUB_LOGS = \%logs_div;
  my $v = ct_policy_verdict( [ res([$A,'valid'],[$B,'valid']) ], 365 );
  is( $v->{verdict}, 'noncompliant', 'noncompliant: 2 valid but long-lived needs 3' );
}
# --- SCTs present but unverifiable (issuer absent) -> indeterminate, not fail
# This is the real-world case of pasting a leaf without its issuing CA.
{
  local $STUB_LOGS = \%logs_div;
  my $v = ct_policy_verdict(
      [ res([$A,'noissuer'],[$B,'noissuer'],[$C,'noissuer']) ], 365 );
  is( $v->{verdict}, 'indeterminate',
      'indeterminate: 3 SCTs present but unverifiable (issuer absent), not a false fail' );
  like( $v->{detail}, qr/could not be verified/, '  detail explains the SCTs were not checkable' );
  unlike( $v->{detail}, qr/&[a-z]+;/,
          '  detail is plain text (no raw HTML entities - it is esc()d at render time)' );
}
# --- mix: 1 verified + 1 unverifiable, could still reach the bar -> indeterminate
{
  local $STUB_LOGS = \%logs_div;
  my $v = ct_policy_verdict( [ res([$A,'valid'],[$B,'noissuer']) ], 90 );
  is( $v->{verdict}, 'indeterminate',
      'indeterminate: 1 verified + 1 unverifiable could still meet the 2-SCT bar' );
}
# --- no operator data -> diversity not evaluable ---------------------------
{
  local $STUB_LOGS = { $A=>{state=>'usable',operator=>'',desc=>''},
                       $B=>{state=>'usable',operator=>'',desc=>''},
                       $C=>{state=>'usable',operator=>'',desc=>''} };
  my $v = ct_policy_verdict( [ res([$A,'valid'],[$B,'valid'],[$C,'valid']) ], 365 );
  is( $v->{verdict}, 'indeterminate', 'indeterminate: count ok but operator data absent' );
  like( $v->{detail}, qr/operator diversity not evaluable/, '  detail explains why' );
}
# --- log list not primed ---------------------------------------------------
{
  local $STUB_LOGS = {};
  my $v = ct_policy_verdict( [ res([$A,'valid']) ], 90 );
  is( $v->{verdict}, 'indeterminate', 'indeterminate: CT log list not primed' );
  like( $v->{detail}, qr/not primed/, '  detail says not primed' );
}
# --- no SCTs at all --------------------------------------------------------
{
  local $STUB_LOGS = \%logs_div;
  my $v = ct_policy_verdict( [], undef );
  is( $v->{verdict}, 'indeterminate', 'indeterminate: no embedded SCTs' );
  like( $v->{detail}, qr/TLS or OCSP/, '  detail notes other delivery channels' );
}

# --- C3: incomplete operator metadata must NOT yield an overconfident verdict
my ($E,$F) = ('e' x 64,'f' x 64);
# one qualifying log has an operator, one has an EMPTY operator -> below the
# 2-operator threshold, but diversity is not decidable, so: indeterminate.
{
  local $STUB_LOGS = {
    $A => { state=>'usable', operator=>'Google', desc=>'LogA' },
    $E => { state=>'usable', operator=>'',       desc=>'LogE (no operator)' },
  };
  my $v = ct_policy_verdict( [ res([$A,'valid'],[$E,'valid']) ], 90 );
  is( $v->{verdict}, 'indeterminate',
      'indeterminate: a qualifying log lacks operator metadata, diversity undecidable' );
  like( $v->{detail}, qr/no operator metadata|cannot be decided/,
      '  detail explains the missing operator metadata' );
}
# enough DISTINCT operators are already proven -> still compliant even if another
# qualifying log lacks operator metadata (a proven lower bound on diversity).
{
  local $STUB_LOGS = {
    $A => { state=>'usable', operator=>'Google',     desc=>'LogA' },
    $B => { state=>'usable', operator=>'Cloudflare', desc=>'LogB' },
    $F => { state=>'usable', operator=>'',           desc=>'LogF (no operator)' },
  };
  my $v = ct_policy_verdict( [ res([$A,'valid'],[$B,'valid'],[$F,'valid']) ], 90 );
  is( $v->{verdict}, 'compliant',
      'compliant: 2 distinct operators proven despite one log lacking operator metadata' );
}

# --- retired logs, as Chrome counts them (chrome_ct_policy_enforcer.cc) ------
# A certificate of more than 180 days with SCTs of the logs A, B and R; R is
# retired. The times are seconds, an SCT carries milliseconds.
{
  my $day  = 86400;
  my $now  = time;
  my $sct  = $now - 100 * $day;                       # logged 100 days ago
  my $logs = sub { my ( $end, %o ) = @_; return {
    $A => { state => 'usable',  operator => 'Google' },     $B => { state => 'usable', operator => 'Cloudflare' },
    $R => { state => 'retired', operator => 'Sectigo', retired => $end }, %o } };
  my $r3   = sub { my %at = @_; return [ map { { e => { log_id_hex => $_, timestamp => 1000 * ( $at{$_} // $sct ) }, v => 'valid' } } $A, $B, $R ] };

  local $STUB_LOGS = $logs->( $now - 10 * $day );
  my $v = ct_policy_verdict( $r3->(), 199 );
  is( $v->{verdict}, 'compliant', 'the log was retired after the SCT was issued: it counts, 3 of 3' );
  like( $v->{detail}, qr/1 SCT from a log that was retired later, counted/, '  detail says so' );

  $STUB_LOGS = $logs->( $now - 200 * $day );
  $v = ct_policy_verdict( $r3->(), 199 );
  is( $v->{verdict}, 'noncompliant', 'the log was retired before the SCT was issued: it does not count' );
  like( $v->{detail}, qr/1 SCT from a retired\/rejected log, not counted/, '  detail says so' );

  # the SCT itself is old enough, but the certificate (earliest SCT of a log accepted today) is not
  $STUB_LOGS = $logs->( $now - 150 * $day );
  $v = ct_policy_verdict( $r3->( $R => $now - 160 * $day ), 199 );
  is( $v->{verdict}, 'noncompliant', 'the certificate is younger than the retirement: the older SCT does not count' );

  $STUB_LOGS = $logs->(undef);
  $v = ct_policy_verdict( $r3->(), 199 );
  is( $v->{verdict}, 'indeterminate', 'no retirement date in the list (written by an older primer): indeterminate, no false alarm' );
  like( $v->{detail}, qr/re-run prime_trust\.pl for the retirement dates/, '  detail says what to do' );
  is( ct_policy_verdict( $r3->(), 180 )->{verdict}, 'compliant', '... and compliant where the other two are enough' );

  $STUB_LOGS = $logs->( $now + 30 * $day );
  is( ct_policy_verdict( $r3->(), 199 )->{verdict}, 'compliant', 'a retirement that is still ahead: the log counts as accepted' );

  # no SCT of a log accepted today: not compliant, however many retired ones there are
  $STUB_LOGS = $logs->( $now - 10 * $day, map { $_ => { state => 'retired', operator => "op$_", retired => $now - 10 * $day } } $A, $B );
  is( ct_policy_verdict( $r3->(), 90 )->{verdict}, 'noncompliant', 'three retired logs and none accepted today: not compliant' );

  # rejected and pending logs
  $STUB_LOGS = $logs->( undef, $R => { state => 'rejected', operator => 'Sectigo' } );
  is( ct_policy_verdict( $r3->(), 199 )->{verdict}, 'noncompliant', 'a rejected log never counts' );
  $STUB_LOGS = $logs->( undef, $R => { state => 'pending', operator => 'Sectigo' } );
  is( ct_policy_verdict( $r3->(), 199 )->{verdict}, 'indeterminate', 'a pending log may have been accepted since: indeterminate' );

  # an unverified SCT next to a retired log: the issue date is not known, so nothing is decided
  $STUB_LOGS = $logs->( $now - 10 * $day );
  my $r = $r3->(); $_->{v} = 'noissuer' for @$r[ 0, 1 ];
  $v = ct_policy_verdict( $r, 199 );
  is( $v->{verdict}, 'indeterminate', 'the SCTs of the accepted logs could not be verified: indeterminate' );
  like( $v->{detail}, qr/1 SCT from a retired log, not decidable here/, '  detail names the retired one' );

  # one operator proven, another SCT could not be verified: it may be the second operator
  $STUB_LOGS = \%logs_div;
  is( ct_policy_verdict( [ res( [ $A, 'valid' ], [ $C, 'valid' ], [ $B, 'noissuer' ] ) ], 90 )->{verdict}, 'indeterminate',
      'diversity is not denied while an SCT is unverified' );
  # exact seconds: an SCT counts when it, and the certificate, are older than the retirement
  my $end = $now - 50 * $day;
  $STUB_LOGS = $logs->($end);
  is( ct_policy_verdict( $r3->( $R => $end - 1 ), 199 )->{verdict}, 'compliant', 'the SCT a second before the retirement: it counts' );
  $v = ct_policy_verdict( $r3->( $R => $end ), 199 );
  is( $v->{verdict}, 'noncompliant', 'the SCT in the second of the retirement: it does not count' );
  like( $v->{detail}, qr/^only 2 qualified SCTs \(needs 3 by lifetime\) \(1 SCT from a retired\/rejected log, not counted\)$/, '  detail counts both, each with its number' );
  is( ct_policy_verdict( $r3->( $A => $end - 1, $B => $end - 1, $R => $end - 2 ), 199 )->{verdict}, 'compliant',
      'the certificate (earliest SCT of a log accepted today) a second older than the retirement: it counts' );
  is( ct_policy_verdict( $r3->( $A => $end, $B => $end + 5, $R => $end - 2 ), 199 )->{verdict}, 'noncompliant',
      'the certificate issued in the second of the retirement: it does not count' );
  is( ct_policy_verdict( $r3->( $A => $end + 5, $B => $end - 1, $R => $end - 2 ), 199 )->{verdict}, 'compliant',
      'the earlier of the two SCTs is the issue date, whichever log gave it' );
  $STUB_LOGS = $logs->($now);
  like( ct_policy_verdict( $r3->(), 199 )->{detail}, qr/1 SCT from a log that was retired later, counted/, 'a retirement in this second: the log is retired' );
  $STUB_LOGS = $logs->( $now + 1 );
  unlike( ct_policy_verdict( $r3->(), 199 )->{detail} // '', qr/retired/, 'a retirement a second ahead: not yet' );

  # one and several: the texts follow the numbers
  $STUB_LOGS = { $A => { state => 'usable', operator => 'Google' }, $B => { state => 'retired', operator => 'Cloudflare', retired => $end },
                 $R => { state => 'retired', operator => 'Sectigo', retired => $end } };
  $v = ct_policy_verdict( $r3->( $B => $end, $R => $end ), 199 );
  like( $v->{detail}, qr/^only 1 qualified SCT \(needs 3 by lifetime\) \(2 SCTs from a retired\/rejected log, not counted\)$/, 'one qualified SCT, two that do not count' );
}
# --- the limit is exactly 180 days --------------------------------------------
{
  local $STUB_LOGS = \%logs_div;
  my $two = [ res( [ $A, 'valid' ], [ $B, 'valid' ] ) ];
  is( ct_policy_verdict( $two, 180 )->{need}, 2, 'exactly 180 days: 2 SCTs' );
  is( ct_policy_verdict( $two, 180 + 1 / 86400 )->{need}, 3, 'one second more: 3 SCTs' );

}

done_testing();
