#
# t/91-ct-policy.t - ct_policy_verdict(): the Chrome-style Certificate
# Transparency compliance check. Enough qualified SCTs from DISTINCT log
# operators for the certificate's lifetime (<=180 days needs 2, longer needs 3),
# ignoring retired / rejected / signature-invalid SCTs. Returns compliant,
# noncompliant (naming the shortfall - count or operator diversity), or
# indeterminate when the SCTs are not checkable, the CT log list is not primed,
# operator data is absent, or there are no embedded SCTs.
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

done_testing();
