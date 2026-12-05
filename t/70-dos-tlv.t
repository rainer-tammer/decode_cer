#
# t/70-dos-tlv.t - S1: a malformed DER length must not drive a decoder loop off
# the end of the buffer. _tlv returns a terminating sentinel (tag 0, +2 advance)
# for any out-of-bounds/absurd length, so `while ($p < $end)` loops are bounded
# and every `$t == 0x30` guard fails closed. Each decoder is run under alarm(10):
# before the fix the AIA case ran for ~45 min and flooded stderr.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls(
    map { "sub $_" } qw/_tlv _der_int _der_oid _attr_short _dn_string _nc_ip _general_name
        _decode_aia _decode_name_constraints _decode_policy_constraints
        _decode_policy_mappings _decode_qc_statements/,
);
main::load_decls('%DN_ATTR');

#--- _tlv returns the sentinel for malformed lengths, real values otherwise ----
is_deeply( [ main::_tlv( "\x30\x03\x02\x01\x05", 0 ) ], [ 0x30, 2, 3, 5 ],
           'valid TLV decodes normally' );
is_deeply( [ main::_tlv( "\x30\x84\x7f\xff\xff\xff", 0 ) ], [ 0, 2, 0, 2 ],
           '4-octet length overrunning the buffer -> sentinel' );
is_deeply( [ main::_tlv( "\x30\x88" . ( "\xff" x 8 ), 0 ) ], [ 0, 2, 0, 2 ],
           '8-octet (absurd) length -> sentinel' );
is_deeply( [ main::_tlv( "\x30\x84\x7f", 0 ) ], [ 0, 2, 0, 2 ],
           'length octets past the buffer -> sentinel' );
is_deeply( [ main::_tlv( "\x30\x03", 5 ) ], [ 0, 2, 0, 2 ],
           'offset past the buffer -> sentinel' );

#--- every DER extension decoder terminates on a bogus length -------------------
# the raw attack value, and a well-formed outer SEQUENCE wrapping a sub-element
# whose length overruns (exercises the inner loop, not just the entry guard).
my $attack = "\x30\x84\x7f\xff\xff\xff";
my $nested = "\x30\x06\x30\x84\x7f\xff\xff\xff";   # SEQ { <bogus> }

my %decoder = (
    _decode_aia               => sub { main::_decode_aia(@_) },
    _decode_name_constraints  => sub { main::_decode_name_constraints(@_) },
    _decode_policy_constraints=> sub { main::_decode_policy_constraints(@_) },
    _decode_policy_mappings   => sub { main::_decode_policy_mappings(@_) },
    _decode_qc_statements     => sub { main::_decode_qc_statements(@_) },
);

for my $name ( sort keys %decoder ) {
    for my $case ( [ 'raw bogus length', $attack ], [ 'nested bogus length', $nested ] ) {
        my ( $label, $bytes ) = @$case;
        my $done = 0;
        eval {
            local $SIG{ALRM} = sub { die "timeout\n" };
            alarm 10;
            $decoder{$name}->($bytes);
            $done = 1;
            alarm 0;
        };
        alarm 0;
        ok( $done, "$name terminates on $label" );
    }
}

done_testing();
