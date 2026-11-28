#
# t/09-sct.t - _parse_sct_list(): extract SCT timestamps from a synthetic
# SignedCertificateTimestampList (RFC 6962 wire format).
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";
main::load_decls( 'sub _parse_sct_list' );

sub mk_sct {
  my $ms = shift;
  my $hi = int( $ms / 4294967296 ); my $lo = $ms % 4294967296;
  # version(1) logid(32) timestamp(8) extensions(2=00 00) signature(min)
  my $sct = "\x00" . ("\x00" x 32) . pack('N',$hi) . pack('N',$lo)
          . "\x00\x00" . "\x04\x03\x00\x02\xAB\xCD";
  return pack('n', length $sct) . $sct;
}

my $body = mk_sct(1762041600000) . mk_sct(1700000000000);
my $list = pack('n', length $body) . $body;

my @ts = _parse_sct_list($list);
is( scalar @ts, 2, 'two SCTs parsed' );
is( $ts[0], 1762041600000, 'first SCT timestamp (epoch milliseconds) correct' );
is( $ts[1], 1700000000000, 'second SCT timestamp correct' );
my @sorted = sort { $a <=> $b } @ts;
is( $sorted[0], 1700000000000, 'earliest SCT identified by sort' );
my @e1 = _parse_sct_list(''); is( scalar @e1, 0, 'empty input -> no SCTs' );
my @e2 = _parse_sct_list("\x00\x00"); is( scalar @e2, 0, 'zero-length list -> no SCTs' );

done_testing();
