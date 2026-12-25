#
# t/86-online-cert-scrape.t - _scrape_cert_ders() de-duplicates the certificates
# scraped from `openssl s_client` output.
#
# With -trace, openssl prints every certificate TWICE: once in the -showcerts
# "Certificate chain" section and again when the handshake dump pretty-prints the
# Certificate message as PEM. A plain scrape therefore doubled the chain, so a
# 3-cert server (e.g. www.heise.de: leaf + YR2 + cross-signed Root YR) was
# reported as "Certificates served: 6". The scrape must count each served
# certificate once.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use MIME::Base64 ();
require "$FindBin::Bin/testlib.pl";

my $openssl = find_openssl();
plan skip_all => 'openssl not found' unless $openssl;

main::load_decls( '$PEM_CERT_RE', 'sub _scrape_cert_ders', 'sub cert_der_from_pem', 'sub _fp' );

my $dir = File::Temp::tempdir( CLEANUP => 1 );
sub pem { my $f = shift; local $/; open my $fh, '<', $f or die; my $d = <$fh>; close $fh; $d }

# three distinct certificates standing in for a served chain
my @pem;
for my $i ( 1 .. 3 )
{
    system("$openssl req -x509 -newkey rsa:2048 -nodes -keyout $dir/k$i.key "
         . "-subj /CN=c$i -days 2 -out $dir/c$i.pem 2>/dev/null");
    push @pem, pem("$dir/c$i.pem");
}

# Build an s_client-style blob the way -showcerts + -trace produces it: the
# chain is printed once, then every certificate is printed again in the trace.
my $showcerts = "Certificate chain\n";
$showcerts .= " $_ s:/CN=c" . ($_ + 1) . "\n" . $pem[$_] for 0 .. 2;
my $trace = "TLS message ... Certificate, Length=...\n" . join( '', @pem );
my $blob  = $showcerts . "\n" . $trace;

# sanity: the raw blob really does contain each cert twice (6 PEM blocks)
my $raw = () = $blob =~ /BEGIN CERTIFICATE/g;
is( $raw, 6, 'the -showcerts + -trace blob contains each of 3 certs twice (6 blocks)' );

my @ders = main::_scrape_cert_ders($blob);
is( scalar @ders, 3, 'scrape returns each served certificate once (de-duplicated)' );

# identities are the three distinct certs, in first-seen (chain) order
my @want = map { _fp( cert_der_from_pem($_) ) } @pem;
my @got  = map { _fp($_) } @ders;
is_deeply( \@got, \@want, 'de-duplicated set is the 3 distinct certs, in chain order' );

# a chain with a legitimately repeated cert still collapses (unique set), which
# matches how the diagram has always de-duped by fingerprint
my @ders2 = main::_scrape_cert_ders( $pem[0] . $pem[0] . $pem[1] );
is( scalar @ders2, 2, 'byte-identical repeats collapse to the unique set' );

done_testing();
