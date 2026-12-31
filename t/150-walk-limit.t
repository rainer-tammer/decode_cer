#!/usr/bin/perl
#
# t/150-walk-limit.t - a path search that runs into its step limit says so.
#
# The search for a path to a trust anchor tries every issuer certificate and
# backtracks. CA certificates that sign each other make the number of paths
# grow with every level, so the search stops after a fixed number of steps
# (_trust_walk_steps). Up to 1.4.11 the row of the store then read UNTRUSTED
# and nothing told the reader that the search had been cut short.
#
# Checked here, through the page: eight CA certificates of two names, each
# signed by the key of the other name, and a leaf below them. No store holds
# a root, and the search runs into the limit. The rows say that the result is
# incomplete, a note names the stores, the Overall assessment counts it, and
# the page comes back promptly. With a plain chain nothing of this appears.
#
# The PKI is made with openssl in a temporary directory; nothing is fetched.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

BEGIN {
    eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; require Crypt::Digest; 1 }
        or plan skip_all => 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX) not installed';
}
my $script = "$FindBin::Bin/../decode_cer.mpl";
plan skip_all => "missing $script" unless -f $script;
my $openssl = find_openssl();
plan skip_all => 'openssl not found' unless $openssl;
my ($LIMIT) = main::tool_src() =~ /^sub _trust_walk_steps \{ return (\d+); \}/m;
plan skip_all => 'the step limit is not where this test looks for it' unless $LIMIT;

my $d = File::Temp::tempdir( CLEANUP => 1 );
mkdir "$d/$_" for qw(cache crl tmp cust trust);
sub sh { my $c = shift; system("cd \Q$d\E && $openssl $c >/dev/null 2>&1") == 0 or die "openssl $c failed\n" }
sub put { my ( $f, $t ) = @_; open my $h, '>', "$d/$f" or die "$f: $!"; print $h $t; close $h }
sub get { my $f = shift; open my $h, '<', "$d/$f" or die "$f: $!"; local $/; <$h> }

put( 'ca.cnf', "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
             . "[v3_leaf]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:www.acme.com\n" );
# two names, a key and a self-signed certificate each (the self-signed ones are
# only used to sign with; they are not part of the input)
for my $n (qw(a b))
{
    sh(qq{req -x509 -newkey rsa:2048 -nodes -keyout $n.key -out $n-self.pem -days 3000 -subj "/O=Acme Test/CN=Acme Ring \U$n\E" -extensions v3_ca -config ca.cnf});
    sh(qq{req -new -key $n.key -out $n.csr -subj "/O=Acme Test/CN=Acme Ring \U$n\E" -config ca.cnf});
}
# four certificates of each name, signed by the key of the other name
my $ring = '';
for my $i ( 1 .. 4 )
{
    sh(qq{x509 -req -in a.csr -CA b-self.pem -CAkey b.key -set_serial 10$i -days 3000 -extfile ca.cnf -extensions v3_ca -out a$i.pem});
    sh(qq{x509 -req -in b.csr -CA a-self.pem -CAkey a.key -set_serial 20$i -days 3000 -extfile ca.cnf -extensions v3_ca -out b$i.pem});
    $ring .= get("a$i.pem") . get("b$i.pem");
}
sh(qq{req -new -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/O=Acme Test/CN=www.acme.com" -config ca.cnf});
sh(qq{x509 -req -in leaf.csr -CA a-self.pem -CAkey a.key -set_serial 300 -days 150 -extfile ca.cnf -extensions v3_leaf -out leaf.pem});
# a store that knows none of this, and one that has the root of name A
sh(qq{req -x509 -newkey rsa:2048 -nodes -keyout other.key -out other.pem -days 3000 -subj "/O=Acme Test/CN=Acme Unrelated Root" -extensions v3_ca -config ca.cnf});
put( 'trust/other.pem', get('other.pem') );
put( 'trust/a.pem',     get('a-self.pem') );
put( 'cust/other.pem',  get('other.pem') );
main::seal_trust( "$d/trust", "$d/cust" );

sub decode
{
    my ( $input, $mozilla, $chrome ) = @_;
    opendir my $dh, "$d/cache" or die; unlink map { "$d/cache/$_" } grep { !/^\./ } readdir $dh; closedir $dh;
    put( 't.cfg', "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nCONV_TMP = $d/tmp\nTRUSTED_CA_DIR = $d/none\n"
                . "MOZILLA_CA = $d/trust/$mozilla\nCHROME_CA = $d/trust/$chrome\nCUSTOMER_TRUSTED_CA_DIR = $d/cust\n" );
    my $enc  = sub { ( my $v = shift ) =~ s/([^A-Za-z0-9_.~-])/sprintf('%%%02X',ord $1)/ge; $v };
    my $body = 'p_query=1&p_cert=' . $enc->($input);
    put( 'req.body', $body );
    local %ENV = ( %ENV,
        REQUEST_METHOD => 'POST', CONTENT_TYPE => 'application/x-www-form-urlencoded', CONTENT_LENGTH => length $body,
        GATEWAY_INTERFACE => 'CGI/1.1', SERVER_NAME => 'certtool.acme.com', HTTP_HOST => 'certtool.acme.com',
        SERVER_PORT => 443, SCRIPT_NAME => '/cgi-bin/decode_cer.mpl', HTTP_ORIGIN => 'https://certtool.acme.com',
        HTTPS => 'on', DECODE_CER_CFG => "$d/t.cfg" );
    delete $ENV{DECODE_CER_BASE_CFG};
    my $inc = join ' ', map { '-I' . quotemeta($_) } @INC;
    my $out = main::tool_out( qq{$^X $inc \Q$script\E < \Q$d\E/req.body}, $d );
    $out =~ s/^.*?\r?\n\r?\n//s;
    return $out;
}
my @STORES = ( 'Mozilla (CCADB)', 'Chrome Root Store', 'Customer / Enterprise' );
sub cell    { my ( $h, $label ) = @_; return $h =~ m{<th>\Q$label\E</th><td>(.*?)</td>}s ? $1 : '' }
sub verdict { my ( $h, $label ) = @_; return cell( $h, $label ) =~ m{^<span[^>]*>([^<]+)</span>} ? $1 : '?' }
sub overall { my $h = shift; return $h =~ m{<th>Overall assessment</th><td>(.*?)</td>}s ? $1 : '' }
my $STOPPED = qr{<br><span class="rev-detail">the search for a path was stopped after $LIMIT steps: this result is incomplete</span>};

#--- 1. the ring, and no store has a root: the search runs into its limit ------------
my $t0 = time;
my $h  = decode( get('leaf.pem') . $ring, 'other.pem', 'other.pem' );
my $took = time - $t0;
plan skip_all => 'the tool did not render a trust section here' unless $h =~ /Trust verification/ && $h =~ /Chrome Root Store/;
cmp_ok( $took, '<', 60, "the page comes back ($took s): the limit holds" );
for my $st (@STORES)
{
    is( verdict( $h, $st ), 'UNTRUSTED', "$st: a search that was stopped found no path: UNTRUSTED" );
    like( cell( $h, $st ), $STOPPED, "$st: ... and the row says that the result is incomplete" );
}
like( $h, qr{<div class="conv-caution conv-caution--warn">&#9888; The search for a path was stopped after $LIMIT steps for Mozilla \(CCADB\), Chrome Root Store and Customer / Enterprise: the input holds too many CA certificates that sign each other\. The result of these stores is incomplete\. Decode the certificate with the CA certificates of its own chain only\.</div>},
      'a note under the table names the stores and says what to do' );
like( overall($h), qr{Path search: <span class="rev-unknown">stopped at its limit, the trust result is incomplete \(see Trust verification\)</span>},
      'the Overall assessment counts it as a caution' );
unlike( overall($h), qr{VALID - all checks passed}, '... and does not read "all checks passed"' );

#--- 2. the same ring, and a store has the root of the first name: found at once ----------
{
    my $o = decode( get('leaf.pem') . $ring, 'a.pem', 'other.pem' );
    is( verdict( $o, 'Mozilla (CCADB)' ), 'TRUSTED', 'a store that has the root finds its path in the same input' );
    unlike( cell( $o, 'Mozilla (CCADB)' ), qr/search for a path was stopped/, '... and its row has no such line' );
    like( cell( $o, 'Chrome Root Store' ), $STOPPED, 'the store without the root still says that its search was stopped' );
    like( $o, qr{The search for a path was stopped after $LIMIT steps for Chrome Root Store and Customer / Enterprise: }, '... and the note names only those stores' );
}

#--- 3. a plain chain: nothing of this ------------------------------------------------------
{
    my $o = decode( get('leaf.pem') . get('a1.pem') . get('b1.pem'), 'other.pem', 'other.pem' );
    is( verdict( $o, $_ ), 'UNTRUSTED', "$_: an unknown root is UNTRUSTED" ) for @STORES;
    unlike( $o, qr/search for a path was stopped/, 'no search was stopped: no such line anywhere' );
    unlike( overall($o), qr/Path search/, '... and no input for it in the Overall assessment' );
}

main::unseal_trust( "$d/trust", "$d/cust" );
done_testing();
