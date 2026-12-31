#!/usr/bin/perl
#
# t/148-store-validity.t - validity dates are judged on the path of each trust
# store, and a path within its dates wins.
#
# The stores can build different paths for one leaf. Up to 1.4.11 one validity
# result was computed over the certificates of all those paths together, the
# walk of a store that reaches no root included, and shown in every row. A
# bundle with an expired cross-certificate above the root the browsers end at
# then read EXPIRED everywhere, although every browser accepts it. And between
# two issuer certificates with the same name and key (a renewed CA) the order
# of the input decided, not the dates.
#
# Checked here, with real certificates through the page:
#   - an expired certificate that only another store's path holds does not
#     touch a store whose own path is within its dates,
#   - the store whose only path runs over it reads EXPIRED,
#   - an expired or not yet valid certificate on the path of every store is
#     reported in every row,
#   - the Overall assessment follows the rows,
#   - the order of the input does not change the result,
#   - a certificate outside its dates that no store uses gets a note,
#   - the date check itself fails closed: a date that cannot be read is not
#     "in date", whatever the caller passes.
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

my $d = File::Temp::tempdir( CLEANUP => 1 );
mkdir "$d/$_" for qw(cache crl tmp cust trust ca);
sub sh { my $c = shift; system("cd \Q$d\E && $openssl $c >/dev/null 2>&1") == 0 or die "openssl $c failed\n" }
sub put { my ( $f, $t ) = @_; open my $h, '>', "$d/$f" or die "$f: $!"; print $h $t; close $h }
sub get { my $f = shift; open my $h, '<', "$d/$f" or die "$f: $!"; local $/; <$h> }

# "openssl ca" sets the two dates of a certificate; "x509 -req" cannot set a past one
put( 'ca.cnf', "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
             . "[v3_leaf]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:www.acme.com\n"
             . "[ca]\ndefault_ca=testca\n[testca]\ndatabase=$d/ca/index.txt\nnew_certs_dir=$d/ca\nserial=$d/ca/serial\ndefault_md=sha256\n"
             . "policy=pol\nunique_subject=no\ncopy_extensions=none\n[pol]\norganizationName=optional\ncommonName=supplied\n" );
put( 'ca/index.txt', '' );
put( 'ca/serial', "1000\n" );
my ( $PAST, $ENDED, $LATER, $FAR ) = ( '20240101000000Z', '20250101000000Z', '20440101000000Z', '20450101000000Z' );
sub ca
{
    my ( $csr, $by, $out, $ext, $from, $to ) = @_;
    sh(qq{ca -batch -notext -config ca.cnf -keyfile $by.key -cert $by.pem -in $csr -out $out -extensions $ext -startdate $from -enddate $to});
}
sub root { my ( $f, $cn ) = @_; sh(qq{req -x509 -newkey rsa:2048 -nodes -keyout $f.key -out $f.pem -days 3000 -subj "/O=Acme Test/CN=$cn" -extensions v3_ca -config ca.cnf}) }
sub csr  { my ( $f, $cn ) = @_; sh(qq{req -new -newkey rsa:2048 -nodes -keyout $f.key -out $f.csr -subj "/O=Acme Test/CN=$cn" -config ca.cnf}) }

# an old root and a new one; the new root's key cross-signed by the old root, in date and expired
root( 'old', 'Acme Old Root' );
root( 'new', 'Acme New Root R1' );
sh(qq{req -new -key new.key -out new.csr -subj "/O=Acme Test/CN=Acme New Root R1" -config ca.cnf});
ca( 'new.csr', 'old', 'cross.pem',     'v3_ca', $PAST, $LATER );
ca( 'new.csr', 'old', 'cross_exp.pem', 'v3_ca', $PAST, $ENDED );
# the issuing CA under the new root: in date, an expired certificate of the same
# name and key (as after a renewal), and one that is not yet valid
csr( 'sub', 'Acme Issuing CA' );
ca( 'sub.csr', 'new', 'sub.pem',     'v3_ca', $PAST,  $LATER );
ca( 'sub.csr', 'new', 'sub_exp.pem', 'v3_ca', $PAST,  $ENDED );
ca( 'sub.csr', 'new', 'sub_nyv.pem', 'v3_ca', $LATER, $FAR );
# a leaf in date, and an expired one
csr( 'leaf', 'www.acme.com' );
sh(qq{x509 -req -in leaf.csr -CA sub.pem -CAkey sub.key -CAcreateserial -days 150 -extfile ca.cnf -extensions v3_leaf -out leaf.pem});
ca( 'leaf.csr', 'sub', 'leaf_exp.pem', 'v3_leaf', $PAST, $ENDED );
# a second chain under the new root, its CA there twice as well
csr( 'sub2', 'Acme Issuing CA 2' );
ca( 'sub2.csr', 'new', 'sub2.pem',     'v3_ca', $PAST, $LATER );
ca( 'sub2.csr', 'new', 'sub2_exp.pem', 'v3_ca', $PAST, $ENDED );
csr( 'leaf2', 'shop.acme.com' );
sh(qq{x509 -req -in leaf2.csr -CA sub2.pem -CAkey sub2.key -CAcreateserial -days 150 -extfile ca.cnf -extensions v3_leaf -out leaf2.pem});
# an unrelated root for a store that trusts nothing in these chains
root( 'other', 'Acme Unrelated Root' );

put( 'trust/both.pem',    get('new.pem') . get('old.pem') );    # a store that has the new root (and the old one)
put( 'trust/new.pem',     get('new.pem') );
put( 'trust/oldonly.pem', get('old.pem') );                     # a store from before the new root
put( 'trust/other.pem',   get('other.pem') );                   # a store that knows neither
put( 'cust/other.pem',    get('other.pem') );
# a store is used only when the web server user cannot write it: seal both
main::seal_trust( "$d/trust", "$d/cust" );

# Decode $input with the two browser stores given. The CA cache is emptied
# first and then holds the old root only: a decode adds what it sees, and one
# case must not complete the chain of the next.
sub decode
{
    my ( $input, $mozilla, $chrome ) = @_;
    opendir my $dh, "$d/cache" or die; unlink map { "$d/cache/$_" } grep { !/^\./ } readdir $dh; closedir $dh;
    put( 'cache/old.pem', get('old.pem') );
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
sub rows    { my $h = shift; return [ map { verdict( $h, $_ ) } @STORES ] }
sub overall { my $h = shift; return $h =~ m{<th>Overall assessment</th><td>(.*?)</td>}s ? $1 : '' }
my $STALE = qr{<div class="conv-caution conv-caution--warn">&#9888; The input contains a certificate outside its validity dates that no trust store uses: };

my ( $L, $S, $SE, $SN, $X, $XE ) = map { get($_) } qw(leaf.pem sub.pem sub_exp.pem sub_nyv.pem cross.pem cross_exp.pem);

my $h = decode( $L . $S . $X, 'both.pem', 'both.pem' );
plan skip_all => 'the tool did not render a trust section here' unless $h =~ /Trust verification/ && $h =~ /Chrome Root Store/;

#--- 0. everything in date: the state to compare with -------------------------------
is_deeply( rows($h), [ 'TRUSTED', 'TRUSTED', 'UNTRUSTED' ], 'all in date: TRUSTED in the browser stores, UNTRUSTED in the store that knows neither root' );
unlike( $h, qr/Chain validity:/,  '... no validity note' );
unlike( $h, $STALE,               '... and no note about an unused certificate' );
unlike( overall($h), qr/Supplied chain/, '... nor an input for it in the Overall assessment' );

#--- 1. an expired cross-certificate above the root the browser stores end at --------
# The stores have the new root and end there. Only a store without it walks on
# over the cross-certificate: the customer store here, which reaches nothing.
{
    my $o = decode( $L . $S . $XE, 'both.pem', 'both.pem' );
    is_deeply( rows($o), [ 'TRUSTED', 'TRUSTED', 'UNTRUSTED' ], 'expired cross-certificate that no browser store uses: the rows do not change' );
    like( cell( $o, $_ ), qr{chain ends at this store&#39;s own root &quot;Acme New Root R1&quot;; cross-certificate #3 in the input and the chain above it are ignored},
          "$_: ends at its own root and ignores cross-certificate #3" ) for @STORES[ 0, 1 ];
    unlike( $o, qr/Chain validity:/, '... no "Chain validity: expired"' );
    like( $o, qr{${STALE}certificate #3 &quot;Acme New Root R1&quot; \(expired since 2025-01-01\)\. The paths of the stores above do not contain it, so their results stand\. A client that follows the chain as it is sent can fail on it\. Remove it from the bundle\.</div>},
          'a note names the expired certificate and says what to do' );
    like( overall($o), qr{VALID WITH CAUTIONS}, 'Overall assessment: VALID WITH CAUTIONS, not NOT VALID' );
    like( overall($o), qr{Trust: <span class="st-success">trusted</span>}, '... Trust: trusted' );
    like( overall($o), qr{Supplied chain: <span class="rev-unknown">holds a certificate outside its dates that no store uses \(see Trust verification\)</span>},
          '... and the unused certificate as a caution of its own' );
}

#--- 2. one store has a path in date, the only path of another runs over it ----------
{
    my $o = decode( $L . $S . $XE, 'new.pem', 'oldonly.pem' );
    is_deeply( rows($o), [ 'TRUSTED', 'EXPIRED', 'UNTRUSTED' ], 'Mozilla has the new root: TRUSTED. Chrome has only the old one: EXPIRED. The third store: UNTRUSTED' );
    like( cell( $o, 'Chrome Root Store' ), qr{<span class="st-failed">EXPIRED</span><br><span class="rev-detail">certificate #3 &quot;Acme New Root R1&quot; on the path of this store is expired</span>},
          'the EXPIRED row names the certificate on its path' );
    like( cell( $o, 'Mozilla (CCADB)' ), qr{own root &quot;Acme New Root R1&quot;; cross-certificate #3}, 'the TRUSTED row still says where it ends' );
    like( $o, qr{<div class="conv-caution">Chain validity: expired on the path of Chrome Root Store \(certificate #3 &quot;Acme New Root R1&quot;\)\. The other stores do not use this certificate: their path is within its dates\.</div>},
          'the note names the store and the certificate' );
    unlike( $o, $STALE, 'the certificate is on a path that decides: no "no trust store uses" note' );
    like( overall($o), qr{VALID WITH CAUTIONS}, 'Overall assessment: VALID WITH CAUTIONS' );
    like( overall($o), qr{Trust: <span class="rev-unknown">trusted \(path outside its dates in some stores\)</span>}, '... Trust says why' );
}

#--- 3. an expired certificate on the path of every store ------------------------------
{
    my $o = decode( $L . $SE, 'new.pem', 'new.pem' );
    is_deeply( rows($o), [ ('EXPIRED') x 3 ], 'the only issuing CA certificate is expired: EXPIRED in every row' );
    like( $o, qr{<div class="conv-caution">Chain validity: expired \(certificate #2 &quot;Acme Issuing CA&quot;\)\.</div>}, 'one note, with the certificate' );
    unlike( $o, qr/on the path of this store is/, '... no line per row, the rows agree' );
    unlike( $o, $STALE, '... and it is not an unused certificate' );
    like( overall($o), qr{NOT VALID}, 'Overall assessment: NOT VALID' );
    like( overall($o), qr{Trust: <span class="st-failed">chain expired</span>}, '... Trust: chain expired' );

    $o = decode( get('leaf_exp.pem') . $S, 'new.pem', 'new.pem' );
    is_deeply( rows($o), [ ('EXPIRED') x 3 ], 'the leaf itself is expired: EXPIRED in every row' );
    like( $o, qr{Chain validity: expired \(certificate #1 &quot;www\.acme\.com&quot;\)\.}, '... the note names the leaf' );
}

#--- 4. a certificate on the path that is not yet valid ---------------------------------
{
    my $o = decode( $L . $SN, 'new.pem', 'new.pem' );
    is_deeply( rows($o), [ ('NOT YET VALID') x 3 ], 'the only issuing CA certificate is not yet valid: NOT YET VALID in every row' );
    like( $o, qr{<div class="conv-caution">Chain validity: not yet valid \(certificate #2 &quot;Acme Issuing CA&quot;\)\.</div>}, '... with its note' );
    like( overall($o), qr{NOT VALID.*Trust: <span class="st-failed">chain not yet valid</span>}s, 'Overall assessment: NOT VALID, chain not yet valid' );
}

#--- 5. two certificates of the issuing CA, one expired: the order does not decide -------
for my $c ( [ 'expired one first', $L . $SE . $S, 2 ], [ 'expired one last', $L . $S . $SE, 3 ] )
{
    my ( $what, $in, $n ) = @$c;
    my $o = decode( $in, 'new.pem', 'new.pem' );
    is_deeply( rows($o), [ 'TRUSTED', 'TRUSTED', 'UNTRUSTED' ], "renewed CA, $what: the path takes the certificate that is in date" );
    unlike( $o, qr/Chain validity:/, '... no validity note' );
    like( $o, qr{${STALE}certificate #$n &quot;Acme Issuing CA&quot; \(expired since 2025-01-01\)\.}, "... and the note names the expired one (#$n)" );
    like( overall($o), qr{Trust: <span class="st-success">trusted</span>}, '... Trust: trusted' );
}
{
    # the same with the one that is not yet valid
    my $o = decode( $L . $SN . $S, 'new.pem', 'new.pem' );
    is_deeply( rows($o), [ 'TRUSTED', 'TRUSTED', 'UNTRUSTED' ], 'a not yet valid certificate of the CA first: the path takes the one in date' );
    like( $o, qr{${STALE}certificate #2 &quot;Acme Issuing CA&quot; \(not yet valid until 2044-01-01\)\.}, '... and the note names it' );
}

#--- 6. no store reaches a root: the supplied chain is judged ---------------------------
{
    my $o = decode( $L . $SE . $S, 'other.pem', 'other.pem' );
    is_deeply( rows($o), [ ('UNTRUSTED') x 3 ], 'unknown root, renewed CA with its expired certificate: UNTRUSTED, not EXPIRED' );
    like( $o, qr{${STALE}certificate #2 &quot;Acme Issuing CA&quot;}, '... the expired one is named as unused' );

    $o = decode( $L . $SE, 'other.pem', 'other.pem' );
    is_deeply( rows($o), [ ('EXPIRED') x 3 ], 'unknown root, only the expired CA certificate: EXPIRED' );
    like( overall($o), qr{Trust: <span class="st-failed">chain expired</span>}, '... Trust: chain expired' );
}

#--- 7. two chains on one page: the note belongs to the chain of that certificate ---------
{
    my $o = decode( $L . $S . get('leaf2.pem') . get('sub2_exp.pem') . get('sub2.pem'), 'new.pem', 'new.pem' );
    my @blk = split m{<p class="rev-detail chain-name">}, $o;
    my ($b1) = grep { m{^<strong>www\.acme\.com</strong>} } @blk;
    my ($b2) = grep { m{^<strong>shop\.acme\.com</strong>} } @blk;
    ok( defined $b1 && defined $b2, 'two trust tables, one per end-entity certificate' ) or ( $b1, $b2 ) = ( '', '' );
    is_deeply( rows($b1), [ 'TRUSTED', 'TRUSTED', 'UNTRUSTED' ], 'first chain: TRUSTED' );
    is_deeply( rows($b2), [ 'TRUSTED', 'TRUSTED', 'UNTRUSTED' ], 'second chain, its CA there twice: TRUSTED' );
    like(   $b2, qr{${STALE}certificate #4 &quot;Acme Issuing CA 2&quot;}, 'the note stands under the chain the certificate belongs to' );
    unlike( $b1, $STALE, '... and not under the other one' );
}

#--- 8. the date check on its own: fail closed ----------------------------------------------
# Up to 1.4.11 a certificate whose dates could not be read counted as within
# them, and a readable end in the past was ignored when the start was not
# readable. No path can hold such a certificate today (it cannot be decoded),
# but the answer of the function must not rest on that.
{
    require MIME::Base64;
    main::load_decls( map { "sub $_" } qw(_tlv _der_validity _asn1_time_epoch _cert_date_state chain_validity) );
    ( my $b64 = get('sub.pem') ) =~ s/-----[^-]+-----//g;
    my $der = MIME::Base64::decode_base64($b64);
    # the validity of sub.pem as it stands in the DER: two UTCTime values
    my $was = "\x17\x0d" . '240101000000Z' . "\x17\x0d" . '440101000000Z';
    my $at  = index( $der, $was );
    ok( $at > 0, 'the validity field of the test certificate is found' );
    my $with = sub { my ( $nb, $na ) = @_; my $x = $der; substr( $x, $at, length $was ) = "\x17\x0d$nb\x17\x0d$na"; return $x };
    is( main::_cert_date_state($der),                                           '',                 'both dates readable, now between them: in date' );
    is( main::_cert_date_state( $with->( '240101000000Z', '250101000000Z' ) ), 'expired',          'end in the past: expired' );
    is( main::_cert_date_state( $with->( '430101000000Z', '440101000000Z' ) ), 'not yet valid',    'start ahead: not yet valid' );
    is( main::_cert_date_state( $with->( '240101000000Z', '25AB01000000Z' ) ), 'dates unreadable', 'end unreadable: not known to be in date' );
    is( main::_cert_date_state( $with->( '240101000000Z', '251301000000Z' ) ), 'dates unreadable', 'end with month 13: the same' );
    is( main::_cert_date_state( $with->( '24XX01000000Z', '440101000000Z' ) ), 'dates unreadable', 'start unreadable, end ahead: the same' );
    is( main::_cert_date_state( $with->( '24XX01000000Z', '25YY01000000Z' ) ), 'dates unreadable', 'both unreadable: the same' );
    is( main::_cert_date_state( $with->( '24XX01000000Z', '250101000000Z' ) ), 'expired',          'start unreadable, end in the past: expired, the readable date is judged' );
    is( main::_cert_date_state( $with->( '430101000000Z', '44AB01000000Z' ) ), 'not yet valid',    'end unreadable, start ahead: not yet valid' );
    is( main::_cert_date_state($_), 'dates unreadable', 'no certificate (' . ( !defined $_ ? 'undef' : ref $_ ? 'a reference' : length $_ ? 'text' : 'empty' ) . '): not in date' )
        for undef, '', 'not a certificate', [], substr( $der, 0, 40 );

    my $bad = $with->( '240101000000Z', '25AB01000000Z' );
    my $exp = $with->( '240101000000Z', '250101000000Z' );
    is( scalar main::chain_validity( [$der] ), '', 'chain_validity: one certificate in date' );
    is_deeply( [ main::chain_validity( [ $der, $bad ] ) ], [ 'dates unreadable', $bad ], 'chain_validity: names the certificate whose dates cannot be read' );
    is_deeply( [ main::chain_validity( [ $der, $exp, $bad ] ) ], [ 'expired', $exp ],   'chain_validity: the first certificate that is not in date decides' );
    is( scalar main::chain_validity($_), 'dates unreadable', 'chain_validity with ' . ( !defined $_ ? 'nothing' : ref $_ eq 'ARRAY' ? 'an empty list' : 'no list' ) . ': not in date' )
        for undef, [], 'text', {};
    is_deeply( [ main::_der_validity($_) ], [], '_der_validity with ' . ( defined $_ ? ( ref $_ ? 'a reference' : 'no certificate' ) : 'nothing' ) . ': no dates, no warning' ) for undef, '', 'xx', [];
}

main::unseal_trust( "$d/trust", "$d/cust" );
done_testing();
