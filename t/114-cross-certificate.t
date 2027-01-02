#!/usr/bin/perl
#
# t/114-cross-certificate.t - a bundle with a cross-certificate: where the
# browsers really end the chain.
#
# A CA moves to a new root and has the old root cross-sign it: there is then a
# self-signed "New Root" and a second certificate with the same name and key,
# issued by the old root. A bundle that holds the cross-certificate leads, read
# from bottom to top, to the old root. A browser that has the new root does not
# follow it: it ends at its own root and ignores the cross-certificate and what
# is above it. When the old root is under a browser distrust schedule (here the
# name of a root in the built-in list is used), that difference decides whether
# the certificate is trusted.
#
# The page has to say so in three places: each row of the trust table (where
# that store ends), the caution under the table, and the chain diagram (the
# store's root beside the cross-certificate, the way up from it dashed).
#
# Every place that names the role of a certificate names the cross-certificate:
# the card (a second mark beside "Intermediate-CA"), the chain diagram, the
# ratings, and in a report the card title and the certification path. One
# function decides it (_cross_cert), from the certificate and the trust stores.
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
mkdir "$d/$_" for qw(cache crl tmp cust trust);
sub sh { my $c = shift; system("cd \Q$d\E && $openssl $c >/dev/null 2>&1") == 0 or die "openssl $c failed\n" }
sub put { my ( $f, $t ) = @_; open my $h, '>', "$d/$f" or die; print $h $t; close $h }
sub get { my $f = shift; open my $h, '<', "$d/$f" or die "$f: $!"; local $/; <$h> }

put( 'ca.cnf', "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
             . "[v3_leaf]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:www.acme.com\n" );
my $OLD = 'USERTrust RSA Certification Authority';          # a name on the built-in distrust list
# That root has two dates in the list: Chrome's SCTNotAfter date, and the day
# of the full distrust, from which on the tool words the verdict differently.
# The test has to pass on either side of that day.
my ($OFF) = main::tool_src() =~ /'\Q$OLD\E'\s*=>\s*\{[^}]*\boff\s*=>\s*'(\d{4}-\d\d-\d\d)'/;
plan skip_all => 'the built-in distrust list has no full-distrust date for this root' unless defined $OFF;
my @now = gmtime(time);
my $FULL = sprintf( '%04d-%02d-%02d', $now[5] + 1900, $now[4] + 1, $now[3] ) ge $OFF ? 1 : 0;
# the old root, the new root (self-signed) and the new root's key cross-signed by the old root
sh(qq{req -x509 -newkey rsa:2048 -nodes -keyout old.key -out old.pem -days 3000 -subj "/O=Acme Test/CN=$OLD" -extensions v3_ca -config ca.cnf});
sh(qq{req -x509 -newkey rsa:2048 -nodes -keyout new.key -out new.pem -days 3000 -subj "/O=Acme Test/CN=Acme New Root R1" -extensions v3_ca -config ca.cnf});
sh(qq{req -new -key new.key -out new.csr -subj "/O=Acme Test/CN=Acme New Root R1" -config ca.cnf});
sh(qq{x509 -req -in new.csr -CA old.pem -CAkey old.key -CAcreateserial -days 2000 -extfile ca.cnf -extensions v3_ca -out cross.pem});
# issuing CA under the new root's key, and a leaf
sh(qq{req -new -newkey rsa:2048 -nodes -keyout sub.key -out sub.csr -subj "/O=Acme Test/CN=Acme Issuing CA" -config ca.cnf});
sh(qq{x509 -req -in sub.csr -CA new.pem -CAkey new.key -CAcreateserial -days 1000 -extfile ca.cnf -extensions v3_ca -out sub.pem});
sh(qq{req -new -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/O=Acme Test/CN=www.acme.com" -config ca.cnf});
sh(qq{x509 -req -in leaf.csr -CA sub.pem -CAkey sub.key -CAcreateserial -days 200 -extfile ca.cnf -extensions v3_leaf -out leaf.pem});
# an unrelated root for a store that trusts nothing in this chain
sh(qq{req -x509 -newkey rsa:2048 -nodes -keyout other.key -out other.pem -days 3000 -subj "/O=Acme Test/CN=Acme Unrelated Root" -extensions v3_ca -config ca.cnf});

put( 'trust/both.pem',    get('new.pem') . get('old.pem') );    # a browser store that has the new root (and the old one)
put( 'trust/oldonly.pem', get('old.pem') );                     # a store from before the new root
put( 'cust/other.pem', get('other.pem') );
# a store is used only when the web server user cannot write it: seal both
main::seal_trust( "$d/trust", "$d/cust" );
put( 'cache/old.pem',  get('old.pem') );                    # the CA cache completes the bundle to the old root
my $bundle = get('leaf.pem') . get('sub.pem') . get('cross.pem');

sub decode
{
    my ( $input, $chrome ) = @_;
    put( 't.cfg', "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nCONV_TMP = $d/tmp\nTRUSTED_CA_DIR = $d/none\n"
                . "MOZILLA_CA = $d/trust/both.pem\nCHROME_CA = $d/trust/$chrome\nCUSTOMER_TRUSTED_CA_DIR = $d/cust\n" );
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
sub cell { my ( $h, $label ) = @_; return $h =~ m{<th>\Q$label\E</th><td>(.*?)</td>}s ? $1 : '' }

my $h = decode( $bundle, 'both.pem' );
plan skip_all => 'the tool did not render a trust section here' unless $h =~ /Trust verification/ && $h =~ /Chrome Root Store/;

#--- 1. the trust table: where each store ends -----------------------------------
for my $st ( 'Mozilla (CCADB)', 'Chrome Root Store' )
{
    my $c = cell( $h, $st );
    like( $c, qr{>TRUSTED</span>}, "$st: TRUSTED" );
    like( $c, qr{chain ends at this store&#39;s own root &quot;Acme New Root R1&quot;; cross-certificate #3 in the input and the chain above it are ignored},
          "$st: ends at its own root and ignores cross-certificate #3" );
}
like(   cell( $h, 'Customer / Enterprise' ), qr{>UNTRUSTED</span>}, 'a store without the root: UNTRUSTED' );
unlike( cell( $h, 'Customer / Enterprise' ), qr{chain ends at},     'and no "chain ends at" line' );

#--- 2. the caution under the table ----------------------------------------------
unlike( $h, qr{<div class="conv-caution">Browser distrust:}, 'no red browser-distrust warning: every browser store trusts the certificate' );
like( $h, qr{<div class="conv-caution conv-caution--warn"><strong>&#9888; The input contains a cross-certificate\. Browsers ignore it and the chain above it\.</strong>},
      'caution: the headline says what browsers do' );
like( $h, qr{The chain as supplied:</strong> Certificate #3 &quot;Acme New Root R1&quot; is not the self-signed root of that name\. It is a cross-certificate issued by &quot;\Q$OLD\E&quot;},
      'caution: names the cross-certificate and its issuer' );
like( $h, qr{What a browser does:</strong> It has the self-signed root &quot;Acme New Root R1&quot; in its own store, ends the chain there and ignores certificate #3 and everything above it},
      'caution: the browser ends at its own root' );
like( $h, qr{Who uses the supplied chain:</strong> Only a client that does not have the self-signed root &quot;Acme New Root R1&quot;\. On that path this applies: &quot;\Q$OLD\E&quot; ${\ ( $FULL ? "is distrusted for TLS in Chrome/Mozilla as of $OFF" : 'has a Chrome SCTNotAfter date of' ) }},
      'caution: the verdict of the supplied path (' . ( $FULL ? 'full distrust' : "Chrome's SCTNotAfter" ) . ')' );

#--- 3. the chain diagram and the text chain -------------------------------------
my ($mm) = $h =~ m{<pre class="mermaid">\n(.*?)</pre>}s;
ok( defined $mm, 'chain diagram source found' ) or $mm = '';
like( $mm, qr{^  c3\("3: Acme New Root R1 \(intermediate CA, cross-certificate\)"\)$}m, 'diagram: certificate #3 is an intermediate CA and a cross-certificate' );
like( $mm, qr{^  c2\("2: Acme Issuing CA \(intermediate CA\)"\)$}m, 'diagram: the issuing CA is an intermediate CA only' );
# the card of the certificate says the same
my $pill = qr{<span class="cert-index pill-intermediate">Intermediate-CA</span><span class="cert-index pill-intermediate" title="It has the name and the key of the root &quot;Acme New Root R1&quot; of the trust stores \(Mozilla / Chrome\), but is issued by another CA\. A browser that has the root ignores this certificate and what is above it\.">Cross-certificate</span>};
like( $h, qr{<span class="cert-index">Certificate #3</span>$pill}, 'card of certificate #3: the mark "Cross-certificate" beside "Intermediate-CA", with the root and the stores' );
like( $h, qr{<span class="cert-index">Certificate #2</span><span class="cert-index pill-intermediate">Intermediate-CA</span><span class="cn">}, 'card of the issuing CA: "Intermediate-CA" alone' );
is( scalar( () = $h =~ /">Cross-certificate<\/span>/g ), 1, 'one card has the mark' );
like( $mm, qr{^  t3\("Acme New Root R1 \(self-signed root in the trust stores: Mozilla / Chrome\) - browsers end here"\)$}m,
      'diagram: the stores\' own root is a node of its own, with the stores that hold it' );
like( $mm, qr{^  c2 -->\|issued by\| t3$}m, 'diagram: the issuing CA leads to the store root' );
like( $mm, qr{^  c2 -->\|issued by\| c3$}m, 'diagram: and to the cross-certificate' );
like( $mm, qr{^  c3 -\.->\|issued by - only for clients without the root\| c4$}m, 'diagram: the way up from the cross-certificate is dashed' );
like( $mm, qr{^  class t3 storeroot;$}m, 'diagram: the store root has its own style' );
like( $h, qr{A <strong>cross-certificate</strong> has the name and the key of a root, but is issued by another CA\.}, 'diagram: the legend explains it' );
like( $h, qr{#1 www\.acme\.com -&gt; #2 Acme Issuing CA -&gt; #3 Acme New Root R1 -&gt; #4 \Q$OLD\E  \[complete -&gt; self-signed root; the chain as supplied, completed with #4 from the CA cache\]},
      'text chain: the chain as supplied, and what was added to it' );
like( $h, qr{#1 www\.acme\.com -&gt; #2 Acme Issuing CA -&gt; Acme New Root R1 \(self-signed root in the trust stores\)  \[the path browsers use: they have this root and ignore the cross-certificate #3 and what is above it\]},
      'text chain: the path browsers use' );

#--- 4. a Chrome store without the new root: Chrome does follow the supplied chain -
{
    my $o = decode( $bundle, 'oldonly.pem' );
    my $c = cell( $o, 'Chrome Root Store' );
    like( $c, $FULL ? qr{>DISTRUSTED</span>} : qr{>DISTRUSTED\?? \([^)]*Chrome[^)]*\)</span>}, 'Chrome store without the new root: DISTRUSTED' );
    like( $c, qr{chain ends at this store&#39;s own root &quot;\Q$OLD\E&quot;}, 'and its row says that it ends at the old root' );
    like( cell( $o, 'Mozilla (CCADB)' ), qr{own root &quot;Acme New Root R1&quot;; cross-certificate #3}, 'Mozilla still ends at the new root' );
    like( $o, qr{<div class="conv-caution">Browser distrust: &quot;\Q$OLD\E&quot;}, 'the red browser-distrust warning is shown' );
    like( $o, qr{more than one trust path}, 'with the fork advisory' );
    unlike( $o, qr{conv-caution--warn}, 'and not the cross-certificate caution' );
}

#--- 5. without the cross-certificate nothing of this appears ----------------------
{
    # the CA cache has learned the cross-certificate from the decodes above and
    # would complete the chain with it; start from the cache as it was
    opendir my $dh, "$d/cache" or die; unlink map { "$d/cache/$_" } grep { !/^\./ } readdir $dh; closedir $dh;
    put( 'cache/old.pem', get('old.pem') );
    my $o = decode( get('leaf.pem') . get('sub.pem'), 'both.pem' );
    like(   cell( $o, 'Chrome Root Store' ), qr{>TRUSTED</span><br><span class="rev-detail">chain ends at this store&#39;s own root &quot;Acme New Root R1&quot;</span>},
            'leaf + issuing CA only: ends at the root, nothing ignored' );
    unlike( $o, qr{conv-caution--warn},   'no cross-certificate caution' );
    unlike( $o, qr{cross-certificate}i,   'no cross-certificate anywhere on the page, also not as a mark of a card' );
}

#--- 6. the cross-certificate is not in the input: the CA cache completed the chain with it
# The texts must not call it a certificate of the input then.
{
    opendir my $dh, "$d/cache" or die; unlink map { "$d/cache/$_" } grep { !/^\./ } readdir $dh; closedir $dh;
    put( 'cache/old.pem',   get('old.pem') );
    put( 'cache/cross.pem', get('cross.pem') );
    my $o = decode( get('leaf.pem') . get('sub.pem'), 'both.pem' );
    like( cell( $o, 'Chrome Root Store' ), qr{own root &quot;Acme New Root R1&quot;; cross-certificate #3 from the CA cache and the chain above it are ignored},
          'cross-certificate from the CA cache: the row says where it comes from' );
    unlike( $o, qr{cross-certificate #3 in the input}, '... and does not call it a certificate of the input' );
    like( $o, qr{<strong>&#9888; The chain was completed with a cross-certificate from the CA cache\. Browsers ignore it and the chain above it\.</strong>},
          '... the caution says that the tool added it' );
    unlike( $o, qr{The input contains a cross-certificate}, '... not that the input contains it' );
    like( $o, qr{What to do:</strong> Certificate #3 is not part of the input: the tool added it \(from the CA cache\)\. Nothing to do\.},
          '... and there is nothing to remove from a bundle' );
    like( $o, qr{<span class="cert-index">Certificate #3</span><span class="cert-index pill-intermediate">Intermediate-CA</span><span class="cert-index pill-intermediate" title="[^"]*">Cross-certificate</span><span class="cert-index pill-cached">Cached</span>},
          '... its card, added from the cache, has the mark too' );
    like( $o, qr{^  c3\("3: Acme New Root R1 \(intermediate CA, cross-certificate, from cache\)"\)$}m, '... and the diagram names the role, the kind and the source' );
}

#--- 6b. the cross-certificate and the root itself in the input -------------------------
# The certificate is a cross-certificate all the same. The root is one of the
# certificates, so none is drawn beside it, and the short sentence explains the word.
{
    opendir my $dh, "$d/cache" or die; unlink map { "$d/cache/$_" } grep { !/^\./ } readdir $dh; closedir $dh;
    put( 'cache/old.pem', get('old.pem') );
    my $o = decode( $bundle . get('new.pem'), 'both.pem' );
    like( $o, qr{^  c\d\("\d: Acme New Root R1 \(intermediate CA, cross-certificate\)"\)$}m, 'with the root in the input: still named a cross-certificate in the diagram' );
    unlike( $o, qr{^  t\d\("}m, '... and no root of the stores is drawn beside it' );
    is( scalar( () = $o =~ /">Cross-certificate<\/span>/g ), 1, '... one card has the mark' );
    like( $o, qr{<p class="rev-detail">A cross-certificate has the name and the key of a root, but is issued by another CA\. A browser that has the root ends the chain there and ignores the cross-certificate and what is above it, which only serves clients without the root\.</p>},
          '... and the word is explained in one sentence' );
    unlike( $o, qr{The node with the thick border}, '... without the sentence on a node that is not drawn' );
}

#--- a server certificate alone: what the CA cache added is said once, with all numbers ----
{
    put( "cache/$_.pem", get("$_.pem") ) for qw(sub new);
    like( decode( get('leaf.pem'), 'both.pem' ), qr{<li><span class="v-mono">#1 www\.acme\.com -&gt; #2 Acme Issuing CA -&gt; #3 Acme New Root R1  \[complete -&gt; self-signed root; completed with #2, #3 from the CA cache\]</span></li>},
          'text chain: one certificate, completed from the cache' );
}

#--- the government ratings name the certificates, and a cross-certificate as such ---------
SKIP: {
    skip 'Crypt::X509 not installed', 20 unless eval { require Crypt::X509; require MIME::Base64; 1 };
    our ( %SIG_ALG_PARTS, %STORE, %REQ_CROSS, $REQ_ROOT_KEYS );
    main::load_decls( '%SIG_ALG_PARTS', map { "sub $_" } qw(_gov_cert_facts _cross_cert _cross_root_absent _cross_cert_title _spki_fp _spki_from_cert_der _self_signed
        cert_is_ca _bc_is_ca _extensions_der _tlv _fp _cn_of_der) );
    my $der = sub { my ($b) = get( $_[0] ) =~ /-----BEGIN CERTIFICATE-----(.*?)-----END/s; return MIME::Base64::decode_base64($b) };
    no warnings qw(redefine once);
    local *main::_spki_info       = sub { return { type => 'RSA', bits => 2048 } };
    my %label = ( Mozilla => 'Mozilla (CCADB)', Chrome => 'Chrome Root Store', Customer => 'Customer / Enterprise' );   # as the tool names them
    local *main::trust_stores     = sub { return map { { label => $label{$_}, path => $_ } } sort keys %STORE };
    local *main::trust_store_ders = sub { return $STORE{ $_[0] } };
    # the stores of a request are read once: a test that changes them starts a new request
    my $stores = sub { %STORE = @_; %REQ_CROSS = (); $REQ_ROOT_KEYS = undef };
    my @chain = map { $der->("$_.pem") } qw(leaf sub cross old);
    $stores->( Mozilla => [ $der->('new.pem') ] );
    my ( $keys, $sigs, $of ) = _gov_cert_facts( \@chain );
    is_deeply( $of->{key}, { 'RSA-2048' => '#1, #2, #3 cross-certificate, #4' }, 'ratings: the keys with the numbers of their certificates' );
    is_deeply( $of->{csig}, { 'RSA-PKCS1-SHA-256' => '#1, #2, #3 cross-certificate' }, '... the signatures without the one of the root itself' );
    is_deeply( ( _gov_cert_facts( [ @chain, $der->('new.pem') ] ) )[2]{csig}, { 'RSA-PKCS1-SHA-256' => '#1, #2, #3 cross-certificate' },
               '... a cross-certificate also when the server sends the root with it' );
    $stores->( Mozilla => [ $der->('other.pem') ] );
    is_deeply( ( _gov_cert_facts( \@chain ) )[2]{csig}, { 'RSA-PKCS1-SHA-256' => '#1, #2, #3' }, '... no cross-certificate when no store has that root' );

    # _cross_cert: the one place that decides it
    $stores->( Mozilla => [ $der->('new.pem'), $der->('old.pem') ], Chrome => [ $der->('new.pem') ], Customer => [ $der->('other.pem') ] );
    my $x = _cross_cert( $der->('cross.pem') );
    is( ref $x, 'HASH', '_cross_cert: the cross-certificate' );
    is( $x->{cn}, 'Acme New Root R1', '... the root it stands for' );
    is_deeply( $x->{stores}, [qw(Chrome Mozilla)], '... the stores that hold the root, each once and by their short names' );
    is( scalar @{ $x->{roots} }, 2, '... and its certificates there' );
    is( _cross_cert($_->[0]), undef, "_cross_cert: $_->[1] is none" )
        for [ $der->('leaf.pem'), 'a server certificate' ], [ $der->('sub.pem'), 'a CA below the root' ], [ $der->('new.pem'), 'the root itself' ],
            [ $der->('old.pem'), 'another root' ], [ 'no certificate', 'something that is no certificate' ], [ '', 'nothing' ], [ undef, 'no value' ];
    is( _cross_cert_title($x), 'It has the name and the key of the root "Acme New Root R1" of the trust stores (Chrome / Mozilla), but is issued by another CA. '
        . 'A browser that has the root ignores this certificate and what is above it.', '_cross_cert_title: the text behind the mark' );
    # a store that holds the very certificate holds an anchor, not the root of a cross-certificate
    $stores->( Customer => [ $der->('cross.pem') ] );
    is( _cross_cert( $der->('cross.pem') ), undef, '_cross_cert: a store that holds this very certificate does not make it one' );
    $stores->( Customer => [ $der->('cross.pem') ], Mozilla => [ $der->('new.pem') ] );
    is_deeply( _cross_cert( $der->('cross.pem') )->{stores}, ['Mozilla'], '... the root in another store does' );
    $stores->();
    is( _cross_cert( $der->('cross.pem') ), undef, '_cross_cert: without trust stores none is found' );
    # the root as far as it is not among the certificates shown
    $stores->( Mozilla => [ $der->('new.pem') ] );
    $x = _cross_cert( $der->('cross.pem') );
    is_deeply( _cross_root_absent( $x, {} ), { cn => 'Acme New Root R1', stores => ['Mozilla'] }, '_cross_root_absent: the root is not shown: its name and stores' );
    is( _cross_root_absent( $x, { lc _fp( $der->('new.pem') ) => 1 } ), undef, '... the root is among the certificates: nothing to add' );
    is( _cross_root_absent( undef, {} ), undef, '... no cross-certificate' );
    my $src = main::tool_src();
    like( $src, qr/^\%REQ_CROSS = \(\); \$REQ_ROOT_KEYS = undef;/m, 'what was found is forgotten with every request (mod_perl)' );
    unlike( $src, qr/_store_roots_for/, 'the chain and the ratings no longer decide it on their own' );
    like( $src, qr/^sub render_chain\b.*?my \$x = _cross_cert\( \$m->\{der\} \) or next;/ms, 'the chain asks _cross_cert' );
    like( $src, qr/^sub _gov_cert_facts\b.*?_cross_cert\( \$ders->\[\$_\] \)/ms, '... the ratings too' );
    like( $src, qr/^sub decode_one\b.*?my \$cross = \$is_intermediate \? _cross_cert\(\$der\) : undef;/ms, '... and the card' );
}

done_testing();
