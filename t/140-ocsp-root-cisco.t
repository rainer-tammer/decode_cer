#!/usr/bin/env perl
#
# t/140-ocsp-root-cisco.t - two answers that said too little.
#
# 1. OCSP: the root from a trust store. The check hands openssl the chain from
#    the issuer up to a self-signed root; without the root every answer reads
#    "unknown". find_issuer_der() looks at the input, the CA cache and the
#    customer directory. A root of a public store is in the cache only when the
#    primer put it there (prime_trust.pl --no-cache, or a bundle installed by
#    hand, leave it out). _trust_issuer_der() now takes it from the trust
#    stores in that case.
#
# 2. Cisco tile: a configuration without a certificate. The page said "No PEM
#    block found" and listed PEM headers, which says nothing about a device
#    configuration. It now says what the tool looks for and which command
#    prints it.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();

#--- 1. _trust_issuer_der ----------------------------------------------------------------------------
like( $src, qr/my \$issuer_der = find_issuer_der\( \$cert_der, \$known \);\s+\$issuer_der = _trust_issuer_der\(\$cert_der\) unless defined \$issuer_der;/,
      '_ocsp_do: the immediate issuer comes from a trust store when nothing else has it' );
like( $src, qr/my \$up = find_issuer_der\( \$cur, \$known \);[\s\S]{0,300}?\$up = _trust_issuer_der\(\$cur\) unless defined \$up;/,
      '_ocsp_do: and so does each certificate above it, up to the root' );

SKIP: {
    my $o = find_openssl();
    skip 'openssl not found', 14 unless $o;
    skip 'Crypt::X509 or MIME::Base64 not installed', 14 unless eval { require Crypt::X509; require MIME::Base64; 1 };
    my $d = File::Temp::tempdir( CLEANUP => 1 );
    my $put = sub { my ( $n, $t ) = @_; open my $f, '>', "$d/$n" or die; print $f $t; close $f; "$d/$n" };
    my $quiet = sub { my @c = @_; my $pid = fork(); return 1 unless defined $pid;
                      if ( !$pid ) { open STDOUT, '>', '/dev/null'; open STDERR, '>', '/dev/null'; exec @c; exit 127 }
                      waitpid $pid, 0; return $? };
    my $ca_cnf = sub { "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=$_[0]\nO=Acme\n"
                     . "[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n" };
    $put->( 'root.cnf',   $ca_cnf->('Acme Root') );
    $put->( 'legacy.cnf', $ca_cnf->('Acme Legacy Root') );
    $put->( 'int.cnf',    "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=Acme Issuing CA\nO=Acme\n" );
    $put->( 'ca.ext',     "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n" );
    my $ok = 1;
    for my $n (qw(root legacy))
    {
        $ok &&= $quiet->( $o, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$d/$n.key", '-out', "$d/$n.crt",
                          '-days', '3', '-config', "$d/$n.cnf", '-sha256' ) == 0;
    }
    # the intermediate, signed by the root
    $ok &&= $quiet->( $o, 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$d/int.key", '-out', "$d/int.csr", '-config', "$d/int.cnf" ) == 0;
    $ok &&= $quiet->( $o, 'x509', '-req', '-in', "$d/int.csr", '-CA', "$d/root.crt", '-CAkey', "$d/root.key", '-CAcreateserial',
                      '-out', "$d/int.crt", '-days', '2', '-sha256', '-extfile', "$d/ca.ext" ) == 0;
    # a cross-certificate: name and key of the root, signed by the legacy root
    $ok &&= $quiet->( $o, 'req', '-new', '-key', "$d/root.key", '-out', "$d/cross.csr", '-config', "$d/root.cnf" ) == 0;
    $ok &&= $quiet->( $o, 'x509', '-req', '-in', "$d/cross.csr", '-CA', "$d/legacy.crt", '-CAkey', "$d/legacy.key", '-CAcreateserial',
                      '-out', "$d/cross.crt", '-days', '2', '-sha256', '-extfile', "$d/ca.ext" ) == 0;
    skip 'openssl could not make the test certificates', 14 unless $ok;
    my $der = sub { my $pem = do { local $/; open my $f, '<', "$d/$_[0].crt" or die; <$f> };
                    my ($b) = $pem =~ /-----BEGIN CERTIFICATE-----(.*?)-----END/s; MIME::Base64::decode_base64($b) };
    my %D = map { $_ => $der->($_) } qw(root legacy int cross);

    main::load_decls( map { "sub $_" } qw/_trust_issuer_der find_issuer_candidates _cert_subj_ski _self_signed _fp _dnkey/ );
    our ( $HAVE_PK, %REQ_SUBJ_SKI ) = (1);
    our ( @STORES, %STORE );                         # what the stand-ins of the store routines return
    no warnings 'redefine', 'once';
    local *main::trust_stores        = sub { @STORES };
    local *main::trust_store_ders    = sub { my $p = shift; die "unreadable\n" if $p eq 'broken'; return $STORE{$p} };
    local *main::ca_cache_list       = sub { [] };                                   # the cache holds nothing
    local *main::customer_trust_ders = sub { [] };
    local *main::cert_is_ca          = sub { 1 };
    # who signed whom, by construction (the signature check has its own tests)
    my %signed = ( "$D{int}|$D{root}" => 1, "$D{int}|$D{cross}" => 1, "$D{cross}|$D{legacy}" => 1 );
    local *main::cert_signed_by      = sub { $signed{"$_[0]|$_[1]"} ? 1 : 0 };
    my $name = sub { my $x = shift; return 'undef' unless defined $x; for ( sort keys %D ) { return $_ if $D{$_} eq $x } return 'other' };

    @STORES = ( { key => 'mozilla', path => 'm' } );
    %STORE  = ( m => [ $D{legacy}, $D{root} ] );
    is( $name->( _trust_issuer_der( $D{int} ) ), 'root', 'the root of the intermediate is found in the trust store' );
    is( $name->( _trust_issuer_der( $D{root} ) ), 'undef', 'a self-signed certificate has no issuer to look for' );
    is( $name->( _trust_issuer_der( $D{cross} ) ), 'legacy', 'the issuer of a cross-certificate is found as well' );

    %STORE = ( m => [ $D{cross}, $D{root} ] );
    is( $name->( _trust_issuer_der( $D{int} ) ), 'root', 'a self-signed issuer is preferred to a cross-certificate that stands before it' );
    %STORE = ( m => [ $D{cross} ] );
    is( $name->( _trust_issuer_der( $D{int} ) ), 'cross', 'with no self-signed one the first issuer is returned' );
    %STORE = ( m => [ $D{legacy} ] );
    is( $name->( _trust_issuer_der( $D{int} ) ), 'undef', 'a store that does not hold the issuer: undef' );

    @STORES = ( { key => 'mozilla', path => 'broken' }, { key => 'chrome', path => 'empty' }, { key => 'apple', path => 'a' } );
    %STORE  = ( empty => [], a => [ $D{root} ] );
    is( $name->( eval { _trust_issuer_der( $D{int} ) } ), 'root', 'a store that cannot be read and an empty one are passed over' );
    is( $@, '', '... without a die' );
    @STORES = ( { key => 'mozilla', path => 'x' }, { key => 'chrome', path => 'y' } );
    %STORE  = ( x => [ $D{cross} ], y => [ $D{root} ] );
    is( $name->( _trust_issuer_der( $D{int} ) ), 'root', 'a self-signed issuer in a later store wins over a cross-certificate in an earlier one' );
    @STORES = ();
    is( $name->( _trust_issuer_der( $D{int} ) ), 'undef', 'no usable store: undef' );

    @STORES = ( { key => 'mozilla', path => 'm' } );
    %STORE  = ( m => [ $D{root} ] );
    is( $name->( _trust_issuer_der(undef) ), 'undef', 'no certificate: undef' );
    is( $name->( _trust_issuer_der('') ),    'undef', 'an empty one: undef' );
    is( $name->( _trust_issuer_der('this is no DER') ), 'undef', 'something that is no certificate: undef' );
    { local $HAVE_PK = 0; is( $name->( _trust_issuer_der( $D{int} ) ), 'undef', 'without the signature modules nothing is returned' ); }
}

#--- 2. the Cisco tile, a configuration without a certificate ------------------------------------------
{
    like( $src, qr/elsif \( \$REQ_TOOL eq 'cisco' \)\s+\{[\s\S]{0,900}?No certificate found in this Cisco \}\s+\. qq\{configuration\./,
          'the page has a message of its own for the Cisco tile' );
    my ($m) = $src =~ /(No certificate found in this Cisco \}.*?prints them\.<\/div>)/s;
    ok( defined $m, '... found' ) or $m = '';
    $m =~ s/\}\s+\. qq\{//g;
    like( $m, qr/crypto pki certificate chain &lt;name&gt;/, '... it names the block of IOS' );
    like( $m, qr/ASA and older IOS: <code>crypto ca certificate chain<\/code>/, '... and the one of ASA and older IOS' );
    like( $m, qr/show running-config brief/, '... the command that leaves the certificates out' );
    like( $m, qr/<code>show running-config<\/code> or <code>more system:running-config<\/code>/, '... and the two that print them' );
}
BEGIN { $main::RT = eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; require Crypt::Digest; 1 } ? 1 : 0; }
SKIP: {
    skip 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX) not installed', 8 unless $main::RT;
    my $w = File::Temp::tempdir( CLEANUP => 1 );
    mkdir "$w/$_" for qw(cache crl tmp);
    chmod 0700, "$w/tmp";
    { open my $c, '>', "$w/t.cfg" or die; print $c "CA_CACHE = $w/cache\nCRL_CACHE = $w/crl\nCONV_TMP = $w/tmp\n"; close $c; }
    my $cfg = "hostname rtr01\n!\ninterface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n!\n"
            . "crypto pki trustpoint TP-self-signed-1\n enrollment selfsigned\n!\nline vty 0 4\n transport input ssh\n!\nend\n";
    my $run = sub { my @f = @_; return scalar main::cgi_run( 'POST', [@f], cfg => "$w/t.cfg", dir => $w ) };

    # the fields of the Cisco form: p_cisco (hidden), p_ciscotext, p_ciscobtn
    my @form = ( [ p_cisco => 1 ], [ p_ciscobtn => 'Extract' ] );
    my $p = $run->( @form, [ p_ciscotext => $cfg ] );
    like( $p, qr/<div class="login-notice">No certificate found in this Cisco configuration\./, 'Cisco tile, a configuration without certificates: the Cisco message' );
    like( $p, qr/crypto pki certificate chain &lt;name&gt;/, '... with what the tool looks for' );
    unlike( $p, qr/No PEM block found in the input/, '... and not the PEM message' );
    unlike( $p, qr/-----BEGIN CERTIFICATE REQUEST-----/, '... nor its list of PEM headers' );

    $p = $run->( @form, [ p_ciscotext => "just some text\nwith no configuration in it\n" ] );
    like( $p, qr/No certificate found in this Cisco configuration\./, 'Cisco tile, other text: the Cisco message as well' );

    $p = $run->( [ p_cert => $cfg ] );
    like( $p, qr/No PEM block found in the input/, 'the same text in the Decode box: the PEM message, as before' );
    unlike( $p, qr/No certificate found in this Cisco configuration/, '... not the Cisco one' );

    $p = $run->( [ tool => 'cisco' ] );
    unlike( $p, qr/No certificate found in this Cisco configuration/, 'the empty Cisco form shows no message' );
}

done_testing;
