#
# t/92-crl-prime.t - the contract between prime_trust.pl --crl and the web tool.
#
# The primer writes a hex-keyed CRL index ({ list => { HEXSERIAL => revdate|1 },
# fmt => 'hex' }). The web tool's crl_status() looks a certificate up with
# _serial_to_hexnorm($decimal_serial). This test pins that the key the primer
# derives from the "openssl crl -text" serial equals the key the web tool looks
# up, so a primed index actually answers a revocation query.
#
# It also covers _crl_manifest_add() (the decode_cer side that feeds the primer
# the CRL URLs seen on submitted certs).
#
use strict;
use warnings;
use Test::More;
use FindBin ();
use File::Spec ();
use File::Temp ();

require "$FindBin::Bin/testlib.pl";

main::load_decls( 'sub _hexnorm', 'sub _serial_to_hexnorm', 'sub _crl_manifest_add' );

# The primer's key derivation, lifted verbatim from prime_trust.pl _crl_index_der:
# openssl prints the serial in hex; uppercase it and strip leading zeros.
sub primer_key {
    my $hex = uc shift;          # the "Serial Number:" token from openssl -text
    $hex =~ s/^0+//;
    return length $hex ? $hex : '0';
}

# openssl -text prints the serial in hex; derive that token from a decimal serial.
sub hex_token {
    my $dec = shift;
    require Math::BigInt;
    ( my $h = Math::BigInt->new($dec)->as_hex ) =~ s/^-?0x//i;
    return $h;
}

#--- the key the primer stores == the key the web tool queries ----------------
my @serials = (
    '4096',                                         # 0x1000 (leading-zero-free)
    '255',                                          # 0xFF
    '16',                                           # 0x10
    '182174444303475839270076459274500926363',      # a real 128-bit Sectigo serial
    '1',
);
for my $dec (@serials) {
    my $stored = primer_key( hex_token($dec) );     # what prime_trust.pl writes
    my $query  = _serial_to_hexnorm($dec);          # what crl_status() looks up
    is( $stored, $query, "serial $dec: primer key == web-tool lookup key ($query)" );
}

#--- _hexnorm itself (shared normaliser) ----------------------------------------
is( _hexnorm('00FF'), 'FF', '_hexnorm strips leading zeros and uppercases' );
is( _hexnorm('0'),    '0',  '_hexnorm keeps a lone zero' );
is( _hexnorm('0000'), '0',  '_hexnorm collapses all-zero to 0' );

#--- _crl_manifest_add appends submitted CRL URLs for the primer ----------------
{
    no warnings 'once';
    my $tmp = File::Temp->new( SUFFIX => '.manifest' );
    $main::CRL_URL_MANIFEST     = "$tmp";
    $main::CRL_URL_MANIFEST_MAX = 2_000_000;

    _crl_manifest_add( 'http://crl.example/a.crl', 'https://crl.example/b.crl',
                       'ldap://skip.example/c',      'not-a-url' );
    _crl_manifest_add( 'http://crl.example/d.crl' );

    open my $fh, '<', "$tmp" or die "reopen manifest: $!";
    my @lines = <$fh>; close $fh;
    chomp @lines;
    is_deeply( \@lines,
        [ 'http://crl.example/a.crl', 'https://crl.example/b.crl',
          'http://crl.example/d.crl' ],
        'manifest keeps only http(s) URLs, in order, across appends' );
}

#--- manifest size cap stops runaway growth -------------------------------------
{
    no warnings 'once';
    my $tmp = File::Temp->new( SUFFIX => '.manifest' );
    print {$tmp} ( 'x' x 100 ), "\n"; $tmp->flush;
    $main::CRL_URL_MANIFEST     = "$tmp";
    $main::CRL_URL_MANIFEST_MAX = 50;                # already over the cap
    _crl_manifest_add('http://crl.example/should-not-be-added.crl');
    open my $fh, '<', "$tmp" or die $!;
    local $/; my $body = <$fh>; close $fh;
    unlike( $body, qr/should-not-be-added/,
            'no append once the manifest passes CRL_URL_MANIFEST_MAX' );
}

#--- _crl_manifest_feed: where an address comes from ---------------------------
# The web tool writes every CRL address of a checked certificate into the
# manifest. When the certificate leads to a CA of a trust store (the customer
# store or a public one) the address gets the word "trusted-ca": it was written
# by a CA the administrator trusts, not by whoever uploaded the certificate.
# prime_trust.pl then fetches it from an internal host too, also where
# LOCAL_NETWORK is set and does not cover that host. An internal CA in the
# customer store is the case: the validity of its certificates can be checked
# without a list of the internal networks.
{
    no warnings qw(once redefine);
    main::load_decls('sub _crl_manifest_feed');
    our ( $HAVE_PK, @REQ_CERT_DERS ) = (1);
    my %anchored = ( 'LEAF-OF-INTERNAL-CA' => 1, 'SELF-MADE' => 0 );
    my @asked;
    local *main::_leads_to_trusted_ca = sub { push @asked, [@_]; die "broken\n" if $_[0] eq 'BREAKS'; return $anchored{ $_[0] } };
    my $tmp = File::Temp->new( SUFFIX => '.manifest' );
    $main::CRL_URL_MANIFEST     = "$tmp";
    $main::CRL_URL_MANIFEST_MAX = 2_000_000;
    my $lines = sub { open my $fh, '<', "$tmp" or die $!; my @l = <$fh>; close $fh; chomp @l; truncate "$tmp", 0; return \@l };

    _crl_manifest_feed( 'LEAF-OF-INTERNAL-CA', 'http://pki.corp.acme.com/issuing.crl', 'http://10.20.30.40/issuing.crl' );
    is_deeply( $lines->(), [ 'http://pki.corp.acme.com/issuing.crl trusted-ca', 'http://10.20.30.40/issuing.crl trusted-ca' ],
               'a certificate that leads to a CA of a trust store: its addresses are marked, an internal one too' );
    is( $asked[-1][1], \@REQ_CERT_DERS, '... judged against the certificates of the request' );
    _crl_manifest_feed( 'SELF-MADE', 'http://10.20.30.40/admin?do=1', 'http://crl.acme.com/x.crl' );
    is_deeply( $lines->(), [ 'http://10.20.30.40/admin?do=1', 'http://crl.acme.com/x.crl' ],
               'a certificate that leads to no trusted CA: the addresses are written without the mark (the primer judges them)' );

    # an address cannot carry the mark in, nor break the line
    @asked = ();
    _crl_manifest_feed( 'SELF-MADE', 'http://10.1.1.1/a.crl trusted-ca', "http://10.1.1.1/b.crl\ntrusted-ca", "http://10.1.1.1/c.crl\ttrusted-ca",
                        'http://user:pw@10.1.1.1/d.crl', "http://10.1.1.1/\x{e4}.crl", 'ldap://10.1.1.1/e', '', undef, 'http://10.1.1.1/ok%20trusted-ca' );
    is_deeply( $lines->(), ['http://10.1.1.1/ok%20trusted-ca'],
               'an address with a blank, a line break, a tab, a user name or a character outside ASCII is not written; an encoded blank is part of the address' );
    _crl_manifest_feed( 'LEAF-OF-INTERNAL-CA', 'http://user@10.1.1.1/d.crl' );
    is_deeply( $lines->(), [], 'a user name is not written for a trusted certificate either' );

    @asked = ();
    _crl_manifest_feed( 'LEAF-OF-INTERNAL-CA', 'ldap://10.1.1.1/e' );
    is( scalar @asked, 0, 'no usable address: the chain is not walked at all' );
    _crl_manifest_feed( 'BREAKS', 'http://10.2.2.2/a.crl' );
    is_deeply( $lines->(), ['http://10.2.2.2/a.crl'], 'the walk fails: the address is written without the mark, and nothing dies' );
    { local $HAVE_PK = 0; _crl_manifest_feed( 'LEAF-OF-INTERNAL-CA', 'http://10.2.2.2/b.crl' ); }
    is_deeply( $lines->(), ['http://10.2.2.2/b.crl'], 'without the signature modules no certificate counts as trusted' );
    { local $main::CRL_URL_MANIFEST = ''; _crl_manifest_feed( 'LEAF-OF-INTERNAL-CA', 'http://10.2.2.2/c.crl' ); }
    is_deeply( $lines->(), [], 'no manifest configured: nothing is written' );

    # the writer takes the two forms and nothing else
    _crl_manifest_add( 'http://a.acme.com/1.crl', 'http://a.acme.com/2.crl trusted-ca', 'http://a.acme.com/3.crl trusted-ca more',
                       'http://a.acme.com/4.crl  trusted-ca', 'http://a.acme.com/5.crl other-word', 'trusted-ca', "http://a.acme.com/6.crl\nhttp://10.0.0.1/x trusted-ca" );
    is_deeply( $lines->(), [ 'http://a.acme.com/1.crl', 'http://a.acme.com/2.crl trusted-ca' ], '_crl_manifest_add: an address, or an address and the mark; anything else is dropped' );

    # the two programs agree on the format: what the web tool writes, the primer reads
  SKIP: {
        my $pt = "$FindBin::Bin/../prime_trust.pl";
        skip 'prime_trust.pl not found', 4 unless -f $pt;
        my $psrc = do { open my $f, '<', $pt or die $!; local $/; <$f> };
        my ($harvest) = $psrc =~ /^(sub _crl_harvest_urls\b.*?^\})/sm;
        my ($openreg) = $psrc =~ /^(sub _open_regular\b.*?^\})/sm;
        skip 'primer routines not found', 4 unless $harvest && $openreg;
        _crl_manifest_feed( 'LEAF-OF-INTERNAL-CA', 'http://10.20.30.40/issuing.crl' );
        _crl_manifest_feed( 'SELF-MADE', 'http://10.20.30.40/admin?do=1', 'http://10.20.30.40/issuing.crl' );
        {
            package PT92;
            our ( %CRL_URL_SRC, %CRL_URL_TRUSTED, %CRLCFG, $dir ) = ();
            $dir = '';
            %CRLCFG = ( CRL_URL_MANIFEST => "$tmp" );
            eval "no strict 'vars'; $openreg\n$harvest\n1" or die "load primer subs: $@";      ## no critic
        }
        my @u = PT92::_crl_harvest_urls();
        is_deeply( \@u, [ 'http://10.20.30.40/issuing.crl', 'http://10.20.30.40/admin?do=1' ], 'the primer reads the lines the web tool wrote, each address once' );
        ok( $PT92::CRL_URL_TRUSTED{'http://10.20.30.40/issuing.crl'}, '... the address of the trusted certificate is marked' );
        ok( !$PT92::CRL_URL_TRUSTED{'http://10.20.30.40/admin?do=1'}, '... the one of the self-made certificate is not' );
        is( $PT92::CRL_URL_SRC{'http://10.20.30.40/admin?do=1'}, 'manifest', '... and both count as coming from the manifest' );
        $lines->();
    }
}

# the walk itself, with real certificates: a leaf under an internal CA whose root is an anchor, and a self-made one
SKIP: {
    my $o = find_openssl();
    skip 'openssl not found', 10 unless $o;
    skip 'Crypt::X509 or MIME::Base64 not installed', 10 unless eval { require Crypt::X509; require MIME::Base64; 1 };
    my $d = File::Temp::tempdir( CLEANUP => 1 );
    my $put = sub { my ( $n, $t ) = @_; open my $f, '>', "$d/$n" or die; print $f $t; close $f; "$d/$n" };
    my $quiet = sub { my @c = @_; my $pid = fork(); return 1 unless defined $pid;
                      if ( !$pid ) { open STDOUT, '>', '/dev/null'; open STDERR, '>', '/dev/null'; exec @c; exit 127 }
                      waitpid $pid, 0; return $? };
    $put->( 'root.cnf', "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=Acme Internal Root\nO=Acme\n"
                      . "[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n" );
    $put->( 'int.cnf',  "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=Acme Internal Issuing CA\nO=Acme\n" );
    $put->( 'leaf.cnf', "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=app01.corp.acme.com\nO=Acme\n" );
    $put->( 'evil.cnf', "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=app01.corp.acme.com\nO=Acme\n"
                      . "[v3]\nbasicConstraints=CA:FALSE\ncrlDistributionPoints=URI:http://10.20.30.40/admin?do=1\n" );
    $put->( 'int.ext',  "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n" );
    $put->( 'leaf.ext', "basicConstraints=CA:FALSE\nauthorityKeyIdentifier=keyid\ncrlDistributionPoints=URI:http://10.20.30.40/issuing.crl\n" );
    my $ok = 1;
    $ok &&= $quiet->( $o, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$d/root.key", '-out', "$d/root.crt", '-days', '3', '-config', "$d/root.cnf", '-sha256' ) == 0;
    $ok &&= $quiet->( $o, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$d/evil.key", '-out', "$d/evil.crt", '-days', '3', '-config', "$d/evil.cnf", '-sha256' ) == 0;
    for my $c ( [ 'int', 'root' ], [ 'leaf', 'int' ] )
    {
        my ( $n, $ca ) = @$c;
        $ok &&= $quiet->( $o, 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$d/$n.key", '-out', "$d/$n.csr", '-config', "$d/$n.cnf" ) == 0;
        $ok &&= $quiet->( $o, 'x509', '-req', '-in', "$d/$n.csr", '-CA', "$d/$ca.crt", '-CAkey', "$d/$ca.key", '-CAcreateserial',
                          '-out', "$d/$n.crt", '-days', '2', '-sha256', '-extfile', "$d/$n.ext" ) == 0;
    }
    skip 'openssl could not make the test certificates', 10 unless $ok;
    my $der = sub { my $pem = do { local $/; open my $f, '<', "$d/$_[0].crt" or die; <$f> };
                    my ($b) = $pem =~ /-----BEGIN CERTIFICATE-----(.*?)-----END/s; MIME::Base64::decode_base64($b) };
    my %D = map { $_ => $der->($_) } qw(root int leaf evil);

    no warnings qw(once redefine);
    main::load_decls( map { "sub $_" } qw/_crl_manifest_feed _leads_to_trusted_ca _trust_issuer_der find_issuer_candidates _cert_subj_ski _self_signed _fp _dnkey crl_urls_of/ );
    our ( $HAVE_PK, @REQ_CERT_DERS, %REQ_SUBJ_SKI ) = (1);
    our ( %ANCHOR, @CUSTOMER, @BUNDLE );                      # what the stand-ins of the store routines return
    local *main::ca_bundle_fps       = sub { \%ANCHOR };      # fingerprints of all trust stores
    local *main::ca_cache_list       = sub { [] };            # the CA cache holds nothing
    local *main::customer_trust_ders = sub { [@CUSTOMER] };   # the certificates of the customer store
    local *main::trust_stores        = sub { ( { key => 'mozilla', path => 'm' } ) };
    local *main::trust_store_ders    = sub { [@BUNDLE] };     # a public bundle
    local *main::cert_is_ca          = sub { 1 };
    my %signed = ( "$D{leaf}|$D{int}" => 1, "$D{int}|$D{root}" => 1 );      # by construction; the signature check has its own tests
    local *main::cert_signed_by      = sub { $signed{"$_[0]|$_[1]"} ? 1 : 0 };
    my $tmp = File::Temp->new( SUFFIX => '.manifest' );
    $main::CRL_URL_MANIFEST     = "$tmp";
    $main::CRL_URL_MANIFEST_MAX = 2_000_000;
    my $lines = sub { open my $fh, '<', "$tmp" or die $!; my @l = <$fh>; close $fh; chomp @l; truncate "$tmp", 0; return join ' | ', @l };
    my $urls  = sub { crl_urls_of( Crypt::X509->new( cert => $_[0] ) ) };
    is( join( ' ', $urls->( $D{leaf} ) ), 'http://10.20.30.40/issuing.crl', 'the test leaf names a CRL on an internal address' );

    # the internal root is in the customer store (the case this is for)
    %ANCHOR = ( lc _fp( $D{root} ) => 1 ); @CUSTOMER = ( $D{root} ); @BUNDLE = ();
    @REQ_CERT_DERS = ( $D{leaf}, $D{int} );
    _crl_manifest_feed( $D{leaf}, $urls->( $D{leaf} ) );
    is( $lines->(), 'http://10.20.30.40/issuing.crl trusted-ca', 'leaf and issuing CA in the request, the root in the customer store: marked' );
    @REQ_CERT_DERS = ( $D{leaf} );
    _crl_manifest_feed( $D{leaf}, $urls->( $D{leaf} ) );
    is( $lines->(), 'http://10.20.30.40/issuing.crl', 'the issuing CA is missing, so the chain cannot be followed: not marked' );
    # the issuing CA itself is in the customer store
    %ANCHOR = ( lc _fp( $D{int} ) => 1 ); @CUSTOMER = ( $D{int} );
    _crl_manifest_feed( $D{leaf}, $urls->( $D{leaf} ) );
    is( $lines->(), 'http://10.20.30.40/issuing.crl trusted-ca', 'the leaf alone, its issuing CA in the customer store: marked' );
    # the root is in a public bundle only, not in the CA cache (primed with --no-cache)
    %ANCHOR = ( lc _fp( $D{root} ) => 1 ); @CUSTOMER = (); @BUNDLE = ( $D{root} );
    @REQ_CERT_DERS = ( $D{leaf}, $D{int} );
    _crl_manifest_feed( $D{leaf}, $urls->( $D{leaf} ) );
    is( $lines->(), 'http://10.20.30.40/issuing.crl trusted-ca', 'the root only in a trust bundle: found there, marked' );
    # no store knows the root
    %ANCHOR = (); @BUNDLE = ();
    _crl_manifest_feed( $D{leaf}, $urls->( $D{leaf} ) );
    is( $lines->(), 'http://10.20.30.40/issuing.crl', 'a chain that ends at no store: not marked' );
    # a self-made certificate, with trusted CAs pasted beside it
    %ANCHOR = ( lc _fp( $D{root} ) => 1 ); @CUSTOMER = ( $D{root} ); @BUNDLE = ( $D{root} );
    @REQ_CERT_DERS = ( $D{evil}, $D{int}, $D{root} );
    _crl_manifest_feed( $D{evil}, $urls->( $D{evil} ) );
    is( $lines->(), 'http://10.20.30.40/admin?do=1', 'a self-made certificate with the name of a real host and trusted CAs beside it: not marked' );
    is( _leads_to_trusted_ca( $D{root}, [] ), 1, 'a certificate that is itself in a store leads to a trusted CA' );
    is( _leads_to_trusted_ca( 'no certificate', [] ), 0, 'something that is no certificate does not' );
    { local $HAVE_PK = 0; is( _leads_to_trusted_ca( $D{root}, [] ), 0, 'without the signature modules nothing does' ); }
}

#--- the primer verifies a CRL with the CAs of the customer store ------------------
# An internal CA is often in the customer store and nowhere else. Its CRL has to
# verify, or the priming drops it. The same holds for a CA that was renewed with a
# new key: two certificates of one name, a CRL for each. (openssl takes the first
# certificate of a name only.)
SKIP: {
    my $o = find_openssl();
    skip 'openssl not found', 24 unless $o;
    my $pt = "$FindBin::Bin/../prime_trust.pl";
    skip 'prime_trust.pl not found', 24 unless -f $pt;
    my $psrc = do { open my $f, '<', $pt or die $!; local $/; <$f> };
    my $d = File::Temp::tempdir( CLEANUP => 1 );
    mkdir "$d/$_" for qw(trust customer cache away);
    my $put = sub { my ( $n, $t ) = @_; open my $f, '>', "$d/$n" or die "$n: $!"; binmode $f; print $f $t; close $f; "$d/$n" };
    my $get = sub { open my $f, '<', "$d/$_[0]" or die "$_[0]: $!"; binmode $f; local $/; <$f> };
    my $quiet = sub { my @c = @_; my $pid = fork(); return 1 unless defined $pid;
                      if ( !$pid ) { open STDOUT, '>', '/dev/null'; open STDERR, '>', '/dev/null'; exec @c; exit 127 }
                      waitpid $pid, 0; return $? };
    my $cnf = sub { "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=$_[0]\nO=Acme\n"
                  . "[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
                  . "[ca]\ndefault_ca=c\n[c]\ndatabase=$d/index.txt\ncrlnumber=$d/crlnumber\ndefault_md=sha256\ndefault_crl_days=5\n" };
    $put->( 'int.cnf', $cnf->('Acme Internal CA') );
    $put->( 'other.cnf', $cnf->('Acme Public CA') );
    $put->( 'index.txt', '' ); $put->( 'crlnumber', "01\n" );
    my $ok = 1;
    # old, new: one name, two keys; fake: the same name, made by somebody else; other: a public CA
    for my $c ( [ 'old', 'int' ], [ 'new', 'int' ], [ 'fake', 'int' ], [ 'other', 'other' ] )
    {
        my ( $n, $cf ) = @$c;
        $ok &&= $quiet->( $o, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$d/$n.key", '-out', "$d/$n.pem", '-days', '4', '-config', "$d/$cf.cnf", '-sha256' ) == 0;
        $ok &&= $quiet->( $o, 'ca', '-gencrl', '-config', "$d/$cf.cnf", '-cert', "$d/$n.pem", '-keyfile', "$d/$n.key", '-out', "$d/$n.crl.pem" ) == 0;
        $ok &&= $quiet->( $o, 'crl', '-in', "$d/$n.crl.pem", '-outform', 'DER', '-out', "$d/$n.crl" ) == 0;
    }
    $ok &&= $quiet->( $o, 'x509', '-in', "$d/old.pem", '-outform', 'DER', '-out', "$d/old.der" ) == 0;
    skip 'openssl could not make the test CAs and CRLs', 24 unless $ok;
    {
        package PT92V;
        our ( %CRLCFG, @CRL_CA_DERS, $dir, $trust_dir, $OPENSSL, $openssl_bin );
        our $calls = 0;
        require File::Temp; require MIME::Base64;
        # the run of openssl, reduced to what _crl_verify_der needs
        sub _ossl { my @a = @_; $calls++; my $out = `\Q$main::PT92_O\E @{[ map { quotemeta } @a ]} 2>&1`; return ( '', $out, $? >> 8 ) }
        for my $n (qw(_open_regular _crl_build_cafile _crl_pem_cert _crl_verify_der _crl_issuer_name))
        {
            my ($code) = $psrc =~ /^(sub \Q$n\E\b.*?^\})/sm or die "primer: sub $n not found";
            eval "no strict 'vars'; $code\n1" or die "load $n: $@";      ## no critic
        }
    }
    $main::PT92_O = $o;
    ( $PT92V::dir, $PT92V::trust_dir ) = ( "$d/cache", "$d/trust" );
    # a temp directory of its own: another run on the host does not count
    mkdir "$d/tmp" or die "$d/tmp: $!";
    local $ENV{TMPDIR} = "$d/tmp";
    # stores: what lies where; returns, per CRL, whether it verifies
    my $case = sub
    {
        my (%where) = @_;                                     # directory => [ files ]
        for my $s (qw(trust customer cache)) { unlink glob("$d/$s/*") }
        for my $s ( keys %where ) { $put->( "$s/$_", $get->($_) ) for @{ $where{$s} } }
        %PT92V::CRLCFG = ( CUSTOMER_TRUSTED_CA_DIR => "$d/customer" );
        my $b = PT92V::_crl_build_cafile();
        my $r = join ' ', map { "$_=" . PT92V::_crl_verify_der( $get->("$_.crl"), $b ) } qw(old new fake other);
        unlink $b if defined $b;
        return $r;
    };
    is( $case->( trust => ['other.pem'] ), 'old=0 new=0 fake=0 other=1', 'only a public CA known: only its CRL verifies' );
    is( $case->( trust => ['other.pem'], customer => ['old.pem'] ), 'old=1 new=0 fake=0 other=1', 'the internal CA in the customer store and nowhere else: its CRL verifies' );
    is( $case->( trust => ['other.pem'], customer => ['old.der'] ), 'old=1 new=0 fake=0 other=1', '... as a DER file too, as the web tool reads the store' );
    is( $case->( customer => [ 'old.pem', 'new.pem' ] ), 'old=1 new=1 fake=0 other=0', 'a CA renewed with a new key, both certificates in the store: both CRLs verify' );
    is( $case->( customer => ['old.pem'], cache => [ 'fake.pem', 'new.pem' ] ), 'old=1 new=1 fake=1 other=0', 'certificates of the same name in the CA cache do not get in the way of the store' );
    is( $case->( cache => ['fake.pem'], customer => [] ), 'old=0 new=0 fake=1 other=0', 'a CA of the same name with another key does not verify the CRL of the real one' );
    {
        unlink glob("$d/customer/*"), glob("$d/cache/*"), glob("$d/trust/*");
        %PT92V::CRLCFG = ( CUSTOMER_TRUSTED_CA_DIR => '', TRUST_CA => "$d/old.pem" );
        my $b = PT92V::_crl_build_cafile();
        is( PT92V::_crl_verify_der( $get->('old.crl'), $b ), 1, 'a CA in the TRUST_CA bundle (a file): its CRL verifies' );
        unlink $b if defined $b;
        %PT92V::CRLCFG = ();
        is( PT92V::_crl_build_cafile(), undef, 'no CA anywhere: no bundle' );
        is( scalar @PT92V::CRL_CA_DERS, 0, '... and no certificate kept from the run before' );
        is( PT92V::_crl_verify_der( $get->('old.crl'), undef ), 0, '... and nothing verifies' );
        # one file with both certificates, and one of them again in another file
        $put->( 'customer/both.pem', "text in front\n" . $get->('old.pem') . $get->('new.pem') );
        $put->( 'customer/again.crt', $get->('old.pem') );
        $put->( 'customer/notes.txt', $get->('fake.pem') );
        symlink "$d/fake.pem", "$d/cache/link.pem";
        %PT92V::CRLCFG = ( CUSTOMER_TRUSTED_CA_DIR => "$d/customer" );
        $b = PT92V::_crl_build_cafile();
        is( scalar @PT92V::CRL_CA_DERS, 2, 'several certificates in one file are read, a double counts once, other files and links are left out' );
        $PT92V::calls = 0;
        my $first = PT92V::_crl_verify_der( $get->('old.crl'), $b ) . PT92V::_crl_verify_der( $get->('new.crl'), $b );
        is( $first, '11', 'both CRLs verify' );
        cmp_ok( $PT92V::calls, '<=', 4, '... with a single try more for the one openssl does not find at once' );
        $PT92V::calls = 0;
        PT92V::_crl_verify_der( $get->('other.crl'), $b );
        is( $PT92V::calls, 1, 'a CRL of an unknown name: one try, no search' );
        unlink $b if defined $b;
        is( File::Spec->tmpdir, "$d/tmp", 'the temp files are written to the directory of this test' );
        my @left = glob("$d/tmp/*");
        is( scalar @left, 0, 'no temp file is left' ) or diag("@left");
    }
    # the issuer name, read from the DER
    my $old = $get->('old.crl');
    my $n = PT92V::_crl_issuer_name($old);
    ok( defined $n && $n =~ /Acme Internal CA/ && substr( $n, 0, 1 ) eq "\x30", 'the issuer name of a CRL' );
    ok( index( $get->('old.der'), $n // 'x' ) >= 0, '... stands in the certificate of the CA byte by byte' );
    is( PT92V::_crl_issuer_name($_->[0]), undef, "no CRL: $_->[1]" )
        for [ undef, 'undef' ], [ '', 'empty' ], [ "\x30", 'one byte' ], [ "\x30\x84\xff\xff\xff\xff", 'a length beyond the end' ],
            [ substr( $old, 0, 20 ), 'cut off' ], [ '<html>blocked</html>', 'HTML' ], [ "\x30\x80\x30\x80\x00\x00", 'indefinite length' ];
}

done_testing();
