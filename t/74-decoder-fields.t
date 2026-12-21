#
# t/74-decoder-fields.t - Decoder correctness (S-decoder findings): SAN iPAddress/directoryName/otherName,
# brainpool + DSA key size, RSA-PSS / SHA-3 / DSA signature hash, and the
# weak-key check on the TRUE modulus. Pure-unit checks run everywhere; the
# field-extraction checks need openssl to mint the fixtures.
#
use strict;
use warnings;
no warnings 'once';   # %EC_CURVE_INFO / %HASH_OID are read once via main::
use Test::More;
use File::Temp ();
use File::Spec ();
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls(
    ( map { "sub $_" } qw/_tlv _der_oid _attr_short _dn_string _ext_by_oid
        _extensions_der _nc_ip_disp _san_display _othername_display
        _spki_from_cert_der _ec_curve_info _dsa_key_bits _cert_sig_algid
        _pss_hash _alg_oid _rsa_modulus_bits _general_names_display
        _csr_extensions_der _ext_value_in _csr_san_display/ ),
    '%DN_ATTR', '%EC_CURVE', '%EC_CURVE_INFO', '%SIG_ALG_PARTS', '%HASH_OID', '%ALG_OID',
);

#--- IPv6 display compression (RFC 5952) --------------------------------------
is( main::_nc_ip_disp( pack( 'C4', 10, 1, 2, 3 ) ), '10.1.2.3', 'IPv4 dotted' );
is( main::_nc_ip_disp( pack( 'n8', 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 ) ),
    '2001:db8::1', 'IPv6 longest zero-run compressed to ::' );
is( main::_nc_ip_disp( pack( 'n8', 0, 0, 0, 0, 0, 0, 0, 1 ) ), '::1', 'IPv6 ::1' );
is( main::_nc_ip_disp( pack( 'n8', (0) x 8 ) ), '::', 'IPv6 all-zero' );

#--- signature / curve / hash maps carry the new algorithms -------------------
is_deeply( $main::SIG_ALG_PARTS{'2.16.840.1.101.3.4.3.2'},  [ 'DSA', 'SHA-256' ],  'DSA-with-SHA256 mapped' );
is_deeply( $main::SIG_ALG_PARTS{'2.16.840.1.101.3.4.3.10'}, [ 'ECDSA', 'SHA3-256' ], 'ECDSA-with-SHA3-256 mapped' );
is_deeply( $main::EC_CURVE_INFO{'brainpoolP256r1'}, [ 'brainpoolP256r1', 256 ], 'brainpoolP256r1 is 256-bit' );
is( $main::HASH_OID{'2.16.840.1.101.3.4.2.1'}, 'SHA-256', 'SHA-256 hash OID mapped (for PSS params)' );

#--- weak-key check on the true modulus ---------------------------------------
{
    package FakeX509; sub new { bless { m => $_[1] }, $_[0] } sub modulus { $_[0]->{m} }
    package main;
    # a 2000-bit modulus: 500 hex nibbles -> 2000 bits (< 2048, must be flagged)
    my $x2000 = FakeX509->new( 'F' . ( '0' x 499 ) );
    is( main::_rsa_modulus_bits($x2000), 2000, 'true modulus bits from the hex, not the SPKI length' );
    my $x2048 = FakeX509->new( 'F' . ( '0' x 511 ) );
    is( main::_rsa_modulus_bits($x2048), 2048, '2048-bit modulus reads as 2048' );
    is( main::_rsa_modulus_bits( FakeX509->new('') ), undef, 'empty modulus -> undef' );
}

#--- fixture-backed field extraction (needs openssl) --------------------------
SKIP: {
    my $o = main::find_openssl();
    skip 'openssl not found', 9 unless $o;
    my $dir = File::Temp::tempdir( CLEANUP => 1 );
    my $ossl = sub {
        my $pid = open my $kid, '-|';
        return 0 unless defined $pid;
        if ( !$pid ) { open STDERR, '>', File::Spec->devnull; exec $o, @_; exit 127; }
        local $/; my $j = <$kid>; close $kid; return $? == 0;
    };
    my $der = sub {   # crt -> DER bytes
        $ossl->( 'x509', '-in', "$dir/$_[0]", '-outform', 'DER', '-out', "$dir/$_[1]" ) or return undef;
        local $/; open my $f, '<:raw', "$dir/$_[1]" or return undef; my $b = <$f>; close $f; $b;
    };

    # SAN with IP, directoryName and a UPN otherName
    my $sancnf = "$dir/san.cnf";
    open my $sc, '>', $sancnf or skip 'cnf', 9;
    print $sc "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=san.test\n"
        . "[v3]\nsubjectAltName=\@san\n[san]\nDNS.1=www.example.com\nIP.1=10.1.2.3\nIP.2=2001:db8::1\n"
        . "dirName.1=dsec\notherName.1=1.3.6.1.4.1.311.20.2.3;UTF8:user\@example.com\n"
        . "[dsec]\nC=DE\nO=Audit Test\nCN=dir name\n";
    close $sc;
    $ossl->( 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/san.key",
             '-out', "$dir/san.crt", '-days', '2', '-config', $sancnf, '-sha256' )
        or skip 'san gen', 9;
    my $sander = $der->( 'san.crt', 'san.der' );
    my @san = main::_san_display($sander);
    ok( ( grep { $_ eq 'IP:10.1.2.3' } @san ),       'SAN iPAddress v4 shown as dotted quad' );
    ok( ( grep { $_ eq 'IP:2001:db8::1' } @san ),    'SAN iPAddress v6 shown compressed' );
    ok( ( grep { /^DirName:C=DE, O=Audit Test, CN=dir name$/ } @san ), 'SAN directoryName shown as DN' );
    ok( ( grep { $_ eq 'UPN:user@example.com' } @san ), 'SAN otherName UPN decoded' );

    # CSR SAN decoded straight from the request DER (no Crypt::PKCS10 needed)
    SKIP: {
        my $csrcnf = "$dir/csr.cnf";
        open my $cc, '>', $csrcnf or skip 'csr cnf', 2;
        print $cc "[req]\ndistinguished_name=dn\nreq_extensions=v3\nprompt=no\n[dn]\nCN=csr.test\n"
            . "[v3]\nsubjectAltName=\@san\n[san]\nDNS.1=www.example.com\nIP.1=10.9.8.7\n"
            . "otherName.1=1.3.6.1.4.1.311.20.2.3;UTF8:csruser\@example.com\n";
        close $cc;
        skip 'csr gen', 2 unless
            $ossl->( 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/csr.key",
                     '-out', "$dir/csr.pem", '-config', $csrcnf )
            && $ossl->( 'req', '-in', "$dir/csr.pem", '-outform', 'DER', '-out', "$dir/csr.der" );
        local $/; open my $f, '<:raw', "$dir/csr.der" or skip 'csr read', 2; my $cder = <$f>; close $f;
        my @csan = main::_csr_san_display($cder);
        ok( ( grep { $_ eq 'IP:10.9.8.7' } @csan ),           'CSR SAN iPAddress decoded from DER' );
        ok( ( grep { $_ eq 'UPN:csruser@example.com' } @csan ), 'CSR SAN otherName UPN decoded from DER' );
    }

    # brainpoolP256r1 key
    SKIP: {
        skip 'brainpool unsupported', 1 unless
            $ossl->( 'ecparam', '-name', 'brainpoolP256r1', '-genkey', '-out', "$dir/bp.key" );
        $ossl->( 'req', '-x509', '-key', "$dir/bp.key", '-out', "$dir/bp.crt",
                 '-days', '2', '-subj', '/CN=bp', '-sha256' ) or skip 'bp gen', 1;
        my @ec = main::_ec_curve_info( $der->( 'bp.crt', 'bp.der' ) );
        is( $ec[1], 256, 'brainpoolP256r1 reported as 256 bits' );
    }

    # RSA-PSS signature hash from the parameters
    SKIP: {
        skip 'pss unsupported', 1 unless
            $ossl->( 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/p.key",
                     '-out', "$dir/pss.crt", '-days', '2', '-subj', '/CN=pss', '-sha256',
                     '-sigopt', 'rsa_padding_mode:pss' );
        my $d = $der->( 'pss.crt', 'pss.der' );
        is( main::_pss_hash( main::_cert_sig_algid($d) ), 'SHA-256', 'RSA-PSS hash read from parameters' );
    }

    # DSA 2048 key size
    SKIP: {
        skip 'dsa unsupported', 1 unless
            $ossl->( 'genpkey', '-genparam', '-algorithm', 'DSA',
                     '-pkeyopt', 'dsa_paramgen_bits:2048', '-out', "$dir/dp.pem" )
            && $ossl->( 'genpkey', '-paramfile', "$dir/dp.pem", '-out', "$dir/dsa.key" )
            && $ossl->( 'req', '-x509', '-key', "$dir/dsa.key", '-out', "$dir/dsa.crt",
                        '-days', '2', '-subj', '/CN=dsa', '-sha256' );
        is( main::_dsa_key_bits( $der->( 'dsa.crt', 'dsa.der' ) ), 2048, 'DSA key size = prime P length (2048)' );
    }
}

done_testing();
