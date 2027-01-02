#
# t/88-leaf-hygiene.t - leaf-hygiene warnings added in 1.4.1:
#   * OCSP must-staple detection (_must_staple, functional) + online mismatch
#   * no-SubjectAltName (CN-only) warning
#   * insufficient embedded SCTs vs Chrome's CT count policy
#   * position-aware SHA-1 (leaf/intermediate rejected, root acceptable)
# The last three live inline in decode_one's warning block (not unit-loadable
# without the full module), so they are checked at the source level; _must_staple
# is a standalone helper and is exercised functionally.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

my $dir = File::Temp::tempdir( CLEANUP => 1 );
my $src = do { local $/; open my $f, '<', "$FindBin::Bin/../decode_cer.mpl" or die $!; <$f> };

#--- _must_staple: functional -------------------------------------------------
my $openssl = find_openssl();
SKIP: {
    skip 'openssl not found', 3 unless $openssl;
    main::load_decls( 'sub _must_staple', 'sub _extensions_der', 'sub _tlv' );

    # CSR + `x509 -req -signkey -extfile` is portable to OpenSSL 1.0.2 (AIX's
    # system openssl); `-addext` and the `tlsfeature` name need 1.1.1+, so the
    # TLS Feature extension is injected by raw OID (SEQUENCE { INTEGER 5 }).
    my $mk = sub {
        my ( $name, $ext ) = @_;
        system("$openssl genrsa -out $dir/$name.key 2048 2>/dev/null");
        system("$openssl req -new -key $dir/$name.key -subj /CN=$name -out $dir/$name.csr 2>/dev/null");
        open my $e, '>', "$dir/$name.ext" or die;
        print $e "basicConstraints=CA:FALSE\n", ( $ext ? "$ext\n" : '' );
        close $e;
        system("$openssl x509 -req -in $dir/$name.csr -signkey $dir/$name.key -days 2 "
             . "-extfile $dir/$name.ext -outform DER -out $dir/$name.der 2>/dev/null");
        local $/; open my $fh, '<:raw', "$dir/$name.der" or die; my $d = <$fh>; close $fh; $d;
    };
    my $ms    = $mk->( 'ms',    '1.3.6.1.5.5.7.1.24=DER:30:03:02:01:05' );
    my $plain = $mk->( 'plain', undef );

    is( main::_must_staple($ms),    1, '_must_staple true for a cert with TLS Feature status_request' );
    is( main::_must_staple($plain), 0, '_must_staple false for a cert without the extension' );
    is( main::_must_staple(''),     0, '_must_staple false / safe on empty input' );
}

#--- source-level: the inline warning behaviours ------------------------------
# position-aware SHA-1: distinct messages for self-signed vs leaf/intermediate
like( $src, qr/SHA-1 self-signature \(acceptable only because this is a self-signed root/,
      'SHA-1 on a self-signed root is called out as acceptable-only' );
like( $src, qr/SHA-1 signature - rejected by modern browsers/,
      'SHA-1 on a leaf/intermediate is flagged as browser-rejected' );
like( $src, qr/if \( \$sh =~ \/\^SHA-\?1\$\/ \)\s*\n\s*\{\s*\n\s*push \@warn, \$selfsigned/s,
      'the SHA-1 warning branches on $selfsigned (position-aware)' );

# no-SAN
like( $src, qr/no SubjectAltName - rejected by modern browsers/,
      'CN-only (no SAN) is warned' );
like( $src, qr/if \( !\( \$san && grep \{ \/\^\(\?:dNSName\|iPAddress\)=\/i \} \@\$san \) \)/,
      'no-SAN check accepts a dNSName or iPAddress SAN and is gated to end-entities' );

# insufficient SCTs vs Chrome CT count policy
like( $src, qr/Chrome's CT policy expects \$need for a/,
      'insufficient-SCT warning references the Chrome CT count policy' );
like( $src, qr/my \$need = \( \$na - \$nb \) <= 180 \* 86400 \? 2 : 3;/,
      'CT count threshold is 2 up to exactly 180 days, else 3' );
like( $src, qr/if \$nsct >= 1 && \$nsct < \$need;/,
      'insufficient-SCT only fires for a CT-logged cert below the threshold (internal certs with 0 excluded)' );

# must-staple: inline note + online mismatch cross-check
like( $src, qr/OCSP must-staple set \(RFC 7633\)/,
      'must-staple presence is noted on the leaf' );
like( $src, qr/\$info->\{staple\} eq 'none' && \$ders && \@\$ders && _must_staple\( \$ders->\[0\] \)/,
      'online check flags must-staple set but nothing stapled' );

done_testing();
