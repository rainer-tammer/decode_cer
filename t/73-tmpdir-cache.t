#
# t/73-tmpdir-cache.t - S6/S7 regression guards (source-level - these paths need a configured cache
# dir and real chains to exercise, so the invariants are asserted structurally).
#   S7: the private-key / OCSP temp writers go through conv_tmp_dir(), which
#       owner/mode-checks the directory, instead of using $CONV_TMP raw.
#   S6: the Cached-CA Viewer no longer claims entries were signature-verified
#       "before being cached", and find_issuer_der prefers an anchor-leading
#       candidate for the displayed chain.
#
use strict;
use warnings;
use Test::More;
use FindBin ();

my $src = do {
    local $/;
    open my $fh, '<', "$FindBin::Bin/../decode_cer.mpl" or die $!;
    <$fh>;
};

# Extract one named sub's body for targeted checks.
sub body_of {
    my $name = shift;
    return '' unless $src =~ /\nsub \Q$name\E\b(.*?)\n\}/s;
    return $1;
}

#--- S7: no raw $CONV_TMP fallback left in the key/OCSP temp writers -----------
for my $sub (qw/make_pfx make_jks _ocsp_do cert_signed_by_openssl/) {
    my $b = body_of($sub);
    ok( length $b, "found sub $sub" );
    like( $b, qr/conv_tmp_dir\(\)/, "$sub uses conv_tmp_dir()" );
    unlike( $b, qr/length \$CONV_TMP \? \$CONV_TMP/,
            "$sub no longer uses the raw \$CONV_TMP fallback" );
}

#--- S6: the Cached-CA Viewer notice is no longer the false claim --------------
unlike( $src, qr/verified to have signed its child before being cached/,
        'Cached-CA Viewer drops the "verified before being cached" claim' );
like( $src, qr/placed in a chain only after its signature over the child/,
      'Cached-CA Viewer states verification happens at chain-build time' );

#--- S6: find_issuer_der prefers an anchor-leading candidate -------------------
{
    my $b = body_of('find_issuer_der');
    like( $b, qr/_issuer_reaches_anchor/, 'find_issuer_der prefers an anchor-leading issuer' );
}
like( $src, qr/\nsub _issuer_reaches_anchor\b/, '_issuer_reaches_anchor helper exists' );

done_testing();
