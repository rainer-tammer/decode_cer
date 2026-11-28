#
# t/34-csr-wiring.t - source-level guards for the CSR generator's wiring and its
# security gates (the page handlers contain JS heredocs, so they are checked as
# source text rather than eval-extracted):
#   - the "New CSR" button is shown only for end-entity certs, and posts the PEM
#   - the dispatch routes the two CSR params to the two handlers
#   - generation requires HTTPS; a NEW key additionally requires "Allow conversion"
#   - the private key is stored server-side (bundle), never printed into the page
#
use strict; use warnings;
use Test::More;
use FindBin ();

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };

#--- the per-cert "New CSR" button ---------------------------------------------
like( $src, qr/\$csr_btn\s*=\s*\(\s*!\$is_ca\s*&&\s*\$HAVE_OPENSSL\s*\)/,
      'New CSR button gated on end-entity (!is_ca) and openssl present' );
like( $src, qr/name="p_csr_cert" value="\}\s*\.\s*esc\(\$pem\)/,
      'button posts the certificate PEM' );

#--- dispatch -------------------------------------------------------------------
like( $src, qr/defined \$query->param\('p_csr_go'\)\s*\)\s*\{\s*csr_generate_page/,
      'p_csr_go routes to csr_generate_page' );
like( $src, qr/defined \$query->param\('p_csr_cert'\)\s*\)\s*\{\s*csr_form_page/,
      'p_csr_cert routes to csr_form_page' );

#--- isolate the generate handler ----------------------------------------------
my ($gen) = $src =~ /(sub csr_generate_page\b.*?\n\}\n)/s;
ok( $gen, 'csr_generate_page located' );

like( $gen, qr/unless is_https\(\$query\)/,        'generation requires HTTPS' );
like( $gen, qr/unless \(\s*\$query->param\('p_allowconv'\)\s*\)/,
      'a NEW key requires the Allow-conversion checkbox' );
like( $gen, qr/conv_bundle_store\(\s*\{\s*key\s*=>\s*\$key_pem/,
      'the private key is stashed server-side in the token bundle' );

# the private key PEM must never be escaped into the page markup
unlike( $gen, qr/esc\(\s*\$key_pem\s*\)/, 'private key is never printed into the page' );

#--- the CSR itself is public: shown in a textarea, downloaded client-side ------
like( $gen, qr/id="csr-pem"/,                 'CSR shown in a textarea (public)' );
like( $gen, qr/application\/pkcs10/,          'client-side blob download for the CSR' );

done_testing();
