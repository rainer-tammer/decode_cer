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
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin ();

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };
my $css = do { local $/; open my $f, '<', "$dir/decode_cer.css" or die $!; <$f> };

#--- the per-cert "New CSR" button ---------------------------------------------
like( $src, qr/\$csr_btn\s*=\s*\(\s*!\$is_ca\s*&&\s*\$HAVE_OPENSSL\s*\)/,
      'New CSR button gated on end-entity (!is_ca) and openssl present' );
like( $src, qr/name="p_csr_cert" value="\}\s*\.\s*esc\(\$pem\)/,
      'button posts the certificate PEM' );

#--- the per-cert "Open in decoder" button -------------------------------------
# Certificates surfaced by the other tiles (CMS, live server, PFX/JKS, cached
# CA, AIA) carry a button that re-posts the PEM into the main decode flow with
# trust validation on; it is suppressed inside the decoder itself.
like( $src, qr/\$open_btn\s*=\s*\(\s*length \$pem\s*&&\s*\$REQ_TOOL\s+ne\s+'decode'\s*\)/,
      'Open-in-decoder button shown off the decoder, suppressed within it' );
like( $src, qr/class="cert-open-form"[\s\S]{0,160}name="p_cert" value="\}\s*\.\s*esc\(\$pem\)/,
      'Open-in-decoder posts this certificate PEM as p_cert' );
like( $src, qr/class="cert-open-form"[\s\S]{0,260}name="p_query"[\s\S]{0,120}name="p_validatetrust" value="1"/,
      'Open-in-decoder triggers a decode (p_query) with trust validation on' );
like( $src, qr/\. \$open_btn \. \$csr_btn \./,
      'both header buttons are placed in the certificate heading' );
like( $css, qr/\.cert-open-form\{float:right/, 'the Open-in-decoder form is styled' );

#--- dispatch -------------------------------------------------------------------
like( $src, qr/defined \$query->param\('p_csr_go'\)\s*\)\s*\{\s*csr_generate_page/,
      'p_csr_go routes to csr_generate_page' );
like( $src, qr/defined \$query->param\('p_csr_cert'\)\s*\)\s*\{\s*csr_form_page/,
      'p_csr_cert routes to csr_form_page' );

#--- isolate the generate handler ----------------------------------------------
my ($gen) = $src =~ /(sub csr_generate_page\b.*?\n\}\n)/s;
ok( $gen, 'csr_generate_page located' );

like( $gen, qr/unless is_https\(\$query\)/,        'generation requires HTTPS' );
# the success page carries the standard result top-nav ("New query" / "<- Tools"),
# emitted right after page_head - like every other result page.
like( $gen, qr/page_head\([^\n]*\);\s*\n\s*print _result_header\( \$query, 'Certificate signing request' \);/,
      'the generated-CSR page emits the shared result header after page_head' );
like( $gen, qr/unless \(\s*\$query->param\('p_allowconv'\)\s*\)/,
      'a NEW key requires the Allow-conversion checkbox' );
like( $gen, qr/conv_bundle_store\(\s*\{\s*key\s*=>\s*\$key_pem/,
      'the private key is stashed server-side in the token bundle' );

# the private key PEM must never be escaped into the page markup
unlike( $gen, qr/esc\(\s*\$key_pem\s*\)/, 'private key is never printed into the page' );

# the generate handler delegates the page body to the shared result renderer,
# which is reused by the "back to the generated CSR" re-render (csr_result_page).
like( $gen, qr/_csr_result_render\(\s*\$query,\s*\$csr_pem/,
      'generate page delegates its body to _csr_result_render' );

#--- the CSR itself is public: shown in a textarea, downloaded client-side ------
# The markup now lives in the shared renderer (used by both fresh generation and
# the back-to-result re-render), so assert against that sub.
my ($ren) = $src =~ /(sub _csr_result_render\b.*?\n\}\n)/s;
ok( $ren, '_csr_result_render located' );
like( $ren, qr/id="csr-pem"/,                 'CSR shown in a textarea (public)' );
like( $ren, qr/application\/pkcs10/,          'client-side blob download for the CSR' );

#--- ?tool=csr opens the real entry mask directly (not the launcher) -----------
like( $src, qr/_norm_tool\(\s*scalar \$query->param\('tool'\)\s*\)\s*eq\s*'csr'/,
      '?tool=csr is routed in the dispatch' );
like( $src, qr/p_csr_new'\)\s*\n?\s*\|\|\s*_norm_tool[^\n]*\n?[^\n]*csr_form_page/s,
      '?tool=csr goes straight to csr_form_page (skips the launcher)' );

#--- the CSR form's single logical button row ----------------------------------
my ($form) = $src =~ /(sub csr_form_page\b.*?\n\}\n)/s;
ok( $form, 'csr_form_page located' );
like( $form, qr/\$mid\s*=\s*length \$pem/,
      'the middle button depends on whether the form was primed from a cert' );
like( $form, qr/form="csr-cancel-form" class="btn">Cancel/,
      'primed-from-cert: a Cancel button bound to the re-decode form' );
like( $form, qr/type="reset" class="btn">Clear/,
      'blank (tile) form: a Clear button that resets the fields' );
# Cancel re-POSTs the primed certificate to the decoder instead of history.back()
# (the decoded page is a no-store POST result -> Back shows "Document Expired").
unlike( $form, qr/history\.back\(\)/,
      'Cancel does not rely on history.back()' );
like( $form, qr/<form id="csr-cancel-form" method="POST"[\s\S]{0,200}name="p_cert"[\s\S]{0,120}name="p_query"[\s\S]{0,120}name="p_cancel_return"/,
      'the Cancel form re-decodes the primed certificate and marks the return' );
like( $src, qr/if \( \$query->param\('p_cancel_return'\) \)[\s\S]{0,200}page_banner\( 'info'/,
      'the re-decode page shows an info banner about key/password-protected content' );
like( $form, qr/>&#8592; Tools<\/a>/,          'a ← Tools button in the action row' );
like( $form, qr/\n  page_foot\(\$query\);/,
      'no separate New query / Tools footer row on the CSR form' );

#--- layout: one green tool-section wraps three light-blue sub-sections --------
unlike( $form, qr/<h1>New Certificate Request/,
      'no separate black heading above the box' );
like( $form, qr/class="tool-section">[\s\S]{0,20}<h2 class="tool-section-title">New Certificate Request \(CSR\)/,
      'one outer green box titled "New Certificate Request (CSR)"' );
my @subs = $form =~ /class="sub-section"><h2 class="sub-section-title">([^<]+)</g;
is( scalar(@subs), 3, 'three sub-sections inside the green box' );
is_deeply( \@subs, [ 'Subject', 'Subject alternative names', 'Key &amp; signature' ],
      'the sub-section headings are kept, in order' );
like( $css, qr/\.sub-section\{background:#eaf3fc/,
      'the light-blue sub-section panel is styled' );
like( $css, qr/\.sub-section-title\{[^}]*background:#cfe3f7/,
      'the sub-section heading uses the light-blue bar' );

#--- Subject: ASCII-only note, country dropdown, server-side validation ---------
like( $form, qr/Use <strong>plain ASCII<\/strong> only/,
      'the Subject section shows the ASCII-only note' );
like( $form, qr/_csr_select\( 'p_csr_c', \[ '', \@codes \]/,
      'Country is a dropdown (ISO 3166 codes), not a free-text field' );
unlike( $form, qr/type="text" name="p_csr_c"/,
      'Country is no longer a text input' );
like( $src, qr/our %CSR_COUNTRY = \(/,  'the ISO 3166 country table is defined' );
like( $src, qr/if \( my \$e = _csr_dn_check\( \\%raw \) \)/,
      'generation validates the raw subject before building the CSR' );

done_testing();
