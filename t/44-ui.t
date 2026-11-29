#
# t/44-ui.t - source-level guards for the 1.0.1 UI refinements (the handlers
# carry JS heredocs, so these are checked as source text, like t/34):
#   - password fields get a reveal-while-pressed eye button
#   - an info (i) icon inside a checkbox label does not toggle the box
#   - the CSR key-password field resists browser autofill
#   - checkbox-label text uses the default ink colour
#   - an empty action submit returns to that tool's form, not the tile picker
#
use strict; use warnings;
use Test::More;
use FindBin ();

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };
my $css = do { local $/; open my $f, '<', "$dir/decode_cer.css" or die $!; <$f> };

#--- password reveal-while-pressed ---------------------------------------------
like( $src, qr/querySelectorAll\('input\[type="password"\]'\)/,
      'the reveal wiring targets every password field' );
like( $src, qr/className = 'pw-reveal'/,       'a reveal button is created' );
like( $src, qr/inp\.type = 'text'/,           'press shows the value' );
like( $src, qr/inp\.type = 'password'/,       'release re-masks the value' );
like( $src, qr/addEventListener\('mousedown', show\)/, 'shown while the button is held' );
like( $css, qr/\.pw-reveal\{/,                'reveal button is styled' );

#--- info icon must not toggle the checkbox ------------------------------------
like( $src, qr/querySelectorAll\('label\.checkbox-label \.info-tip'\)/,
      'info icons inside checkbox labels are wired' );
like( $src, qr/info-tip[\s\S]{0,160}preventDefault\(\)/,
      'clicking the info icon prevents the label default (no toggle)' );

#--- CSR key password resists autofill -----------------------------------------
my ($form) = $src =~ /(sub csr_form_page\b.*?\n\}\n)/s;
like( $form, qr/name="p_csr_keypass"[^>]*autocomplete="new-password"/,
      'CSR key password uses autocomplete="new-password" (not just off)' );
like( $form, qr/name="p_csr_keypass"[^>]*data-lpignore="true"/,
      'CSR key password carries the password-manager ignore hints' );

#--- checkbox label text is the default ink colour -----------------------------
like( $css, qr/\.checkbox-label\{[^}]*color:var\(--color-ink\)/,
      'checkbox-label text uses --color-ink (default black)' );

#--- all form text in a tool panel reads in ink (no black/grey mix) -------------
like( $css, qr/\.tool-section \.pw-field,[\s\S]{0,200}\.tool-section \.rev-detail\{color:var\(--color-ink\)/,
      'tool-section labels, intros and notes use --color-ink' );

#--- empty submit returns to the tool form, not the picker ---------------------
like( $src, qr/\$empty_submit\s*=\s*1;/,
      'an empty action submit is detected' );
like( $src, qr/\$tool\s*=\s*\$REQ_TOOL;/,
      'and routed back to that tool\x27s own form' );

#--- CSR page shows the "Tools" top-nav like every other tool ------------------
my ($csrp) = $src =~ /(sub csr_form_page\b.*?\n\}\n)/s;
like( $csrp, qr/_tool_topnav\( \$query, 'csr' \)/,
      'the New CSR page renders the Tools top-nav' );

#--- an over-cap POST is surfaced as a 413 error, not a silent empty page ------
like( $src, qr/\$query->cgi_error/,
      'the oversized-POST (cgi_error) condition is checked' );
like( $src, qr/cgi_error[\s\S]{0,400}page_banner\( 'error'/,
      'and rendered as a styled error banner' );

#--- per-field maxlength on inputs --------------------------------------------
like( $src, qr/name="p_host"[^>]*maxlength="255"/,  'host field is length-capped' );
like( $src, qr/'p_csr_cn',[\s\S]{0,70}, 64 \);/,    'CSR CN is capped at the RFC ub (64)' );
like( $src, qr/name="p_jks_alias"[^>]*maxlength="255"/, 'keystore alias is length-capped' );
like( $src, qr/maxlength="\$maxlen"/,               'CSR subject fields carry a per-field maxlength' );
{   # every text/password input carries a maxlength (hidden/file excluded)
  my @miss = grep { !/maxlength/ }
             ( $src =~ /(<input[^>]*type="(?:text|password)"[^>]*>)/g );
  # the $field closure emits maxlength via a variable, so drop that template line
  @miss = grep { !/name="\$name"/ } @miss;
  is( scalar(@miss), 0, 'all text/password inputs are length-capped' )
      or diag("uncapped: @miss");
}

#--- a failed online check re-renders the form, prefilled ----------------------
like( $src, qr/defined \$perr[\s\S]{0,160}_form_online\(\$query\)/,
      'a bad host:port re-shows the prefilled online form' );
like( $src, qr/defined \$err[\s\S]{0,200}_form_online\(\$query\)/,
      'a failed fetch re-shows the prefilled online form' );

#--- "Disable proxy" override (force direct), replacing force-proxy ------------
my ($online) = $src =~ /(sub _form_online\b.*?\n\}\n)/s;
like( $online, qr/value="\$host_val"/,  'online form prefills the host' );
like( $online, qr/\$sel->\('smtp'\)/,   'online form keeps the StartTLS selection' );
like( $online, qr/name="p_no_proxy" value="1"\$ck/,
      'online form keeps the Disable-proxy checkbox state' );
like( $online, qr/name="p_no_proxy"/,
      'live-server form offers the p_no_proxy override' );
like( $online, qr/Disable proxy/,
      'the override is labelled "Disable proxy"' );
unlike( $src, qr/p_force_proxy/,
      'the old force-proxy param is gone everywhere' );
like( $src, qr/sub route_for_host\b[\s\S]{0,260}return \('direct'\) if \$no_proxy;/,
      'route_for_host forces a direct connection when no_proxy is set' );

#--- revocation proxy note moved into the online intro as a bullet list --------
like( $online, qr/<ul class="rev-detail proxy-notes">/,
      'the online intro carries a proxy-notes bullet list' );
like( $online, qr/Revocation lookups use the proxy/,
      'the revocation-proxy note sits in the intro list' );
like( $online, qr/Proxy excludes \(reached directly\):/,
      'the proxy excludes are shown verbatim as a bullet' );
like( $src, qr/crl_options_html\( no_proxy_note => 1 \)/,
      'the online form suppresses the duplicate CRL proxy note' );

#--- revocation always follows the configured proxy/excludes ------------------
like( $src, qr/apply_proxy_to_ua\([^;]*,\s*0\s*\)/,
      'CRL/OCSP fetches never pass the disable-proxy flag' );

#--- faster custom tooltip -----------------------------------------------------
like( $src, qr/var TIP_DELAY = 350;/,
      'custom tooltip uses a reduced (~30% faster) show delay' );
like( $src, qr/querySelectorAll\('\.info-tip\[title\]'\)/,
      'the tooltip wiring adopts every info-tip title' );
like( $src, qr/removeAttribute\('title'\)/,
      'the slow native title is suppressed once adopted' );
like( $css, qr/\.app-tip\{/, 'the custom tooltip bubble is styled' );

#--- "Delivered by server" pill (online check) ---------------------------------
like( $src, qr/\$served \? qq\{<span class="cert-index pill-served">Delivered by server<\/span>\}/,
      'a server-delivered certificate gets the "Delivered by server" pill' );
like( $src, qr/decode_one\( MIME::Base64::encode_base64\( \$cp->\[0\] \), \+\+\$n, \$do_crl, \$cp->\[1\], !\$cp->\[1\] \)/,
      'the online-check path marks served certs as delivered (complement of cached)' );
like( $css, qr/\.pill-served\{background:#e7f1ff;color:#0b63c4;/,
      'the served pill has its own (blue) colour, distinct from the grey cached pill' );
# the pill is scoped to the online path: the paste handlers call decode_one with
# only three positional args, so $served is undef there and no pill shows
like( $src, qr/decode_one\( \$body, \+\+\$cert_n, \$do_crl \);/,
      'the paste path does not pass a served flag (no pill outside the online check)' );

done_testing();
