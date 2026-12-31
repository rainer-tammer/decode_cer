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
like( $form, qr/name="p_csr_keypass"[^>]*autocomplete="off"/,
      'CSR key password sets autocomplete="off" (no browser autofill/generation)' );
like( $form, qr/name="p_csr_keypass"[^>]*data-lpignore="true"/,
      'CSR key password carries the password-manager ignore hints' );
unlike( $form, qr/name="p_csr_keypass"[^>]*autocomplete="new-password"/,
      'CSR key password no longer invites the browser password generator' );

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

#--- proxy override: 3-way radio (Auto / Force direct / Force proxy) -----------
my ($online) = $src =~ /(sub _form_online\b.*?\n\}\n)/s;
like( $online, qr/value="\$host_val"/,  'online form prefills the host' );
like( $online, qr/\$sel->\('smtp'\)/,   'online form keeps the StartTLS selection' );
like( $online, qr/name="p_proxy_mode"/,
      'online form has the proxy-mode radio' );
like( $online, qr/\[\s*'auto',/,   'offers the Auto mode' );
like( $online, qr/\[\s*'direct',/, 'offers Force direct' );
like( $online, qr/\[\s*'proxy',/,  'offers Force proxy' );
like( $online, qr/Force proxy/, 'the Force-proxy option is labelled' );
like( $online, qr/\$cur eq \$val\s*\)\s*\?\s*' checked'/,
      'the selected proxy mode is preserved on re-display' );
like( $online, qr/p_no_proxy/,
      'the legacy p_no_proxy value still maps to Force direct' );
unlike( $src, qr/p_force_proxy/,
      'force-proxy is a p_proxy_mode value, not a separate param' );
like( $src, qr/sub route_for_host\b[\s\S]{0,320}return \('direct'\) if \$no_proxy;[\s\S]{0,200}if \$force_proxy;/,
      'route_for_host honours no_proxy (direct) and force_proxy (proxy)' );

#--- revocation proxy note moved into the online intro as a bullet list --------
like( $online, qr/<ul class="rev-detail proxy-notes">/,
      'the online intro carries a proxy-notes bullet list' );
like( $online, qr/outbound lookups \(CRL\/OCSP revocation and AIA/,
      'the proxy note covers revocation AND AIA, not just revocation' );
like( $online, qr/Proxy excludes \(reached directly\):/,
      'the proxy excludes are shown verbatim as a bullet' );
like( $online, qr/retries once[\s\S]{0,40}other route \(proxy.{0,8}direct\)/,
      'the proxy note mentions the one-shot proxy<->direct fallback' );
like( $src, qr/crl_options_html\( no_proxy_note => 1 \)/,
      'the online form suppresses the duplicate CRL proxy note' );

#--- revocation defaults to the configured route, with proxy<->direct fallback -
# CRL/AIA go through safe_lwp_get_routed; OCSP builds its UA via proxied_ua. Both
# start on the configured route (no_proxy=0, force_proxy=0) and only flip on a
# connection failure (split-horizon fallback, 1.2.7).
like( $src, qr/sub proxied_ua\b[\s\S]{0,500}apply_proxy_to_ua\(\s*\$ua,[^;]*\$force_proxy\s*\)/,
      'proxied_ua forwards the force_proxy override to the UA' );
like( $src, qr/my \( \$cur_np, \$cur_fp \) = \( 0, 0 \);[\s\S]{0,160}\$attempt->\( \$cur_np, \$cur_fp \)/,
      'the OCSP check starts on the configured route (0,0)' );
like( $src, qr/if \( \$last_connfail && proxy_active\(\) && !_req_over_budget\(\) \)/,
      'OCSP flips proxy<->direct only on a connection failure, budget permitting' );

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
like( $src, qr/decode_one\( MIME::Base64::encode_base64\( \$cp->\[0\] \), \+\+\$n, \$do_crl,\s*\$cp->\[1\], !\$cp->\[1\], \$cp->\[2\] \)/s,
      'the online-check path marks served certs as delivered (complement of cached), with AIA provenance' );
like( $css, qr/\.pill-served\{background:#e7f1ff;color:#0b63c4;/,
      'the served pill has its own (blue) colour, distinct from the grey cached pill' );
# the pill is scoped to the online path: the paste handlers call decode_one with
# only three positional args, so $served is undef there and no pill shows
like( $src, qr/decode_one\( \$body, \+\+\$cert_n, \$do_crl \);/,
      'the paste path does not pass a served flag (no pill outside the online check)' );

#--- no password field is browser-autofillable ---------------------------------
unlike( $src, qr/autocomplete="new-password"/,
      'no password field uses autocomplete="new-password" (which invites generation)' );
{
    # every type="password" input must carry autocomplete="off" and the
    # password-manager ignore hints (data-bwignore) so nothing is pre-filled
    my $n_pw = 0;
    my $n_guarded = 0;
    for my $name (qw(p_pass p_pfx_pass p_jks_storepass p_jks_keypass
                     p_csr_keypass out_keypass out_derpass out_pfxpass out_jkspass)) {
        $n_pw++;
        # the field's attributes may span concatenated fragments; check that the
        # same field carries both autocomplete="off" and data-bwignore nearby
        $n_guarded++ if $src =~ /name="\Q$name\E"[\s\S]{0,260}?autocomplete="off"/
                     && $src =~ /name="\Q$name\E"[\s\S]{0,260}?data-bwignore="true"/;
    }
    is( $n_guarded, $n_pw, "all $n_pw named password fields are autofill-suppressed" );
}
# the browser's own autofill ignores autocomplete="off", so JS also clears the
# field and keeps it read-only until focus
like( $src, qr/function deAutofill\(inp\)[\s\S]{0,260}?inp\.setAttribute\('readonly', ''\)/,
      'password fields are kept read-only until focus to defeat browser autofill' );
like( $src, qr/for \(var pi = 0; pi < pws\.length; pi\+\+\)\{ deAutofill\(pws\[pi\]\); addReveal/,
      'every password field passes through deAutofill' );

#--- conversion download: styled pages instead of raw text/4xx ------------------
# an expired/invalid download session renders a proper page (HTTP 200 via
# page_head), not a text/plain 400 that Apache wraps in its raw ErrorDocument
unlike( $src, qr/-type => 'text\/plain', -status => '400 Bad Request'/,
      'the expired-session branch no longer emits a bare text/plain 400' );
like( $src, qr/Download session expired[\s\S]{0,800}?page_foot\( \$query, new_query => 1 \)/,
      'an expired download session renders a styled page with a New query action' );
like( $src, qr/Conversion unavailable[\s\S]{0,800}?page_foot\( \$query, new_query => 1 \)/,
      'the HTTPS/allow-conversion refusal renders a styled page too' );

#--- encrypted-key download requires a password --------------------------------
like( $src, qr/\$act eq 'key_enc' \|\| \$act eq 'key_der_enc'[\s\S]{0,400}?Password required/,
      'an encrypted-key download with no password shows a styled "Password required" banner' );
like( $src, qr/act === 'key_enc' \|\| act === 'key_der_enc'[\s\S]{0,200}?Enter a password for the encrypted private key/,
      'the encrypted-key download is also validated inline, matching the JKS field' );

#--- download-TTL countdown in the title bar -----------------------------------
like( $src, qr/<div class="app-ttl" id="dl-ttl" hidden[^>]*>Download&nbsp;TTL:/,
      'the title bar carries a hidden, centered Download-TTL element' );
like( $src, qr/sub ttl_countdown_html\b[\s\S]{0,400}?my \$sec = \(\s*defined \$rem[\s\S]{0,80}?int\(\$rem\)\s*:\s*int\(\$CONV_BUNDLE_TTL\)/,
      'the countdown helper seeds from the real remaining time, falling back to the full TTL' );
like( $src, qr/sub ttl_countdown_html\b[\s\S]*?script nonce="\$CSP_NONCE"/,
      'the countdown script carries the CSP nonce' );
# every bundle-bearing panel (CSR new key, conversion panel, SSH Key-tools) activates
# it, seeded from the bundle's real remaining life (not a fresh TTL on each screen).
my $n_ttl = () = $src =~ /print ttl_countdown_html\(\s*conv_bundle_remaining\(/g;
is( $n_ttl, 3, 'all server-side-bundle panels show the real-remaining TTL countdown' );
like( $css, qr/\.app-ttl\{position:absolute;left:50%/,
      'the TTL clock is centered in the title bar' );
# base rule must not set display, or it would defeat the [hidden] attribute
unlike( $css, qr/\.app-ttl\{position:absolute[^}]*display:/,
      'the .app-ttl base rule leaves display unset so [hidden] still hides it' );

#--- SAN internal-identifier warning wraps one identifier per line -------------
# _tls_leaf_hygiene puts a newline before each DNS:/IP: entry, and the Security-
# warnings renderer turns those newlines into <br> so a long SAN list is readable
# instead of one run-on line.
like( $src, qr/may not use:\\n" \. join\( ",\\n", \@bad \)/,
      'the SAN-identifier note places each identifier on its own line (newline-separated)' );
like( $src, qr/join\( '<br>&#9888; ', map \{ \( my \$e = esc\(\$_\) \) =~ s\/\\n\/<br>\/g; \$e \} \@warn \)/,
      'the Security-warnings renderer turns a warning\'s newlines into <br>' );

# End-to-end on the transformation the renderer applies: a multi-line warning
# becomes one <br>-separated line per identifier, with no raw newline leaking and
# the warning sign not repeated on continuation lines.
{
  my $esc = sub { my $s = shift; $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s };
  my @bad = map { "DNS:$_ (single-label, not an FQDN)" } qw(smail owa spgex01);
  my $note = "SAN contains internal or reserved identifiers that publicly-trusted "
           . "certificates may not use:\n" . join( ",\n", @bad )
           . ' (fine for an internal CA; a public CA would reject them)';
  ( my $html = $esc->($note) ) =~ s/\n/<br>/g;
  unlike( $html, qr/\n/,                 'no raw newline survives into the HTML' );
  my $n = () = $html =~ /<br>DNS:/g;
  is( $n, 3, 'each DNS: identifier starts on its own line' );
  unlike( $html, qr/<br>&#9888;.*DNS:/s, 'continuation lines do not repeat the warning sign' );
}

#--- proxy is named only when one is active ------------------------------------
# the spinner's revocation note and the OCSP result note append " through the
# proxy" / " (via the proxy)" only when proxy_active(), so a direct deployment
# never mentions a proxy that is not there
like( $src, qr/query the network\}\s*\n\s*\. \( proxy_active\(\) \? ' through the proxy' : '' \)/,
      'the spinner mentions the proxy only when one is active' );
ok( scalar( $src =~ /OCSP responder\}\s*\n\s*\. \( proxy_active\(\) \? ' \(via the proxy, an internal one directly where needed\)' : '' \)/ ),
      'the OCSP note mentions the proxy only when one is active' );
unlike( $src, qr/query the network through the proxy and may take a moment/,
      'no unconditional "through the proxy" remains in the spinner' );
like( $src, qr/Revocation and issuer lookups \(CRL \/ OCSP \/ AIA\) query the network/,
      'the spinner latency note covers AIA issuer fetches, not only CRL/OCSP' );

#--- the wait overlay says what the tool of the page really does ----------------
# OpenPGP, SSH keys / certificates and the CSR tool look nothing up on the
# network, so the overlay must not announce CRL / OCSP / AIA lookups there.
require "$FindBin::Bin/testlib.pl";
{
    package SpinT;
    our $PROXY = 0;
    sub proxy_active { $PROXY }
    main::load_decls('sub _spinner_notes');
    package main;
    my $lookups = qr/Revocation and issuer lookups \(CRL \/ OCSP \/ AIA\)/;
    for my $t (qw(decode pfx jks online cms cisco jwk jwt), '', 'nosuchtool')
    {
        my $h = SpinT::_spinner_notes($t);
        like( $h, $lookups, "overlay of '$t': names the revocation and issuer lookups" );
        like( $h, qr/first download of a large CRL/, "overlay of '$t': names the large-CRL download" );
    }
    for my $t (qw(pgp sshkey sshcert csr sshaudit))
    {
        my $h = SpinT::_spinner_notes($t);
        unlike( $h, qr/CRL|OCSP|AIA|proxy/, "overlay of '$t': no CRL / OCSP / AIA lookups announced" );
        like( $h, qr/\A(?:    <div class="spinner-sub">[^<]+<\/div>\n)+\z/, "overlay of '$t': plain lines" );
    }
    like( SpinT::_spinner_notes('pgp'), qr/no key server is contacted and nothing is looked up on the network/, 'OpenPGP: says that nothing is looked up' );
    like( SpinT::_spinner_notes('pgp'), qr/keyring with many keys and signatures can take a few seconds/, 'OpenPGP: says what can take time' );
    like( SpinT::_spinner_notes('sshkey'), qr/processed on this server; nothing is looked up on the network/, 'SSH key: local' );
    like( SpinT::_spinner_notes('sshaudit'), qr/connects to the SSH server/, 'SSH audit: names its one connection' );
    is( SpinT::_spinner_notes(undef), SpinT::_spinner_notes('decode'), 'no tool: the default text' );
    unlike( SpinT::_spinner_notes('decode'), qr/through the proxy/, 'no proxy: not mentioned' );
    { local $SpinT::PROXY = 1; like( SpinT::_spinner_notes('decode'), qr/query the network through the proxy and may take a moment/, 'proxy active: mentioned' );
      unlike( SpinT::_spinner_notes('pgp'), qr/proxy/, 'OpenPGP: no proxy either way' ); }
    like( $src, qr/\. _spinner_notes\( _current_tool\(\$query\) \)/, 'page_head takes the lines for the tool of the page' );
    unlike( $src, qr/spinner-text">Decoding&hellip;<\/div>\\n\}\s*\n\s*\. qq\{\s*<div class="spinner-sub">Revocation/, 'the lookup text is no longer fixed for every page' );
    # the OpenPGP form shows the overlay on submit (a large keyring takes seconds)
    like( $src, qr/form\.querySelector\('\[name="p_pgp"\]'\)\)\{\s*var ovp = document\.getElementById\('decode-spinner'\);[\s\S]{0,260}classList\.add\('on'\)/,
          'the OpenPGP form shows the overlay on submit' );
}

#--- the online check (p_host) shows the spinner on submit, like the decode tools
# The TLS fetch takes a few seconds; without this the "Run live test" button
# has no feedback until the result page arrives.
like( $src, qr/form\.querySelector\('\[name="p_host"\]'\)/,
      'the submit handler recognises the online-check form' );
like( $src, qr/sto\.textContent = 'Running live test/,
      'the online check shows the spinner with its own "Running live test" text' );
# the submit button and its spinner text stay in step
like( $src, qr/-value => 'Run live test'/,
      'the online-check submit button is labelled "Run live test"' );
like( $src, qr/std\.textContent = 'Decoding/,
      'the decode tools set their own spinner text (no stale text bleed)' );

#--- the SSH key tools show the spinner on submit (RSA-4096 keygen takes ~5 s)
like( $src, qr/\[name="p_sshkey_gen"\], \[name="p_sshkey_conv"\], \[name="p_sshkey_decode"\]/,
      'the submit handler recognises the SSH key-tool forms' );
like( $src, qr/'Generating private key/,
      'SSH generate shows the "Generating private key" spinner text' );
like( $src, qr/'Converting key/,
      'SSH convert shows the "Converting key" spinner text' );
like( $src, qr/'Decoding key/,
      'SSH decode shows the "Decoding key" spinner text' );

#--- the SSH "Decode key" section is present and comes first
like( $src, qr/<h2 class="tool-section-title">SSH Key-tools &ndash; Decode key<\/h2>/,
      'the Decode key box has its own SSH Key-tools title' );
like( $src, qr/<h2 class="tool-section-title">SSH Key-tools &ndash; Generate a new key<\/h2>/,
      'the Generate box has its own SSH Key-tools title' );
like( $src, qr/<h2 class="tool-section-title" id="ssh-convert">SSH Key-tools &ndash; Convert an existing key<\/h2>/,
      'the Convert box has its own SSH Key-tools title (and the hand-off anchor)' );
like( $src, qr/name="p_sshkey_decode"/, 'the decode form posts p_sshkey_decode' );
like( $src, qr/-value => 'Decode key'/, 'the decode submit button is labelled "Decode key"' );
like( $src, qr/Decode key.*Generate a new key.*Convert an existing key/s,
      'Decode comes before Generate and Convert' );
like( $src, qr/name="cv_from"/, 'the Convert section accepts a cv_from hand-off token' );

#--- RSA-4096 is the default generated key type (post Dec-2026 EC advisory)
like( $src, qr/value="rsa">RSA<.*value="eddsa">EdDSA</s,
      'RSA is listed first (so it is the default key type)' );
like( $src, qr/<option value="4096" selected>/,
      'RSA 4096 is the pre-selected key size' );
like( $src, qr/SSH_DEFAULT_NOTE/,
      'the RSA-4096 default-rationale note is wired into the form' );
like( $src, qr/diverges from OpenSSH's pick/,
      'the note states the divergence from OpenSSH (P-384 / RSA-3072)' );

#--- a text note in a download panel is a paragraph, not a flex row ----------------
# .conv-row is a flex row for a label and its field. Running text in it is cut
# into columns at every <strong> and <code>: the identity note of the store
# exports stood in three pieces, with a line that began with a semicolon.
{
    my @rows = $src =~ /<div class="conv-row">(.{0,60})/g;
    cmp_ok( scalar @rows, '>=', 3, 'the tool still uses conv-row (' . scalar(@rows) . ' times)' );
    my @text = grep { !/\A(?:<label\b|\} \. pdf_report_checkbox\(\))/ } @rows;
    is( scalar @text, 0, 'every conv-row starts with a label or holds the PDF checkbox: none carries running text' )
        or diag( join "\n", @text );
    like( $src, qr/<p class="conv-note"><strong>Store exports below carry one identity:<\/strong> /,
          'the identity note of the store exports is a paragraph' );
    like( $src, qr/<p class="conv-note">Note: <code>\.jks<\/code> and <code>\.jceks<\/code> are the legacy \}/,
          'so is the note on the legacy keystore formats' );
    like( $css, qr/^\.conv-note\{margin:[^}]*\}/m, 'the stylesheet has the paragraph class' );
    unlike( $css, qr/\.conv-note\{[^}]*display:\s*flex/, 'and it is not a flex container' );
}

done_testing();
