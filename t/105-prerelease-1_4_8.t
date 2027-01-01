#
# t/105-prerelease-1_4_8.t - fixes from the 1.4.8 pre-release review.
#
# Covers: the CSR e-mail summary lists the SAN values (not the SAN types); the
# cipher classifier no longer calls anonymous-DH suites "no forward secrecy" or
# NULL / RC4 suites "CBC"; an incomplete cipher enumeration is disclosed; the
# strict-identity label matches the SAN-only behaviour; every form names its
# POST target; and the page markup carries no inline style="" outside the
# e-mail HTML (which a mail client needs inline).
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";
main::load_decls( main::kdf_decls() );

my $src = do { local $/; open my $f, '<', "$FindBin::Bin/../decode_cer.mpl" or die; <$f> };
my $css = do { local $/; open my $f, '<', "$FindBin::Bin/../decode_cer.css" or die; <$f> };

#--- L1: CSR e-mail summary shows the SAN values -------------------------------
my ($sum) = $src =~ /(sub _csr_text_summary\b.*?\n\}\n)/s;
ok( $sum, '_csr_text_summary located' );
unlike( $sum, qr/my \@san = eval \{ \$csr->subjectAltName \}/,
        'the SAN row no longer takes subjectAltName() in list context (that returns the types)' );
like( $sum, qr/_csr_san_display\(\$der\)/,   'the SAN values are decoded from the request DER' );
like( $sum, qr/scalar \$csr->subjectAltName/, 'with the module\'s scalar form as the fallback' );

#--- L2: cipher classifier ------------------------------------------------------
main::load_decls('sub _cipher_attrs');
our %CIPHER_ATTRS_MEM;
my %a = map { my $s = $_; $s => { map { $_ => 1 } main::_cipher_attrs($s) } }
        qw( ADH-AES256-GCM-SHA384 AECDH-AES128-SHA TLS_DH_anon_WITH_AES_128_CBC_SHA
            NULL-SHA ECDHE-RSA-NULL-SHA RC4-SHA AES128-SHA ECDHE-RSA-AES256-SHA384
            PSK-AES128-CBC-SHA TLS_AES_128_GCM_SHA256 );
ok( !$a{'ADH-AES256-GCM-SHA384'}{'no forward secrecy'}, 'ADH is ephemeral: not "no forward secrecy"' );
ok(  $a{'ADH-AES256-GCM-SHA384'}{'anonymous (no auth)'}, '... but it is flagged anonymous' );
ok( !$a{'AECDH-AES128-SHA'}{'no forward secrecy'},      'AECDH is ephemeral too' );
ok(  $a{'TLS_DH_anon_WITH_AES_128_CBC_SHA'}{'anonymous (no auth)'}, 'an IANA *_anon_* name is flagged anonymous' );
ok( !$a{'TLS_DH_anon_WITH_AES_128_CBC_SHA'}{'no forward secrecy'},  '... and not as lacking forward secrecy' );
ok( !$a{'NULL-SHA'}{'CBC, not AEAD'},            'a NULL suite is not reported as CBC' );
ok(  $a{'NULL-SHA'}{'NULL cipher'},              '... it is reported as NULL' );
ok( !$a{'ECDHE-RSA-NULL-SHA'}{'CBC, not AEAD'},  'ECDHE-RSA-NULL-SHA is not CBC either' );
ok( !$a{'RC4-SHA'}{'CBC, not AEAD'},             'RC4 is a stream cipher, not CBC' );
ok(  $a{'RC4-SHA'}{'RC4'} && $a{'RC4-SHA'}{'SHA-1 MAC'}, '... it keeps its RC4 and SHA-1 MAC flags' );
ok(  $a{'AES128-SHA'}{'no forward secrecy'} && $a{'AES128-SHA'}{'CBC, not AEAD'},
     'a static-RSA CBC suite is still flagged for both' );
ok(  $a{'ECDHE-RSA-AES256-SHA384'}{'CBC, not AEAD'}, 'a CBC suite with a SHA-2 MAC is still CBC' );
ok(  $a{'PSK-AES128-CBC-SHA'}{'no forward secrecy'}, 'a plain PSK suite has no forward secrecy' );
is( scalar keys %{ $a{'TLS_AES_128_GCM_SHA256'} }, 0, 'a TLS 1.3 suite stays clean' );
unlike( $src, qr/static RSA key exchange\)'/, 'the no-forward-secrecy note no longer claims RSA key exchange for every suite' );

#--- L3: an incomplete enumeration is disclosed ---------------------------------
our $TLS_ENUM_MAX_CIPHERS = 128;
main::load_decls('sub _tls_enum_partial_text');
like( main::_tls_enum_partial_text('cap'),    qr/stops after 128 suites/, 'cap: names the per-protocol probe limit' );
like( $src, qr/^our \$TLS_ENUM_MAX_CIPHERS = 128;/m, 'the per-protocol guard is 128, above what OpenSSL can offer' );
like( main::_tls_enum_partial_text('budget'), qr/time budget/,           'budget: names the request time budget' );
is(   main::_tls_enum_partial_text(''),    '', 'complete list: no note' );
is(   main::_tls_enum_partial_text(undef), '', 'undef: no note' );
like( $src, qr/return wantarray \? \( \\\@found, \$partial \) : \\\@found;/,
      'the enumerators report why a list may be incomplete' );
like( $src, qr/status => 'skipped'/, 'a protocol that could not be probed is listed as skipped, not dropped' );
main::load_decls('sub _tls_enum_status_text');
like( main::_tls_enum_status_text('skipped'), qr/^not checked - the request time budget/, 'the skipped state has a text of its own' );
is( scalar( () = $src =~ /_tls_enum_status_text\( \$r->\{status\} \)/g ), 2, '... used by the HTML table and by the PDF report' );

#--- L4: the strict-identity label matches the SAN-only behaviour ---------------
unlike( $src, qr/no Common-Name fallback/, 'the form no longer promises a CN fallback when unticked' );
like( $src, qr/also hide the Common-Name reference note \(matching is always SAN-only, RFC 9525\)/,
      'the label says what the box does' );

#--- L5: every form names its POST target ---------------------------------------
{
    my $bare = () = $src =~ /start_(?:multipart_)?form\(\s*-method\s*=>\s*'POST'\s*\)/g;
    is( $bare, 0, 'no start_form without an explicit -action' );
    my $with = () = $src =~ /start_(?:multipart_)?form\(\s*-method\s*=>\s*'POST',\s*-action\s*=>\s*_form_action\(\)\s*\)/g;
    cmp_ok( $with, '>=', 20, 'the forms post to _form_action()' );
    our $ProgName = 'decode_cer.mpl';
    main::load_decls('sub _form_action');
    is( main::_form_action(), '/cgi-bin/decode_cer.mpl', '_form_action is the script, with no query string' );
}

#--- U5: styling lives in the stylesheet ----------------------------------------
{
    # the e-mail HTML must keep inline styles (mail clients ignore stylesheets)
    ( my $code = $src ) =~ s/sub _csr_mail_card\b.*?\nsub _csr_mail_sender_domains//s;
    $code =~ s/^\s*#.*$//mg;
    my @inline = $code =~ /(style=\\?"[^"]{0,60})/g;
    is( scalar @inline, 0, 'no inline style="" outside the e-mail HTML' )
        or diag( join "\n", @inline );
    # every custom property the markup or stylesheet references is defined
    my %def  = map { $_ => 1 } ( $css =~ /(--[a-z][a-z0-9-]*)\s*:/g );
    my %used = map { $_ => 1 } ( ( $code . $css ) =~ /var\(\s*(--[a-z][a-z0-9-]*)/g );
    my @undef = sort grep { !$def{$_} } keys %used;
    is_deeply( \@undef, [], 'every var(--x) that is used is defined in the stylesheet' );
    for my $cls (qw( tier-good tier-legacy tier-weak tier-none sec-note sec-note--weak
                     sec-note-title result-subhead sub-title inline-field is-hidden )) {
        like( $css, qr/\.\Q$cls\E\b/, "the stylesheet defines .$cls" );
    }
}

#--- U6: the PDF shows the Security notes where the HTML page does --------------
{
    my ($pdfsec) = $src =~ /(# ---- online check: protocols & ciphers.*?# every certificate in the chain)/s;
    ok( $pdfsec, 'PDF protocols & ciphers section located' );
    my $notes = index( $pdfsec, '$notes->( $ctx->{tls_issues}' );
    my $list  = index( $pdfsec, 'for my $r ( @{ $ctx->{ciphers} } ) {' . "\n" . '      my $label' );
    ok( $notes > 0 && $list > $notes, 'the notes come before the per-protocol cipher list, as in the HTML' );
    like( $src, qr/my \$notes = sub \{[\s\S]{0,200}\$section->\(\$title\);\s*\n\s*\$para->\( \$intro,[^\n]*keep => 60/,
          'the notes heading is kept together with its intro and first note' );
}

#--- U4: one button class --------------------------------------------------------
{
    unlike( $src, qr/btn-primary/, 'no btn-primary in the markup: every button uses "btn"' );
    unlike( $css, qr/btn-primary/, 'the stylesheet no longer defines .btn-primary' );
    unlike( "$src$css", qr/btn-gray|conv-group/, 'the unused .btn-gray / .conv-group rules are gone' );
    unlike( $src, qr/chomp\( my \$why = \$\@/, '_ssh_decode_meta no longer keeps an unused $why' );
}

#--- t/50 stays skipped on native-only platforms ---------------------------------
{
    my $t50 = do { local $/; open my $f, '<', "$FindBin::Bin/50-container-config.t" or die; <$f> };
    like( $t50, qr/if \( \$\^O ne 'linux' \) \{\s*plan skip_all/,
          't/50 is skipped on non-Linux (AIX: no container targets in the Makefile)' );
    unlike( $t50, qr/-x "\$_\/podman"/, 't/50 is not gated on podman in PATH (it must run inside the image)' );
}

done_testing();
