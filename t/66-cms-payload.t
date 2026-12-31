#
# t/66-cms-payload.t - the CMS "Signed content" payload processing: content-type
# sniffing (text vs binary, HTML/XML/JSON/.eml/PEM, charset), the byte/hex/eml
# helpers, and extraction of the encapsulated content straight from a SignedData
# DER (which must work even with no embedded signer certificate).
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( '%EML_LABEL',
    map { "sub $_" } qw/_tlv _der_oid _cms_econtent_der _payload_sniff _looks_json
      _looks_eml _fmt_bytes _hexdump _eml_headers/ );

# predeclare the eval-populated hash so its single read below is not flagged
# "used only once" (load_decls fills main::EML_LABEL via a string eval)
our %EML_LABEL;

#--- _payload_sniff: textual kinds ---------------------------------------------
sub kind { my $s = main::_payload_sniff( $_[0] ); $s->{kind} }
sub cs   { my $s = main::_payload_sniff( $_[0] ); $s->{charset} // '' }

is( kind("<!DOCTYPE html>\n<html><body>x</body></html>"), 'html', 'doctype -> html' );
is( kind("<html><head></head></html>"),                   'html', '<html> -> html' );
is( kind("<div class=\"a\">text</div>\n"),                'html', 'bare html tag -> html' );
is( kind("<?xml version=\"1.0\"?>\n<root/>"),             'xml',  'xml declaration -> xml' );
is( kind("{\n  \"a\": 1\n}\n"),                            'json', 'json object -> json' );
is( kind("[1,2,3]"),                                        'json', 'json array -> json' );
is( kind("-----BEGIN CERTIFICATE-----\nMII...\n-----END CERTIFICATE-----\n"), 'pem', 'PEM -> pem' );
is( kind("From: a\@x\nTo: b\@y\nSubject: Hi\n\nbody\n"),   'eml',  'RFC822 headers -> eml' );
is( kind("Received: from mx\nFoo: bar\n\nx"),              'eml',  'Received: -> eml' );
is( kind("just some words\nacross lines\n"),               'text', 'plain text -> text' );

#--- _payload_sniff: charset + binary ------------------------------------------
is( cs("plain ascii"),                 'ASCII',          'ascii charset' );
is( cs("G\xc3\xb6ppingen \xc3\x84\xc3\x96\xc3\x9c"), 'UTF-8', 'valid UTF-8 high bytes -> text/UTF-8' );
isnt( kind("G\xc3\xb6ppingen \xc3\x84\xc3\x96\xc3\x9c"), 'binary',
      'UTF-8 text is NOT misclassified as binary' );
like( cs("Caf\xe9 \xfcber"), qr/Latin-1|8-bit/, 'invalid UTF-8 8-bit -> Latin-1 text' );
is( kind("abc\x00\x01\x02def"),        'binary',         'NUL byte -> binary' );
is( kind("\x25PDF-1.4\nstuff"),        'binary',         'PDF magic -> binary' );
{
    my $s = main::_payload_sniff("\x25PDF-1.4\n");  is( $s->{label}, 'PDF document', 'PDF labelled' );
}
{
    my $s = main::_payload_sniff("\x89PNG\r\n\x1a\n...."); is( $s->{label}, 'PNG image', 'PNG labelled' );
}
{
    my $s = main::_payload_sniff("\x7fELF\x02\x01\x01");   like( $s->{label}, qr/ELF/, 'ELF labelled' );
}
{
    my $s = main::_payload_sniff("PK\x03\x04rest");        like( $s->{label}, qr/ZIP/, 'ZIP labelled' );
}
is( main::_payload_sniff('')->{kind}, 'binary', 'empty payload -> binary (nothing to show)' );

#--- helpers --------------------------------------------------------------------
is( main::_fmt_bytes(512),      '512 bytes', 'bytes under 1 KiB' );
is( main::_fmt_bytes(2048),     '2.0 KiB',   'KiB' );
is( main::_fmt_bytes(3*1024*1024), '3.0 MiB','MiB' );

like( main::_hexdump("ABC"), qr/^00000000  41 42 43\s+ABC/, 'hexdump offset + hex + ascii' );
like( main::_hexdump("a\x00b"), qr/a\.b/, 'hexdump non-printables shown as dots' );

{
    my $h = main::_eml_headers("From: a\@x\nSubject: Hello\n  World\nDate: today\n\nbody");
    is( $h->{from},    'a@x',         'eml From parsed' );
    is( $h->{subject}, 'Hello World', 'folded Subject unfolded' );
    is( $h->{date},    'today',       'eml Date parsed' );
}
is( $EML_LABEL{'message-id'}, 'Message-ID', 'eml label map' );

#--- extraction from a real SignedData (needs openssl) --------------------------
SKIP: {
    my $o = main::find_openssl();
    skip 'openssl not found', 4 unless $o;
    my $dir = File::Temp::tempdir( CLEANUP => 1 );
    my $run = sub { main::quiet_run( $o, @_ ) == 0 };
    $run->( 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/k.key",
        '-out', "$dir/k.crt", '-days', '2', '-subj', '/CN=S', '-sha256' ) or skip 'req', 4;
    open my $pf, '>', "$dir/p.html"; print $pf "<!DOCTYPE html>\n<html>ok</html>\n"; close $pf;
    my $slurp = sub { local $/; open my $f, '<:raw', $_[0] or return undef; my $x = <$f>; close $f; $x };

    # attached, WITHOUT an embedded signer cert -> direct DER extraction must work
    $run->( 'cms', '-sign', '-binary', '-nodetach', '-nocerts', '-in', "$dir/p.html",
        '-signer', "$dir/k.crt", '-inkey', "$dir/k.key", '-md', 'sha256',
        '-outform', 'DER', '-out', "$dir/att.p7m" ) or skip 'sign attached', 4;
    my $payload = main::_cms_econtent_der( $slurp->("$dir/att.p7m") );
    ok( defined $payload, 'attached eContent extracted even with no embedded cert' );
    like( $payload // '', qr/<html>ok<\/html>/, 'extracted payload matches the input' );
    is( main::_payload_sniff( $payload // '' )->{kind}, 'html', 'extracted payload sniffed as HTML' );

    # detached -> no eContent
    $run->( 'cms', '-sign', '-binary', '-in', "$dir/p.html",
        '-signer', "$dir/k.crt", '-inkey', "$dir/k.key", '-md', 'sha256',
        '-outform', 'DER', '-out', "$dir/det.p7s" ) or skip 'sign detached', 1;
    is( main::_cms_econtent_der( $slurp->("$dir/det.p7s") ), undef,
        'detached SignedData has no encapsulated content' );
}

done_testing();
