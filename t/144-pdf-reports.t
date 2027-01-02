#!/usr/bin/perl
# t/144-pdf-reports.t - the PDF reports say what the page says, completely and
# legibly (the check of all generated PDF files, P1 to P16):
#   text      characters the standard fonts lack are shown by number, umlauts as
#             they are; long cells are wrapped, not cut
#   layout    no heading alone at the end of a page, a long table repeats its head
#   colours   the classes of the page (UNTRUSTED is a caution)
#   content   cover badge in the words of the assessment, "not judged" without
#             one, one line per server certificate; key size, critical flags,
#             path length, policies, SCT results, requested checks, added CA
#             certificates, signing requests, unread keys
#   path      one path per server certificate, indented by level
#   offer     file names, and a message when there is no report
#   audit     what the comparison of 144 pages with their reports found: the
#             summary of a PKCS#12 or keystore, parameters, CRLs and saved OCSP
#             responses, all rows of a key box, the note under the assessment,
#             one spelling of the hash, "1 day"
use strict;
use warnings;
use FindBin;
use Test::More;
require "$FindBin::Bin/testlib.pl";

*CGI::escapeHTML = sub { my $s = shift; return '' unless defined $s;
    $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g; $s } unless defined &CGI::escapeHTML;

our ( $HAVE_PDF, $VERSION ) = ( 1, 'x' );
our $CROSS_CERT_NOTE;                       # the sentence on a cross-certificate, loaded from the tool below
main::load_decls( main::pdf_decls(), ( map { "sub $_" } qw(
    report_pdf _pdf_paths _page_rows _report_base pdf_offer esc row row_text row_copy
    _pdf_obj_add _pdf_short_value _pdf_container_rows _cross_root_absent _fp
    _tlv _spki_from_cert_der _spki_rsa_bits _key_size_text ) ),
    '%KU_BIT', '%EKU_NAME', '%EKU_BY_NAME' );
{
    my ($note) = main::tool_src() =~ /^(\$CROSS_CERT_NOTE = .*?;\n)/ms;
    eval $note; die $@ if $@;                  ## no critic: the text of the tool itself
}

#--- text -----------------------------------------------------------------------
is( _pdf_text("J\xfcrgen M\xfc\xdfig"),           "J\xfcrgen M\xfc\xdfig", 'umlauts as characters stay' );
is( _pdf_text("J\xc3\xbcrgen"),                   "J\xfcrgen",             'umlauts as UTF-8 bytes are decoded' );
is( _pdf_text("\x{20ac} \x{201e}a\x{201c} \x{2013}"), "\x{20ac} \x{201e}a\x{201c} \x{2013}", 'the other characters of Windows-1252 stay' );
is( _pdf_text("\x{8a3c}\x{141}\xf3d\x{17a}"),     '<U+8A3C><U+0141>' . "\xf3" . 'd<U+017A>', 'any other character is shown by its number' );
is( _pdf_text("\x{430}cme.com"),                  '<U+0430>cme.com', 'a Cyrillic "a" is not taken for a Latin one, nor dropped' );
is( _pdf_text("a\x{202e}b\x07c\x{ad}d"),          'a<U+202E>b<U+0007>c<U+00AD>d', 'control characters and invisible ones are shown' );
is( _pdf_text("a\nb\tc\x{a0}d"),                  "a\nb c d", 'a line feed stays, tab and fixed space are spaces' );
is( _pdf_text( _pdf_text("\x{8a3c}") ),           '<U+8A3C>', 'twice is the same as once' );
is( _pdf_text(undef),                             '', 'undef is empty' );
is( _html_plain("&laquo;\xc3\x9cnal&raquo;"),     "\xab\xdcnal\xbb", 'UTF-8 bytes of the page beside an entity' );

#--- colours --------------------------------------------------------------------
my %want = ( UNTRUSTED => 'warn', 'NOT YET VALID' => 'warn', DISTRUSTED => 'bad', 'DISTRUSTED (Chrome 153+)' => 'bad', REJECTED => 'bad', EXPIRED => 'bad',
             TRUSTED => 'ok', OK => 'ok', CAUTION => 'warn', FAIL => 'bad', yes => 'ok', no => 'bad', unknown => 'warn', 'not revoked' => 'ok',
             'CRL: REVOKED' => 'bad', 'OCSP: good' => 'ok', 'CRL: unknown' => 'warn', 'CRL: not published' => 'soft', 'signature INVALID' => 'bad',
             'signature valid' => 'ok', 'not verified (unknown log)' => 'warn', 'not CT-compliant' => 'warn' );
is( _pdf_state($_), $want{$_}, "colour of \"$_\": $want{$_}" ) for sort grep { $_ ne 'not CT-compliant' } keys %want;
isnt( _pdf_state('not CT-compliant'), 'ok', '"not CT-compliant" is not green' );

#--- rows of the page -------------------------------------------------------------
is_deeply( [ _page_rows( row_text( 'A', "x < y" ) . row( 'B (critical)', '<pre class="block">one' . "\n" . '&nbsp;&nbsp;two</pre>' )
                       . row( 'C', '<span class="st-success">www &#10003; matches</span><br>next' ) . row_copy( 'D', 'ab:cd' ) ) ],
           [ [ 'A', 'x < y' ], [ 'B (critical)', "one\ntwo" ], [ 'C', "www matches\nnext" ], [ 'D', 'ab:cd' ] ], '_page_rows: label and text, line breaks kept, no button' );

#--- certification paths -----------------------------------------------------------
{
    my $c = sub { my ( $s, $i, %o ) = @_; return { fields => { subject_dn => $s, issuer_dn => $i, selfsigned => $s eq $i ? 1 : 0, %o } } };
    my $p = sub { return join ' ', map { "$_->[1]\@$_->[0]" . ( $_->[2] ? '*' : '' ) } @{ _pdf_paths( [@_] ) } };
    is( $p->( $c->(qw(L CA)), $c->(qw(CA R)), $c->(qw(R R)) ), '0@0 1@1 2@2', 'one chain: leaf, CA, root' );
    is( $p->( $c->(qw(L1 CA)), $c->(qw(CA R)), $c->(qw(R R)), $c->(qw(L2 CA)), $c->(qw(L3 R)) ), '0@0 1@1 2@2 3@0 1@1* 2@2* 4@0 2@1*',
        'several leaves: each with its path, indented by level, a CA seen before is marked' );
    is( $p->( $c->(qw(R1 R1)), $c->(qw(R2 R2)), $c->(qw(R3 R3)) ), '0@0 1@0 2@0', 'a store of roots: all at the left' );
    is( $p->( $c->( 'L', 'CA', aki => 'B' ), $c->( 'CA', 'R', ski => 'A' ), $c->( 'CA', 'R', ski => 'B' ), $c->(qw(R R)) ), '0@0 2@1 3@2 1@0 3@1*',
        'two CA certificates of one name: the one with the key identifier' );
    is( $p->( $c->(qw(A B)), $c->(qw(B A)) ), '0@0 1@1', 'a circle of names ends' );
}

#--- file names ----------------------------------------------------------------------
is( _report_base('www.acme.com'),                          'www.acme.com',     'file name: a host name' );
is( _report_base("M\xfcller, J\xf6rg"),                    'Mueller_Joerg',    'file name: umlauts are written out' );
is( _report_base("Andr\xe9"),                              'Andre',            'file name: accents are dropped' );
is( _report_base('*.acme.com'),                            'wildcard.acme.com', 'file name: a wildcard' );
is( _report_base( "\x{8a3c} \xf3d", 'www.acme.jp', 'x' ),  'www.acme.jp',      'file name: another script: the DNS name instead' );
is( _report_base( "\x{8a3c}", undef, 'sha256-0123' ),      'sha256-0123',      'file name: ... or the fingerprint' );
is( _report_base( undef, undef ),                          'certificate',      'file name: nothing at all' );
unlike( _report_base("../a/b\0c\"; x=1"), qr/[^A-Za-z0-9._-]|^\./, 'file name: only plain characters' );

#--- the size of an RSASSA-PSS key (Crypt::OpenSSL::X509 has no modulus for it) --------
{
    my $t   = sub { my ( $tag, $c ) = @_; my $l = length $c; chr($tag) . ( $l < 128 ? chr $l : $l < 256 ? "\x81" . chr $l : "\x82" . pack 'n', $l ) . $c };
    my $pss = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a";
    my $crt = sub {
        my ($n) = @_;
        my $spki = $t->( 0x30, $t->( 0x30, $pss ) . $t->( 0x03, "\0" . $t->( 0x30, $t->( 0x02, $n ) . $t->( 0x02, "\1\0\1" ) ) ) );
        return $t->( 0x30, $t->( 0x30, $t->( 0xA0, $t->( 0x02, "\2" ) ) . $t->( 0x02, "\1" ) . $t->( 0x30, $pss ) . $t->( 0x30, '' )
            . $t->( 0x30, $t->( 0x17, '260101000000Z' ) . $t->( 0x17, '270101000000Z' ) ) . $t->( 0x30, '' ) . $spki ) . $t->( 0x30, $pss ) . $t->( 0x03, "\0x" ) );
    };
    is( _spki_rsa_bits( $crt->( "\0\x80" . "\1" x 255 ) ), 2048, 'RSASSA-PSS key: 2048 bits, not the 2160 of the bit string' );
    is( _spki_rsa_bits( $crt->( "\x7f" . "\1" x 255 ) ),   2047, '... to the bit' );
    is( _spki_rsa_bits('junk'), undef, '... undef for junk' );
}

#--- a message instead of a missing button ------------------------------------------------
{
    no warnings 'redefine', 'once';
    local *main::conv_tmp_reap     = sub { };
    my $tok = 'a' x 32;
    my $got;
    local *main::conv_bundle_store = sub { $got = shift; return $tok };
    local *main::pdf_export_form   = sub { "FORM $_[0] $_[1]" };
    local *main::page_banner       = sub { "BANNER $_[0] $_[1]" };
    my $log = '';
    local $SIG{__WARN__} = sub { $log .= $_[0] };
    is( pdf_offer( '%PDF', '', 'cert-report-x', 'detail' ), "FORM $tok detail", 'a report: the button' );
    is_deeply( $got, { pdf => '%PDF', cn => 'cert-report-x', pdf_name => 'cert-report-x' }, '... stored under its name' );
    is( $log, '', '... nothing in the log' );
    like( pdf_offer( undef, "no font metrics at x line 1.\n", 'n', 'd' ), qr/^BANNER warn .*could not be made/, 'no report: a message on the page' );
    like( $log, qr/^decode_cer: no PDF report: no font metrics/, '... and the reason in the error log' );
    ( $log, $tok ) = ( '', undef );
    like( pdf_offer( '%PDF', '', 'n', 'd' ), qr/^BANNER warn /, 'a report that cannot be stored: the message as well' );
    like( $log, qr/could not be stored/, '... with this reason in the log' );
}

#--- the reports themselves -------------------------------------------------------------------
SKIP: {
    skip 'PDF::API2 not installed', 1 unless eval { require PDF::API2; 1 };
    my ( @text, $page );                      # [ page, y, text ] in the order of drawing
    {
        no warnings 'redefine', 'once';
        my ( $np, $tx, $tr ) = ( \&PDF::API2::page, \&PDF::API2::Content::text, \&PDF::API2::Content::translate );
        my $y = 0;
        *PDF::API2::page               = sub { $page++; goto &$np };
        *PDF::API2::Content::translate = sub { $y = $_[2]; goto &$tr };
        *PDF::API2::Content::text      = sub { push @text, [ $page, $y, $_[1] ]; goto &$tx };
    }
    my $run = sub { my ($code) = @_; ( $page, @text ) = (0); my $r = eval { $code->() }; diag $@ if $@; return $r };
    my $all = sub { return join "\n", map { $_->[2] } @text };
    my $doc = sub {
        my ($body) = @_;
        $run->( sub { my ( $g, $t, $y ); my $K = _pdf_kit( title => 'T', tag => 'tag', when => 'now', gfx => \$g, txt => \$t, y => \$y );
                      $K->{new_page}->(); $body->( $K, \$y ); $K->{pdf}->stringify } );
    };

    # a heading goes with what follows, wherever the page ends
    my $alone = 0;
    for my $fill ( 40 .. 62 )
    {
        $doc->( sub { my ($K) = @_; $K->{kv}->( [ map { [ "k$_", 'v' ] } 1 .. $fill ] );
                      $K->{band}->('BAND'); $K->{section}->('SECTION'); $K->{kv}->( [ [ 'first', 'row' ] ] ); } );
        my %p = map { $_->[2] => $_->[0] } @text;
        $alone++ if $p{BAND} != $p{first} || $p{SECTION} != $p{first};
    }
    is( $alone, 0, 'band and section are on the page of their first row, for every fill of the page' );

    # tables: everything is there, wrapped; a long one repeats its head
    my $words = join ' ', map { "word$_" } 1 .. 60;
    $doc->( sub { my ($K) = @_; $K->{grid}->( [ [ 'Name', 0.3 ], [ 'State', 60 ], [ 'Detail', 0.5 ] ],
                    [ [ 'a', 'UNTRUSTED', $words ], map { [ "row$_", 'OK', 'x' ] } 1 .. 90 ], state_col => 1 ); } );
    is( scalar( () = $all->() =~ /\bword\d+\b/g ), 60, 'a long cell: every word is printed' );
    is( scalar( grep { $_->[2] eq 'Detail' } @text ), $page, "a table over $page pages: the head on each" );
    cmp_ok( $page, '>', 1, '... (it is longer than one page)' );
    $doc->( sub { my ($K) = @_; $K->{grid}->( [ [ 'A', 1 ] ], [ [ 'x' x 400 ] ] ); } );
    is( length( join '', grep { /^x+$/ } map { $_->[2] } @text ), 400, 'a word longer than the line is broken, not cut' );
    is( scalar( grep { $_->[1] < 54 - 21 && $_->[2] ne '' } @text ), 0, 'nothing is drawn below the footer' );

    #--- certificate report
    my $f = sub { return { subject_cn => 'www.acme.com', subject_dn => 'CN=www.acme.com', issuer_dn => 'CN=CA', issuer_cn => 'CA', version => 'v3', serial_dec => 1,
                           validity_state => 'valid', validity_days => 9, is_ca => 0, pubkey_alg => 'Ed25519', key_size => '256 bits (Ed25519)', bc_is_ca => 0, bc_present => 1, @_ } };
    my $ca = { cn => 'CA', from_cache => 1, fields => $f->( subject_cn => 'CA', subject_dn => 'CN=CA', issuer_dn => 'CN=CA', selfsigned => 1, is_ca => 1, is_root => 1,
                 bc_is_ca => 1, bc_crit => 1, bc_pathlen => 0, page_rows => [ [ 'Policy constraints (critical)', 'require explicit policy after 3 certificate(s)' ],
                 [ 'Policy mappings', '1.2.3 -> 1.2.4' ], [ 'Certificate policies', 'Policy: 1.2.3' ], [ 'Version', 'not taken over' ] ] ) };
    my $leaf = { cn => 'www.acme.com', fields => $f->( subject_ou => 'Unit', eku => [ 'serverAuth', 'clientAuth' ], eku_crit => 1,
                 page_rows => [ [ 'Identity match', "www.acme.com matches (DNS SAN)" ], [ 'Suitable for codeSigning', 'NOT suitable for codeSigning - no EKU' ] ],
                 sct_rows => [ [ 'Argon 2027', '2026-12-29 08:00:00.000 UTC', 'signature valid' ], [ 'log 01...', '2026-12-30 08:00:00.000 UTC', 'signature INVALID' ] ],
                 ct_policy => [ 'indeterminate', 'the reason' ] ) };
    my $lf = sub { my ( $cn, $worst, $label ) = @_; return { cn => $cn, trust => [ [ 'Mozilla', 'UNTRUSTED', '' ] ], trust_notes => [], path => [],
                   combined => { worst => $worst, label => $label, dims => [ [ 'Trust', $worst, 'x' ] ] } } };

    $run->( sub { report_pdf( [ $leaf, $ca ], { leaves => [ $lf->( 'www.acme.com', 1, 'VALID WITH CAUTIONS' ) ] } ) } );
    my $t = $all->();
    like( $t, qr/^VALID WITH CAUTIONS\nwww\.acme\.com\n/m, 'cover: the words of the Overall assessment' );
    unlike( $t, qr/^(?:CHECK|FAILED)$/m, '... and no others' );
    like( $t, qr/2 certificates in this decode, 1 of them added from/, 'cover: CA certificates added from the cache are counted' );
    like( $t, qr/^Source\nfrom the CA cache, not part of the input$/m, '... and marked at the certificate' );
    like( $t, qr/^- root, from the CA cache$/m, '... and in the path' );
    like( $t, qr/^Org\. unit\nUnit$/m, 'the label "Org. unit"' );
    like( $t, qr/^Extended key usage\nserverAuth, clientAuth \(critical\)$/m, '"critical" is a flag, not a usage' );
    like( $t, qr/^Basic constraints\nCA:TRUE, path length 0 \(critical\)$/m, 'path length and critical flag of a CA' );
    like( $t, qr/^Algorithm\nEd25519$/m, 'the algorithm of an Ed25519 key' );
    like( $t, qr/^Policy constraints \(critical\)\nrequire explicit policy after 3 certificate\(s\)$/m, 'policy constraints' );
    like( $t, qr/^Policy mappings\n1\.2\.3 -> 1\.2\.4$/m, 'policy mappings' );
    like( $t, qr/^Certificate policies\n1\.2\.3$/m, 'policies without the word "Policy" before each' );
    unlike( $t, qr/not taken over/, 'only the rows that are asked for' );
    like( $t, qr/^Suitable for codeSigning\nNOT suitable for codeSigning - no EKU$/m, 'the purpose that was asked for' );
    like( $t, qr/^Argon 2027\n.*\nsignature valid\nlog 01\.\.\.\n.*\nsignature INVALID$/m, 'each SCT with the result of its check' );
    like( $t, qr/^CT policy: indeterminate - the reason$/m, 'the CT policy with its reason' );

    $run->( sub { report_pdf( [ $leaf, $ca ], { leaves => [ $lf->( 'a.acme.com', 2, 'VALID - all checks passed' ), $lf->( 'b.acme.com', 0, 'NOT VALID' ) ] } ) } );
    like( $all->(), qr/^VALID\na\.acme\.com\nNOT VALID\nb\.acme\.com\n2 certificates judged\./m, 'cover: one line per server certificate' );

    for my $c ( [ {}, {}, 'NOT JUDGED' ], [ { validity_state => 'expired' }, {}, 'EXPIRED' ], [ { validity_state => 'not_yet' }, {}, 'NOT YET VALID' ],
                [ {}, { revocation => [ [ 'www.acme.com', 'OCSP: REVOKED', 'x' ] ] }, 'REVOKED' ], [ {}, { revocation => [ [ 'www.acme.com', 'OCSP: good', 'x' ] ] }, 'NOT JUDGED' ] )
    {
        $run->( sub { report_pdf( [ { cn => 'x', fields => $f->( %{ $c->[0] } ) } ], $c->[1] ) } );
        like( $all->(), qr/^\Q$c->[2]\E\nwww\.acme\.com\n.*?The chain was not validated in this decode/ms, "cover without an assessment: $c->[2], and why" );
    }

    $run->( sub { report_pdf( [$leaf], { csrs => [ { cn => 'req.acme.com', rows => [ [ 'Subject DN', '/CN=req.acme.com' ], [ 'Self-signature', 'valid' ] ] } ],
                                         keys => [ { type => 'ENCRYPTED PRIVATE KEY (key 1 of the input)', note => 'not read: encrypted key - passphrase required' } ],
                                         match => [ [ 'Private key matches certificate', 'unknown', "could not read the key's public parameters" ] ] } ) } );
    $t = $all->();
    like( $t, qr/^Signing request 1 of 1  -  req\.acme\.com\nSubject DN\n\/CN=req\.acme\.com\nSelf-signature\nvalid$/m, 'a signing request with its content' );
    like( $t, qr/^Status\nnot read: encrypted key - passphrase required$/m, 'a key that could not be read, and why' );
    like( $t, qr/^unknown\ncould not read the key's public parameters$/m, 'the reason of an unknown match' );

    #--- audit: the report says what the page says about the file and the other objects
    $run->( sub { report_pdf( [ $leaf, $ca ], { leaves => [ $lf->( 'www.acme.com', 1, 'VALID WITH CAUTIONS' ) ],
        source => 'Source: PKCS#12 / PFX container.', container_title => 'PKCS#12 / PFX container',
        container => [ [ 'Password / MAC', 'the MAC does NOT match - the file was changed after it was written' ], [ 'Encryption', 'PBES2 with AES-256-CBC' ],
                       [ 'Protection', "integrity check with SHA-1\nWrite the file again" ], [ 'Friendly name', 'leaf seven' ], [ 'Key matches certificate', 'yes' ] ],
        objects => [ { head => 'CRL #1 - O=ACME, CN=CA', rows => [ [ 'Scope', 'delta CRL, base CRL number 3' ], [ 'Security warnings', 'signed with SHA-1' ] ] },
                     { head => 'DH parameters #1 - 2048-bit', rows => [ [ 'Prime size', '2048 bits' ] ] } ],
        keys => [ { type => 'RSA 2048-bit', pin => 'PIN=', extra => [ [ 'Stored encrypted', 'no' ], [ 'NIST status', 'acceptable through 2028' ], [ 'Security warnings', 'weak' ] ] } ] } ) } );
    $t = $all->();
    like( $t, qr/^Source: PKCS#12 \/ PFX container\.\nPKCS#12 \/ PFX container\nPassword \/ MAC\nthe MAC does NOT match - the file was changed after it was written\nEncryption\nPBES2 with AES-256-CBC\nProtection\nintegrity check with SHA-1\nWrite the file again\nFriendly name\nleaf seven\nKey matches certificate\nyes$/m,
          'PKCS#12: the summary of the file stands in front of the certificates' );
    cmp_ok( index( $t, 'PKCS#12 / PFX container' ), '<', index( $t, 'Certificate 1 of 2' ), '... before the first certificate' );
    like( $t, qr/^CRL #1 - O=ACME, CN=CA\nScope\ndelta CRL, base CRL number 3\nSecurity warnings\nsigned with SHA-1\nDH parameters #1 - 2048-bit\nPrime size\n2048 bits$/m, 'a CRL and parameters of the input with their rows' );
    like( $t, qr/^Private keys\nType\nRSA 2048-bit\nSPKI pin\nPIN=\nStored encrypted\nno\nNIST status\nacceptable through 2028\nSecurity warnings\nweak$/m, 'a key with the other rows of its box' );
    like( $t, qr/^Aggregate of the checks run for this certificate; it summarises the sections of this report and is not itself a browser's decision\.$/m,
          'the note under the Overall assessment' );
    $run->( sub { report_pdf( [$leaf], { source => 'Source: Java KeyStore (JKS).' } ) } );
    unlike( $all->(), qr/^Container$|Aggregate of the checks/m, 'no summary rows, no assessment: no section and no note for them' );

    # wording: the hash as on the page, one day, the state in lower case and nothing else
    $run->( sub { report_pdf( [ { cn => 'x', fields => $f->( validity_days => 1, sig_enc => 'RSA', sig_hash => 'SHA256' ) } ], {} ) } );
    $t = $all->();
    like( $t, qr/^Signature\nRSA \/ SHA-256$/m, 'the hash of the signature is written as on the page' );
    like( $t, qr/^Status\nVALID - 1 day remaining$/m, 'one day is "1 day"' );
    like( $t, qr/Validity: valid - 1 day remaining\./, '... in the summary line too' );
    $run->( sub { report_pdf( [ { cn => 'x', fields => $f->( validity_state => 'expired', validity_days => 1 ) } ], {} ) } );
    like( $all->(), qr/Validity: expired \(1 day ago\)\./, 'expired one day ago' );
    $run->( sub { report_pdf( [ { cn => 'x', fields => $f->( validity_days => 40, date_form => 0 ) } ], {} ) } );
    like( $all->(), qr/Validity: not judged - a validity date is not in the form RFC 5280 requires \(UTC with seconds/, 'summary line: the state in lower case, "RFC 5280" and "UTC" as they are' );
    $run->( sub { report_pdf( [ { cn => 'x', fields => $f->( validity_state => 'not_yet' ) } ], {} ) } );
    like( $all->(), qr/Validity: not yet valid\./, '... "not yet valid"' );

    # the helpers that collect the rows
    {
        our @PDF_OBJ_ROWS;
        local @PDF_OBJ_ROWS;
        my $hex = 'ab' x 256;
        _pdf_obj_add( '<div class="tool-section"><h2 class="tool-section-title"><span class="cert-index">DH parameters #2</span><span class="cn">2048-bit</span></h2>'
                    . '<table class="kv">' . row_text( 'Prime size', '2048 bits' ) . row( 'Prime p', qq{<span class="v-mono">$hex</span>} )
                    . row( 'Revoked serials', join( '<br>', map { "0$_ ($_)" } 1 .. 30 ) ) . row( 'Full list', '<a class="btn" href="?crlcsv=x">Download CSV (30 entries)</a>' )
                    . row( 'Security warnings', '<span class="rev-unknown">&#9888; weak parameters</span>' ) . "</table></div>" );
        is( scalar @PDF_OBJ_ROWS, 1, '_pdf_obj_add: one entry' );
        is( $PDF_OBJ_ROWS[0]{head}, 'DH parameters #2 - 2048-bit', '... the headline of the box' );
        my %r = map { $_->[0] => $_->[1] } @{ $PDF_OBJ_ROWS[0]{rows} };
        is( $r{'Prime size'}, '2048 bits', '... a row as it is' );
        is( $r{'Prime p'}, ( 'ab' x 24 ) . '...' . ( 'ab' x 8 ) . ' (512 hex digits, in full on the page)', '... a long number by its ends and its length' );
        like( $r{'Revoked serials'}, qr/\A01 \(1\)\n.*\n012 \(12\)\n\.\.\. \(18 more lines on the page\)\z/s, '... a long list by its first 12 lines' );
        ok( !exists $r{'Full list'}, '... the download button is left out' );
        like( $r{'Security warnings'}, qr/^\s*weak parameters$/, '... the warning without the sign the fonts lack' );
        _pdf_obj_add('<p>no table</p>'); _pdf_obj_add(undef);
        is( scalar @PDF_OBJ_ROWS, 1, '... nothing for a box without rows' );
        is( _pdf_short_value('abc'), 'abc', '_pdf_short_value: a short value stays' );
        is( _pdf_short_value( 'a1' x 72 ), 'a1' x 72, '... 144 hex digits stay' );
        is( _pdf_short_value(undef), '', '... undef is empty' );
        is( _pdf_short_value( "x\n" x 14 ), "x\n" x 14, '... 14 lines stay' );
        my $page = '<div class="tool-section"><h2 class="tool-section-title">PKCS#12 / PFX</h2>' . "\n" . '<table class="kv">' . "\n"
                 . row( 'Password / MAC', '<span class="st-failed">&#9888; no MAC</span> &ndash; the file has no integrity check' ) . row_text( 'Certificates', 2 ) . "</table>\n</div>\n"
                 . '<div class="tool-section"><h2 class="tool-section-title">Certificate #1</h2><table class="kv">' . row_text( 'Serial', '01' ) . '</table></div>';
        is_deeply( [ _pdf_container_rows($page) ], [ [ 'Password / MAC', 'no MAC - the file has no integrity check' ], [ 'Certificates', '2' ] ],
                   '_pdf_container_rows: the summary table of a PKCS#12 page and nothing of the certificates' );
        ( my $jks = $page ) =~ s{PKCS#12 / PFX}{Java KeyStore};
        is( scalar( () = _pdf_container_rows($jks) ), 2, '... of a keystore page' );
        is( scalar( () = _pdf_container_rows('<h2 class="tool-section-title">Certificate chain</h2><table class="kv">' . row_text( 'A', 'b' ) . '</table>') ), 0, '... none on another page' );
        is( scalar( () = _pdf_container_rows(undef) ), 0, '... none for undef' );
    }
    my $srcall = main::tool_src();
    is( scalar( () = $srcall =~ /^  _pdf_obj_add\(\$out\);/mg ) + scalar( () = $srcall =~ /^    _pdf_obj_add\(\$out\);/mg ), 6,
        'DH, DSA and EC parameters, the CRL view and both ends of the OCSP response view hand their box to the report' );
    like( $srcall, qr/\@PDF_CSR_ROWS = \@PDF_OBJ_ROWS = \(\);/, 'the rows are emptied with every result page' );
    like( $srcall, qr/container => \[ _pdf_container_rows\(\$h\) \], container_title => 'PKCS#12 \/ PFX container'/, 'the PKCS#12 page passes its summary on' );
    like( $srcall, qr/container => \[ _pdf_container_rows\(\$h\) \], container_title => 'Java KeyStore'/, 'the keystore page passes its summary on' );
    like( $srcall, qr/\[ 'Format', \( \( \$key->\{stream\} \/\/ '' \) eq 'binary input' \? 'Binary OpenPGP public key' : 'ASCII-armoured OpenPGP public key' \)/, 'OpenPGP report: the row "Format"' );

    #--- a cross-certificate is named in the card title, the type, the certification path; the path browsers use
    {
        my $ica  = { cn => 'Acme Issuing CA', idx => 2, der => 'der-2', fields => $f->( subject_cn => 'Acme Issuing CA', subject_dn => 'CN=Acme Issuing CA',
                       issuer_dn => 'CN=Acme New Root R1', issuer_cn => 'Acme New Root R1', is_ca => 1, is_intermediate => 1 ) };
        my $root = { cn => 'Old Root', idx => 4, der => 'der-4', from_cache => 1, fields => $f->( subject_cn => 'Old Root', subject_dn => 'CN=Old Root', issuer_dn => 'CN=Old Root',
                       issuer_cn => 'Old Root', selfsigned => 1, is_ca => 1, is_root => 1 ) };
        my $lf1  = { cn => 'www.acme.com', idx => 1, der => 'der-1', fields => $f->( issuer_dn => 'CN=Acme Issuing CA', issuer_cn => 'Acme Issuing CA' ) };
        my $x    = { key => 'k', cn => 'Acme New Root R1', stores => [ 'Mozilla', 'Chrome' ],
                     roots => [ { store => 'Mozilla', fp => lc _fp('der-store-root'), cn => 'Acme New Root R1' }, { store => 'Chrome', fp => lc _fp('der-store-root'), cn => 'Acme New Root R1' } ] };
        my $cross = sub { return { cn => 'Acme New Root R1', idx => 3, der => 'der-3', @_, fields => $f->( subject_cn => 'Acme New Root R1', subject_dn => 'CN=Acme New Root R1',
                            issuer_dn => 'CN=Old Root', issuer_cn => 'Old Root', is_ca => 1, is_intermediate => 1 ) } };
        my $ctx = { leaves => [ $lf->( 'www.acme.com', 2, 'VALID - all checks passed' ) ] };
        $run->( sub { report_pdf( [ $lf1, $ica, $cross->( cross => $x ), $root ], $ctx ) } );
        my $t = $all->();
        like( $t, qr/^Certificate 3 of 4  -  Intermediate CA \(cross-certificate\)  -  Acme New Root R1$/m, 'cross-certificate: named in the title of its card' );
        like( $t, qr/^Certificate 2 of 4  -  Intermediate CA  -  Acme Issuing CA$/m, '... the CA below it is an intermediate CA only' );
        like( $t, qr/^Type\nIntermediate CA \(cross-certificate\)$/m, '... in the row "Type"' );
        like( $t, qr/^Acme New Root R1\n- intermediate, cross-certificate$/m, '... and in the certification path' );
        like( $t, qr/^Acme Issuing CA\n- intermediate$/m, '... where the CA below it reads "intermediate"' );
        like( $t, qr/^Old Root\n- root, from the CA cache$/m, '... and the root as before' );
        ( my $flat = $t ) =~ s/\n/ /g;
        like( $flat, qr/The path browsers use: #1 www\.acme\.com -> #2 Acme Issuing CA -> Acme New Root R1 \(self-signed root in the trust stores: Mozilla \/ Chrome\)\. They have this root and ignore the cross-certificate #3 and what is above it\./,
              'the path browsers use, with the numbers of the certificates and the stores' );
        like( $flat, qr/\Q$CROSS_CERT_NOTE\E/, '... and the sentence that explains the word' );
        cmp_ok( index( $flat, 'The path browsers use:' ), '>', index( $flat, 'Certification path' ), '... under the certification path' );
        # the root of the stores is one of the certificates of the report: it is in the paths already
        $run->( sub { report_pdf( [ $lf1, $ica, $cross->( cross => { %$x, roots => [ { store => 'Mozilla', fp => lc _fp('der-4'), cn => 'Acme New Root R1' } ] } ), $root ], $ctx ) } );
        ( $flat = $all->() ) =~ s/\n/ /g;
        unlike( $flat, qr/The path browsers use:/, 'the root is among the certificates: no second path' );
        like( $flat, qr/Intermediate CA \(cross-certificate\).*\Q$CROSS_CERT_NOTE\E/, '... the name and the sentence stay' );
        # no cross-certificate: nothing of this
        $run->( sub { report_pdf( [ $lf1, $ica, $cross->(), $root ], $ctx ) } );
        ( $flat = $all->() ) =~ s/\n/ /g;
        unlike( $flat, qr/cross-certificate|The path browsers use/, 'no cross-certificate: the word does not appear' );
        like( $flat, qr/Certificate 3 of 4  -  Intermediate CA  -  Acme New Root R1/, '... and the card title is the plain one' );
        my $rs = main::tool_src();
        like( $rs, qr/^\$CROSS_CERT_NOTE = 'A cross-certificate has the name and the key of a root, but is issued by another CA\. A browser '/m, 'the sentence is one text' );
        like( $rs, qr/^sub render_chain\b.*?\$CROSS_CERT_NOTE/ms, '... of the page' );
        like( $rs, qr/^sub report_pdf\b.*?\$para->\( \$CROSS_CERT_NOTE,/ms, '... and of the report' );
    }

    $run->( sub { report_pdf( [ { cn => 'x', fields => $f->( subject_cn => "\x{430}cme \xfc", subject_dn => "CN=\x{430}cme \xfc" ) } ], {} ) } );
    like( $all->(), qr/^Common name\n<U\+0430>cme \xfc$/m, 'a name with a foreign character is printed in full' );
    is( scalar( grep { $_->[2] =~ /[^\x00-\xff]/ } @text ), 0, '... and nothing reaches the fonts that they lack' );
}

#--- the page: the same faults were there -------------------------------------------------------
{
    my $src = main::tool_src();
    for my $oid ( [ '1.3.101.112', 'Ed25519' ], [ '1.3.101.113', 'Ed448' ] ) {
        like( $src, qr/^our %ALG_OID = \([^;]*'\Q$oid->[0]\E' => '$oid->[1]'/m, "the page names the algorithm of an $oid->[1] key" );
    }
    unlike( $src, qr/map \{ eku_label\(\$_\) \} \@\{ \$decoded->ExtKeyUsage \}/, 'the page does not list "critical" as a key usage' );
    like( $src, qr/'2\.5\.29\.37' => sub \{ \$list->\( \$F->\{eku\} \) \}/, '... nor does the Structure view, which takes the list of the model' );
}
done_testing();
