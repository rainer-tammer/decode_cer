#!/usr/bin/perl
# t/143-policy-path.t - certificate policies along a path (_policy_check) and
# what the PDF report shows of the checks behind the Overall assessment.
#   - RFC 5280 section 6.1: a leaf without a policy, or with one that a CA does
#     not cover, is in order as long as no CA requires a policy; the root is not
#     part of the path; requireExplicitPolicy, inhibitAnyPolicy, policyMappings
#     and inhibitPolicyMapping work, self-issued certificates are not counted.
#     The verdicts of the table are those of "openssl verify -policy_check
#     -policy 2.5.29.32.0" (OpenSSL 3.0) for the same extensions.
#   - the report has the path checks, the revocation results with their reasons
#     and the notes of the trust table, for each server certificate; every
#     "(see ...)" of the assessment names a heading of the page and the report.
# The certificates are plain DER made here: names and extensions, no signature.
use strict;
use warnings;
use FindBin;
use Test::More;
require "$FindBin::Bin/testlib.pl";

*CGI::escapeHTML = sub { my $s = shift; return '' unless defined $s;
    $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s } unless defined &CGI::escapeHTML;

main::load_decls(
    ( map { "sub $_" } qw/
        _tlv _der_oid _der_int _attr_short _dn_string _extensions_der _ext_by_oid
        _tbs_names _dn_rdns _cert_self_issued esc _cert_policies _policy_label _policy_names
        _policy_check _decode_policy_constraints _decode_policy_mappings
        _decode_inhibit_anypolicy/ ),
    '%DN_ATTR', '%POLICY_NAME',
);
main::load_decls( main::pdf_decls() );
{ no warnings 'redefine', 'once'; # the subject is the second name in the certificate
  *main::_cn_of_der = sub { my @cn; while ( $_[0] =~ /\x06\x03\x55\x04\x03\x13(.)/gs ) { push @cn, substr( $_[0], pos $_[0], ord $1 ) } return $cn[1] // '' }; }

#--- a small DER writer --------------------------------------------------------
sub t   { my ( $tag, $c ) = @_; my $l = length $c;
          return chr($tag) . ( $l < 128 ? chr $l : $l < 256 ? "\x81" . chr $l : "\x82" . pack 'n', $l ) . $c }
sub oid { my ( $a, $b, @r ) = split /\./, $_[0]; my $o = chr( 40 * $a + $b );
          for my $n (@r) { my $x = chr( $n & 127 ); while ( $n >>= 7 ) { $x = chr( 128 | $n & 127 ) . $x } $o .= $x }
          return t( 0x06, $o ) }
sub name { return t( 0x30, t( 0x31, t( 0x30, oid('2.5.4.3') . t( 0x13, $_[0] ) ) ) ) }
sub ext  { return t( 0x30, oid( $_[0] ) . t( 0x04, $_[1] ) ) }
my %OID = ( any => '2.5.29.32.0', P => '1.3.6.1.4.1.99999.1', Q => '1.3.6.1.4.1.99999.2', DV => '2.23.140.1.2.1' );
# cert( subject, issuer, pol => [..], req => n, inhmap => n, inhany => n, map => [ [from,to], .. ] )
sub cert {
    my ( $sub, $iss, %o ) = @_;
    my $x = '';
    $x .= ext( '2.5.29.32', t( 0x30, join '', map { t( 0x30, oid( $OID{$_} ) ) } @{ $o{pol} } ) ) if $o{pol};
    $x .= ext( '2.5.29.33', t( 0x30, join '', map { t( 0x30, oid( $OID{ $_->[0] } ) . oid( $OID{ $_->[1] } ) ) } @{ $o{map} } ) ) if $o{map};
    $x .= ext( '2.5.29.36', t( 0x30, ( defined $o{req} ? t( 0x80, chr $o{req} ) : '' ) . ( defined $o{inhmap} ? t( 0x81, chr $o{inhmap} ) : '' ) ) )
        if defined $o{req} || defined $o{inhmap};
    $x .= ext( '2.5.29.54', t( 0x02, chr $o{inhany} ) ) if defined $o{inhany};
    my $alg = t( 0x30, oid('1.2.840.113549.1.1.11') . t( 0x05, '' ) );
    my $key = t( 0x30, t( 0x30, oid('1.2.840.113549.1.1.1') . t( 0x05, '' ) ) . t( 0x03, "\0" . t( 0x30, t( 0x02, "\x11" ) . t( 0x02, "\x03" ) ) ) );
    return t( 0x30, t( 0x30, t( 0xA0, t( 0x02, "\x02" ) ) . t( 0x02, "\x01" ) . $alg . name($iss)
            . t( 0x30, t( 0x17, '260101000000Z' ) . t( 0x17, '270101000000Z' ) ) . name($sub) . $key
            . ( length $x ? t( 0xA3, t( 0x30, $x ) ) : '' ) ) . $alg . t( 0x03, "\0x" ) );
}
my $root = cert( 'Root', 'Root' );

#--- one CA between root and leaf: CA x leaf -----------------------------------
my %ca = (
    'CA any'              => { pol => ['any'] },
    'CA P'                => { pol => ['P'] },
    'CA no policy'        => {},
    'CA any, required'    => { pol => ['any'], req => 0 },
    'CA P, required at 1' => { pol => ['P'], req => 1 },
    'CA P, required at 2' => { pol => ['P'], req => 2 },
    'CA P=Q, required'    => { pol => ['P'], map => [ [ 'P', 'Q' ] ], req => 0 },
    'CA any inhibited, required' => { pol => ['any'], inhany => 0, req => 0 },
);
my %leaf = ( none => {}, P => { pol => ['P'] }, Q => { pol => ['Q'] }, any => { pol => ['any'] } );
my %warn = (    # the leaves that openssl refuses (error 43); every other path is in order
    'CA any, required'    => { none => 1 },
    'CA P, required at 1' => { none => 1, Q => 1 },
    'CA P=Q, required'    => { none => 1, P => 1 },
    'CA any inhibited, required' => { none => 1, any => 1 },
);
for my $c ( sort keys %ca ) {
    for my $l (qw/none P Q any/) {
        my ( $txt, $w ) = main::_policy_check( [ cert( 'leaf', 'CA', %{ $leaf{$l} } ), cert( 'CA', 'Root', %{ $ca{$c} } ), $root ] );
        is( $w, $warn{$c}{$l} ? 1 : 0, "$c, leaf $l: " . ( $warn{$c}{$l} ? 'caution' : 'in order' ) );
        like( $txt, qr/requires a certificate policy.*none is valid/, '... the row says what is required' ) if $w;
    }
}

#--- what the rows say ----------------------------------------------------------
sub row { my @r = main::_policy_check( [ @_, $root ] ); return $r[0] }
my $any = cert( 'CA', 'Root', pol => ['any'] );
is( row( cert( 'leaf', 'CA' ), $any ), 'the leaf names no policy, and no CA in the path requires one',
    'leaf without a policy under a CA with anyPolicy, root without: in order, and said so' );
is( row( cert( 'leaf', 'CA', pol => ['DV'] ), $any ), 'policy 2.23.140.1.2.1 (DV) is valid for this path', 'the valid policy is named' );
is( row( cert( 'leaf', 'CA' ), cert( 'CA', 'Root' ) ), 'no certificate policies in the path', 'no policy anywhere' );
is( row( cert( 'leaf', 'CA', pol => ['any'] ), $any ), 'anyPolicy: no restriction', 'anyPolicy down to the leaf' );
like( row( cert( 'leaf', 'CA', pol => ['Q'] ), cert( 'CA', 'Root', pol => ['P'] ) ), qr/^policy 1\.3\.6\.1\.4\.1\.99999\.2 of the leaf is not covered .* no CA requires one$/, 'a leaf policy the CA does not cover' );
like( row( cert( 'leaf', 'CA' ), cert( 'CA', 'Root', pol => ['P'], req => 0 ) ), qr/^&laquo;CA&raquo; requires/, 'the CA that requires a policy is named' );
is( row( cert( 'leaf', 'Root', pol => ['P'] ) ), 'policy 1.3.6.1.4.1.99999.1 is valid for this path', 'leaf directly under the root' );
is( row( cert( 'leaf', 'Root', pol => [ 'DV', 'P' ] ) ), 'policies 1.3.6.1.4.1.99999.1, 2.23.140.1.2.1 (DV) are valid for this path', 'two policies' );
is_deeply( [ main::_policy_check( [$root] ) ]->[1], 0, 'a root on its own: no caution' );

#--- longer paths: counters, self-issued certificates, mapping inhibited ---------
sub w { my @r = main::_policy_check( [ @_, $root ] ); return $r[1] }
is( w( cert( 'leaf', 'CA2' ), cert( 'CA2', 'CA1', pol => ['P'] ), cert( 'CA1', 'Root', pol => ['P'], req => 2 ) ), 1,
    'required after two more certificates, reached at the leaf: caution' );
is( w( cert( 'leaf', 'CA1' ), cert( 'CA1', 'CA1', pol => ['P'] ), cert( 'CA1', 'Root', pol => ['P'], req => 2 ) ), 0,
    '... a self-issued certificate is not counted: in order' );
is( w( cert( 'leaf', 'CA2', pol => ['P'] ), cert( 'CA2', 'CA1', pol => ['any'] ), cert( 'CA1', 'Root', pol => ['any'], req => 0, inhany => 0 ) ), 1,
    'anyPolicy of the second CA is inhibited: no valid policy, caution' );
is( w( cert( 'leaf', 'CA1', pol => ['P'] ), cert( 'CA1', 'CA1', pol => ['any'] ), cert( 'CA1', 'Root', pol => ['any'], req => 0, inhany => 0 ) ), 0,
    '... but not in a self-issued CA certificate' );
is( w( cert( 'leaf', 'CA2', pol => ['Q'] ), cert( 'CA2', 'CA1', pol => ['P'], map => [ [ 'P', 'Q' ] ] ), cert( 'CA1', 'Root', pol => ['P'], req => 0 ) ), 0,
    'a mapping in the second CA: the mapped policy is valid' );
is( w( cert( 'leaf', 'CA2', pol => ['Q'] ), cert( 'CA2', 'CA1', pol => ['P'], map => [ [ 'P', 'Q' ] ] ), cert( 'CA1', 'Root', pol => ['P'], req => 0, inhmap => 0 ) ), 1,
    '... mappings inhibited by the first CA: caution' );
is( w( cert( 'leaf', 'CA', req => 0 ), $any ), 1, 'the leaf itself requires a policy and has none: caution' );

#--- texts of the page as plain text for the report ------------------------------
is( main::_html_plain('&laquo;CA &amp; Co&raquo; &ndash; <b>x</b> &#9888; &lt;y&gt;'), "\xabCA & Co\xbb - x  <y>", '_html_plain: tags off, entities as characters' );
is( main::_html_plain(undef), '', '_html_plain: nothing for undef' );

#--- the report ------------------------------------------------------------------
my $src = do { open my $f, '<', "$FindBin::Bin/../decode_cer.mpl" or die; local $/; <$f> };
my ($pdf) = $src =~ /\nsub report_pdf\n(.*?)\n}\n/s;
my %see = map { $_ => 1 } $src =~ /push \@dims, \[[^\n]*\(see ([^)]+)\)/g;
is_deeply( [ sort keys %see ], [ 'Path validation', 'Trust verification', 'the certificate' ], 'the parts the assessment points to' );
for my $h ( 'Path validation', 'Trust verification' ) {
    ok( index( $pdf, qq{\$band->("$h} ) >= 0, "the report has a part \"$h\"" );
    ok( scalar( $src =~ /class="tool-section-title">\Q$h\E|<h[2-4][^>]*>\Q$h\E|class="pv-title">\Q$h\E/ ), '... and so has the page' );
}
ok( index( $pdf, "'Security warnings'" ) >= 0, 'the security warnings of the certificate are in the report' );
ok( scalar( $src !~ /\(see below\)' \]|RFC 5280 panel\)/ ), 'no pointer to a place that is missing in the report' );

SKIP: {
    skip 'PDF::API2 or Crypt::X509 not installed', 1 unless eval { require PDF::API2; require Crypt::X509; 1 };
    main::load_decls( 'sub report_pdf', 'sub _pdf_paths' );
    no warnings 'once', 'redefine';
    local $main::HAVE_PDF = 1; local $main::VERSION = 'x';
    my @text;
    my $orig = \&PDF::API2::Content::text;
    *PDF::API2::Content::text = sub { push @text, $_[1]; goto &$orig };
    my $lf = sub { my ( $cn, $warn, @row ) = @_;
        return { cn => $cn, trust => [ [ 'Mozilla', 'TRUSTED', '' ] ], trust_notes => [ [ "note of $cn", 'warn' ] ], path => [ \@row ],
                 combined => { worst => $warn ? 1 : 2, label => 'L', dims => [ [ 'Trust', 2, "trusted $cn" ] ] } } };
    my $long = join ' ', ('requires a policy') x 12;
    my $out = eval { main::report_pdf( [ { fields => { subject_cn => 'a.acme.com', validity_state => 'valid' }, cn => 'a.acme.com', der => 'x' } ],
        { leaves => [ $lf->( 'a.acme.com', 0, 'Certificate policies', 'OK', 'in order' ), $lf->( 'b.acme.com', 1, 'Certificate policies', 'CAUTION', $long ) ],
          revocation => [ ( map { [ 'a.acme.com', $_, 'x' ] } 'CRL: not published', 'CRL: REVOKED', 'CRL: unknown', 'OCSP: good', 'OCSP: REVOKED' ),
                          [ 'a.acme.com', 'OCSP: warning', 'responder could not be reached' ] ] } ) };
    *PDF::API2::Content::text = $orig;
    diag $@ if $@;
    my $t = join "\n", @text;
    ok( defined $out && $out =~ /^%PDF/, 'a report is built' );
    like( $t, qr/^Path validation \(RFC 5280\): a\.acme\.com$/m, 'path checks of the first server certificate' );
    like( $t, qr/^Path validation \(RFC 5280\): b\.acme\.com$/m, '... and of the second' );
    like( $t, qr/^note of a\.acme\.com\n.*^note of b\.acme\.com\n/ms, 'the notes of the trust table, each with its certificate' );
    is( scalar( () = join( ' ', @text ) =~ /requires/g ), 12, 'a long detail is wrapped, not cut' );
    is( scalar( grep { $t =~ /^\Q$_\E$/m } 'CRL: not published', 'CRL: REVOKED', 'CRL: unknown', 'OCSP: good', 'OCSP: REVOKED' ), 5, 'every result fits its column' );
    like( $t, qr/^Revocation checks\n.*^OCSP: warning\nresponder could not be reached(?:\n|\z)/ms, 'the revocation result with its reason' );
}
done_testing();
