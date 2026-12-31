#
# t/104-tls-notes.t - the online TLS/SSL check's grouped "Security notes".
#
# Covers: (1) _tls_issues() groups the enumerated protocols/suites and the leaf
# signature/key correctly, with the right affected lists and severities;
# (2) the maintenance guard - every weakness _cipher_attrs() can emit has exactly
# one description, protocol groups reference real @TLS_ENUM_PROTOS ids, and the
# weak/warn severity matches _cipher_broken(); (3) the shared renderer emits the
# advisory section (new-tab reference links, "never change the trust verdict").
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

my $src = do { local $/; open my $f, '<', "$FindBin::Bin/../decode_cer.mpl" or die; <$f> };

#============================================================================#
# 1. _tls_issues: grouping, affected lists, severities                       #
#============================================================================#
main::load_decls( '$NIST_TIMELINE_REF', 'sub _cipher_attrs', 'sub _cipher_broken',
                  'sub _tls_issue_defs', 'sub _tls_issues' );
our %CIPHER_ATTRS_MEM;

my $rows = [
  { id=>'tls1_3', label=>'TLS 1.3', status=>'accepted', ciphers=>['TLS_AES_128_GCM_SHA256'] },
  { id=>'tls1_2', label=>'TLS 1.2', status=>'accepted',
    ciphers=>['ECDHE-RSA-AES128-GCM-SHA256','ECDHE-RSA-AES256-SHA','AES128-SHA','DES-CBC3-SHA','RC4-MD5'] },
  { id=>'tls1_1', label=>'TLS 1.1', status=>'accepted', ciphers=>['AES128-SHA'] },
  { id=>'tls1',   label=>'TLS 1.0', status=>'accepted', ciphers=>['AES128-SHA'] },
  { id=>'ssl3',   label=>'SSLv3',   status=>'refused',  ciphers=>[] },
];
my %by = map { $_->{id} => $_ } main::_tls_issues( $rows, { sig_hash=>'SHA-1', rsa_bits=>1024, selfsigned=>0 } );

ok( $by{'3des'},  '3DES suite flagged' );
is( $by{'3des'}{sev}, 'weak', '3DES is weak' );
is_deeply( $by{'3des'}{affected}, ['DES-CBC3-SHA'], '3DES affected list is exact' );
ok( $by{rc4} && $by{md5}, 'RC4 and MD5 flagged (RC4-MD5)' );
is( $by{nopfs}{sev}, 'warn', 'no-forward-secrecy is a warn, not weak' );
is_deeply( $by{nopfs}{affected}, ['AES128-SHA','DES-CBC3-SHA','RC4-MD5'],
           'no-PFS lists each non-ephemeral suite once (deduped across protocols)' );
is_deeply( $by{tls10_11}{affected}, ['TLS 1.1','TLS 1.0'], 'TLS 1.0/1.1 grouped from the accepted protocol rows' );
ok( !$by{ssl3},     'a refused protocol (SSLv3) is not flagged' );
ok( $by{certsha1},  'SHA-1 leaf signature flagged' );
ok( $by{certrsa},   'sub-2048 RSA leaf key flagged' );

# a self-signed server cert's own SHA-1 signature is NOT browser-verified -> skip
my %self = map { $_->{id} => 1 } main::_tls_issues( [], { sig_hash=>'SHA-1', selfsigned=>1 } );
ok( !$self{certsha1}, 'SHA-1 on a self-signed leaf is not flagged' );

# no leaf info -> no certificate-signature groups, but cipher/proto still work
my %nol = map { $_->{id} => 1 } main::_tls_issues( $rows, undef );
ok( !$nol{certsha1} && !$nol{certrsa}, 'no leaf -> certificate groups skipped' );
ok( $nol{'3des'}, 'no leaf -> cipher groups still fire' );

#============================================================================#
# 2. Maintenance guard: descriptions stay in lockstep with the classifier    #
#============================================================================#
# every reason string _cipher_attrs() can push ...
my ($ca_body) = $src =~ /(sub _cipher_attrs\b.*?\n\}\n)/s;
my %attr_emit = map { $_ => 1 } ( $ca_body =~ /push \@f, '([^']+)'/g );
# ... and every cipher-group description key
my ($defs_body) = $src =~ /(sub _tls_issue_defs\b.*?\n\}\n)/s;
my %attr_desc = map { $_ => 1 } ( $defs_body =~ /attr\s*=>\s*'([^']+)'/g );

is_deeply( [ sort keys %attr_desc ], [ sort keys %attr_emit ],
           'every _cipher_attrs weakness has exactly one description, and vice versa' );

# weak severity iff the attribute is a hard break in _cipher_broken()
my ($cb_body) = $src =~ /(sub _cipher_broken\b.*?\n\}\n)/s;
my %hard = map { $_ => 1 } ( $cb_body =~ /\$f\{'([^']+)'\}/g );
for my $d ( main::_tls_issue_defs() ) {
    next unless $d->{kind} eq 'cipher';
    my $want = $hard{ $d->{attr} } ? 'weak' : 'warn';
    is( $d->{sev}, $want, "cipher group '$d->{attr}' severity ($want) matches _cipher_broken" );
}

# protocol groups reference only real @TLS_ENUM_PROTOS ids
my %enum_ids = map { $_ => 1 } ( $src =~ /\[\s*'(tls1_3|tls1_2|tls1_1|tls1|ssl3)'/g );
for my $d ( main::_tls_issue_defs() ) {
    next unless $d->{kind} eq 'proto';
    ok( !( grep { !$enum_ids{$_} } @{ $d->{protos} } ),
        "protocol group '$d->{id}' references only enumerated protocol ids" );
}

# every reference is an https URL
my @bad_refs;
for my $d ( main::_tls_issue_defs() ) {
    for my $r ( @{ $d->{refs} || [] } ) {
        push @bad_refs, $r->[1] unless $r->[1] =~ m{^https://};
    }
}
is_deeply( \@bad_refs, [], 'every reference link is https' );

#============================================================================#
# 3. The shared renderer emits the advisory section                          #
#============================================================================#
{
    no warnings 'redefine', 'once';
    *main::esc = sub { my $s = shift; $s = '' unless defined $s;
                       $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g; $s };
    main::load_decls( 'sub _issue_notes_section', 'sub _tls_issue_section' );

    my @issues = main::_tls_issues( $rows, { sig_hash=>'SHA-1', rsa_bits=>1024, selfsigned=>0 } );
    my $html = main::_tls_issue_section( @issues );
    like( $html, qr/Security notes \(\d+\)/,            'section header with a count' );
    like( $html, qr/never change the trust verdict/,    'intro states it is advisory only' );
    like( $html, qr/Triple-DES/,                        'a group title is rendered' );
    like( $html, qr{<code>DES-CBC3-SHA</code>},         'affected suites are listed' );
    like( $html, qr/target="_blank" rel="noopener noreferrer"/, 'reference links open in a new tab' );
    is( main::_tls_issue_section(), '',                 'no issues -> empty section' );
}

done_testing();
