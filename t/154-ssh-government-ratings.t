#!/usr/bin/perl
#
# t/154-ssh-government-ratings.t - the government ratings of the SSH cipher test
# (BSI, NIST, NSA CNSA 2.0, Canadian Cyber Centre).
#
# Checked here:
#   - every line of the SSH rule table can be read, every agency has rules for
#     every kind of value,
#   - the rules against the documents, typed in here a second time: tables 2 to 5 of
#     TR-02102-4, the lists of RFC 9212 and of the CNSA 2.0 draft for SSH, tables 14
#     to 17 of ITSP.40.062,
#   - what the documents do not name reads "not listed", not "fails",
#   - sizes: the RSA host key and the prime of the DH group exchange, and a remark
#     when they could not be read,
#   - the facts taken from a scan: markers and invalid names left out, long lists cut,
#   - the quantum-safe key exchange in the words of each agency,
#   - model servers: each agency accepts the one built to its rules,
#   - the probe with a simulated server: DH groups 15 to 18, the group exchange, the
#     RSA key and the prime on a second connection, and none when nothing is missing,
#   - the rating of the test itself: RSA host keys and the group exchange by size,
#   - the form, the page and the PDF report: nothing without the option.
# The NIST rules are compared with the NIST catalog in t/153-nist-catalog.t.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();
our ( @GOV_AGENCY, @GOV_SSH_AGENCY, $GOV_RULES, $GOV_SSH_RULES, %GOV_PARSED, $GOV_ASOF, $GOV_INTRO, $GOV_SSH_INTRO );
{
    my ($t) = $src =~ /^(\$GOV_ASOF = .*?^GOVSSH\n)/ms or die 'the rule tables were not found';
    $t =~ s/^our //mg;
    my ($i) = $src =~ /^(\$GOV_INTRO = .*?;\n)/ms;
    my ($j) = $src =~ /^(\$GOV_SSH_INTRO = .*?;\n)/ms;
    eval "$t$i$j; 1" or die $@;                      ## no critic
}
main::load_decls( main::limit_decls() );
main::load_decls( main::pdf_decls() );
main::load_decls( map { "sub $_" } qw(_gov_rules _gov_rate _gov_rows gov_rating_ssh _gov_ssh_facts _gov_where gov_section row row_text
    _ssh_alg_name_ok _ssh_audit_parse_kexinit _ssh_audit_uniq _ssh_audit_probe _ssh_audit_read _ssh_audit_read_banner _ssh_audit_v2_packet
    _ssh_audit_v2_kex _ssh_wstr _ssh_v2_wire _ssh_hostkey_label _ssh_mpbits
    _ssh_aead_only _ssh_curve256 _curve256_tier _ssh_classic _classic_ok _ssh_rating _ssh_audit_verdict _ssh_key_rating _nist_key_status _ssh_audit_section _ssh_audit_badge _tier_class _ssh_audit_db _ssh_audit_db_path _ssh_audit_rate _ssh_audit_issue_defs _ssh_audit_issues ssh_report_pdf _ssh_db_note) );
main::load_decls('$NIST_TIMELINE_REF');
{
    no warnings qw(redefine once);
    *main::esc = sub { my $s = shift // ''; my %e = qw(& &amp; < &lt; > &gt; " &quot;); $s =~ s/([&<>"])/$e{$1}/g; return $s };
}
our $SSH_AUDIT_DB = "$FindBin::Bin/../data/ssh_audit_db.txt";
my %ag   = map { $_->{id} => $_ } @GOV_SSH_AGENCY;
my $rate = sub { my ( $a, $k, $v, $y ) = @_; return ( _gov_rate( $ag{$a}, $k, $v, $y // 2027 ) )[0] };
my $text = sub { my ( $a, $k, $v, $y ) = @_; return ( _gov_rate( $ag{$a}, $k, $v, $y // 2027 ) )[1] };

#--- 1. the table ------------------------------------------------------------------------------------
{
    my @warn; local $SIG{__WARN__} = sub { push @warn, @_ };
    %GOV_PARSED = ();
    my $r = _gov_rules();
    is_deeply( \@warn, [], 'every rule can be read' );
    my $n = 0;
    for my $a ( sort keys %ag )
    {
        my @k = grep { /^s(?!uite)/ } sort keys %{ $r->{$a} };
        is_deeply( \@k, [qw(senc skex skey smac sproto)], "$a: rules for every kind" );
        $n += @{ $r->{$a}{$_} } for @k;
    }
    is( $n, scalar( grep { /\S/ } split /\n/, $GOV_SSH_RULES ), "... and none is lost ($n)" );
    is( join( ' ', map { $_->{id} } @GOV_SSH_AGENCY ), 'bsi nist cnsa cccs', 'the four agencies in their order' );
    ok( !( grep { $_->{url} !~ m{^https://(?:[\w.]+\.(?:bund\.de|gov|gc\.ca)|datatracker\.ietf\.org)/} } @GOV_SSH_AGENCY ), 'every source is a page of the agency or of the IETF' );
}

#--- 2. TR-02102-4, version 2026-01: value => last year, 2032 stands for "2032+" -------------------------------
my %bsi = (
    skex => { 'diffie-hellman-group-exchange-sha256 (3072 bits)' => 2031, map { $_ => 2031 } qw(diffie-hellman-group15-sha512 diffie-hellman-group16-sha512 ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521) },   # table 2
    senc => { map { $_ => 2032 } qw(AEAD_AES_128_GCM AEAD_AES_256_GCM aes128-ctr aes192-ctr aes256-ctr) },                                                                       # table 3
    smac => { map { $_ => 2032 } qw(hmac-sha2-256 hmac-sha2-512) },                                                                                                             # table 4
    skey => { 'pgp-sign-dss' => 2029, map { $_ => 2032 } map { ( "ecdsa-sha2-$_", "x509v3-ecdsa-sha2-$_" ) } qw(nistp256 nistp384 nistp521) },                                     # table 5
);
for my $k ( sort keys %bsi )
{
    for my $v ( sort keys %{ $bsi{$k} } )
    {
        my $y = $bsi{$k}{$v};
        # the application notes advise to replace 256-bit curves: a remark, not a failure
        my $now = $v =~ /nistp256/ ? 'warn' : 'ok';
        is( $rate->( 'bsi', $k, $v, $y ), $now, "BSI, $v: recommended in " . ( $y == 2032 ? '2032' : "$y" ) );
        is( $rate->( 'bsi', $k, $v, $y + 1 ), $y == 2032 ? $now : 'bad', $y == 2032 ? '... and after it' : '... and not after it' );
    }
}
is( $rate->( 'bsi', 'sproto', 'SSH-2' ) . $rate->( 'bsi', 'sproto', 'SSH-1' ), 'okbad', 'BSI: SSH-2 recommended, SSH-1 not' );
is( $rate->( 'bsi', 'skex', "diffie-hellman-group-exchange-sha256 ($_->[0] bits)" ), $_->[1], "BSI, group exchange with $_->[0] bits: $_->[1]" ) for [ 2048, 'bad' ], [ 2999, 'bad' ], [ 3000, 'ok' ], [ 8192, 'ok' ];
is( $rate->( 'bsi', 'skex', 'diffie-hellman-group-exchange-sha256' ), 'warn', '... a remark when the size is not known' );
is( $rate->( 'bsi', 'skex', $_ ), 'pq', "BSI, $_: announced hybrid" ) for qw(mlkem768nistp256-sha256 mlkem1024nistp384-sha384);
# RSA is in no table either, but a key below the security level of section 3.1.2 (120 bits; part 2, table 14: 3000 bits) fails
is( $rate->( 'bsi', 'skey', "rsa-sha2-$_->[0] ($_->[1] bits)" ), $_->[2], "BSI, rsa-sha2-$_->[0] with $_->[1] bits: $_->[2]" ) for [ 256, 2048, 'bad' ], [ 512, 2048, 'bad' ], [ 512, 2999, 'bad' ], [ 512, 3000, 'none' ], [ 256, 3072, 'none' ];
is( $rate->( 'bsi', 'skey', 'rsa-sha2-512' ), 'none', '... and not listed when the size is not known' );
# named nowhere in the guideline: not listed, which is no failure
is( $rate->( 'bsi', $_->[0], $_->[1] ), 'none', "BSI, $_->[1]: not listed" )
    for [ 'skex', 'curve25519-sha256' ], [ 'skex', 'mlkem768x25519-sha256' ], [ 'skex', 'sntrup761x25519-sha512@openssh.com' ], [ 'skex', 'diffie-hellman-group18-sha512' ], [ 'skey', 'ssh-ed25519' ],
        [ 'skey', 'rsa-sha2-512 (4096 bits)' ], [ 'senc', 'chacha20-poly1305@openssh.com' ], [ 'senc', 'aes256-cbc' ], [ 'smac', 'umac-128-etm@openssh.com' ], [ 'smac', 'hmac-sha2-256-etm@openssh.com' ];
is( $rate->( 'bsi', $_->[0], $_->[1] ), 'bad', "BSI, $_->[1]: fails" )
    for [ 'skex', 'diffie-hellman-group14-sha256' ], [ 'skex', 'diffie-hellman-group1-sha1' ], [ 'skex', 'diffie-hellman-group-exchange-sha1 (4096 bits)' ], [ 'skey', 'ssh-rsa (4096 bits)' ], [ 'skey', 'ssh-dss' ],
        [ 'senc', '3des-cbc' ], [ 'senc', 'arcfour256' ], [ 'senc', 'none' ], [ 'smac', 'hmac-sha1' ], [ 'smac', 'hmac-sha1-etm@openssh.com' ], [ 'smac', 'hmac-md5-96' ], [ 'smac', 'none' ];
# the name OpenSSH gives to AES-GCM of RFC 5647
is( $rate->( $_, 'senc', 'aes256-gcm@openssh.com' ), $rate->( $_, 'senc', 'AEAD_AES_256_GCM' ), "$_: aes256-gcm\@openssh.com counts as AEAD_AES_256_GCM" ) for sort keys %ag;

#--- 3. the NSA: RFC 9212 (section 5) until the end of 2031, the CNSA 2.0 draft (section 4.1) -------------------------
for my $v ( [ 'skex', 'ecdh-sha2-nistp384' ], [ 'skex', 'diffie-hellman-group15-sha512' ], [ 'skex', 'diffie-hellman-group16-sha512' ], [ 'skey', 'ecdsa-sha2-nistp384' ], [ 'skey', 'rsa-sha2-512 (3072 bits)' ], [ 'skey', 'rsa-sha2-512 (4096 bits)' ] )
{
    is( $rate->( 'cnsa', @$v, 2031 ) . ' ' . $rate->( 'cnsa', @$v, 2032 ), 'warn bad', "NSA, $v->[1]: CNSA 1.0, until the end of 2031" );
}
is( $rate->( 'cnsa', $_->[0], $_->[1], 2032 ), $_->[2], "NSA, $_->[1]: CNSA 2.0, no end" ) for [ 'skex', 'mlkem1024-sha384', 'pq' ], [ 'skey', 'ssh-mldsa-87', 'pq' ], [ 'senc', 'AEAD_AES_256_GCM', 'ok' ], [ 'smac', 'AEAD_AES_256_GCM', 'ok' ];
is( $rate->( 'cnsa', $_->[0], $_->[1] ), 'bad', "NSA, $_->[1]: not allowed" )
    for [ 'skex', 'diffie-hellman-group14-sha256' ], [ 'skex', 'mlkem768x25519-sha256' ], [ 'skex', 'mlkem1024nistp384-sha384' ], [ 'skex', 'curve25519-sha256' ], [ 'skex', 'ecdh-sha2-nistp521' ],
        [ 'skey', 'rsa-sha2-512 (2048 bits)' ], [ 'skey', 'rsa-sha2-512 (8192 bits)' ], [ 'skey', 'rsa-sha2-256 (3072 bits)' ], [ 'skey', 'ssh-ed25519' ], [ 'skey', 'ssh-mldsa-65' ],
        [ 'senc', 'aes256-ctr' ], [ 'senc', 'aes128-gcm@openssh.com' ], [ 'smac', 'hmac-sha2-512' ], [ 'sproto', 'SSH-1' ];
like( $text->( 'cnsa', 'skex', 'mlkem1024nistp384-sha384' ), qr/names no hybrid for SSH/, '... with the reason for the hybrid' );

#--- 4. Canada: ITSP.40.062, tables 14 to 17, and the sentence on CBC ------------------------------------------------
my %ca = (
    recommended => { senc => [qw(AEAD_AES_128_GCM AEAD_AES_256_GCM)], skex => [ qw(ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521 ecmqv-sha2), map { "$_-toWM5Slw5Ew8Mqkay+al2g==" } qw(gss-nistp256-sha256 gss-nistp384-sha384 gss-nistp521-sha512) ],
                     skey => [qw(ecdsa-sha2-nistp256 ecdsa-sha2-nistp384 ecdsa-sha2-nistp521 ssh-ed25519 ssh-ed448 x509v3-ecdsa-sha2-nistp256 x509v3-ecdsa-sha2-nistp384 x509v3-ecdsa-sha2-nistp521)] },
    sufficient  => { senc => [qw(aes128-ctr aes192-ctr aes256-ctr)], smac => [qw(hmac-sha2-256 hmac-sha2-512)], skex => [ map { ( "diffie-hellman-group$_-sha512", "gss-group$_-sha512-toWM5Slw5Ew8Mqkay+al2g==" ) } 15 .. 18 ],
                     skey => [ 'rsa-sha2-256', 'rsa-sha2-512', 'rsa-sha2-512 (2048 bits)', 'x509v3-rsa2048-sha256' ] },
    'phased out' => { senc => [qw(cast128-ctr 3des-ctr)], smac => ['hmac-sha1'], skex => [qw(rsa2048-sha256 diffie-hellman-group14-sha256 gss-group14-sha256-toWM5Slw5Ew8Mqkay+al2g==)], skey => ['x509v3-ecdsa-sha2-nistp224'] },
);
for my $l ( sort keys %ca )
{
    for my $k ( sort keys %{ $ca{$l} } )
    {
        is( $rate->( 'cccs', $k, $_ ) . ', ' . $text->( 'cccs', $k, $_ ), $l eq 'phased out' ? 'warn, to be phased out' : "ok, $l", "Canada, $_: $l" ) for @{ $ca{$l}{$k} };
    }
}
is( $rate->( 'cccs', 'senc', $_ ), 'bad', "Canada, $_: no CBC in SSH" ) for qw(aes128-cbc aes256-cbc 3des-cbc rijndael-cbc@lysator.liu.se);
is( $rate->( 'cccs', $_->[0], $_->[1] ), 'none', "Canada, $_->[1]: not listed" )
    for [ 'skex', 'curve25519-sha256' ], [ 'skex', 'mlkem768x25519-sha256' ], [ 'skex', 'diffie-hellman-group14-sha1' ], [ 'skex', 'diffie-hellman-group-exchange-sha256 (4096 bits)' ], [ 'skey', 'ssh-rsa' ], [ 'skey', 'rsa-sha2-512 (1024 bits)' ],
        [ 'senc', 'chacha20-poly1305@openssh.com' ], [ 'smac', 'hmac-sha2-512-etm@openssh.com' ], [ 'smac', 'umac-64@openssh.com' ];
is( $rate->( 'cccs', 'sproto', 'SSH-2' ) . $rate->( 'cccs', 'sproto', 'SSH-1' ), 'okbad', 'Canada: SSH 2.0, and 1.0 must not run' );

#--- 5. the facts of a scan ---------------------------------------------------------------------------------------
my %scan = ( proto => '2', kex => [qw(mlkem768x25519-sha256 curve25519-sha256 diffie-hellman-group-exchange-sha256 ext-info-s kex-strict-s-v00@openssh.com)], hostkey => [qw(rsa-sha2-512 rsa-sha2-256 ssh-rsa ssh-ed25519)],
             enc => [qw(aes256-gcm@openssh.com aes256-ctr)], mac => [qw(hmac-sha2-256)], rsa_bits => 3072, gex_bits => 2048 );
{
    my ( $f, $rem ) = _gov_ssh_facts( \%scan );
    is( $rem, '', 'facts: no remark when everything was read' );
    is_deeply( $f->{kex}, [ 'mlkem768x25519-sha256', 'curve25519-sha256', 'diffie-hellman-group-exchange-sha256 (2048 bits)' ], '... the key exchange without the markers, the prime with its size' );
    is_deeply( $f->{keys}, [ 'rsa-sha2-512 (3072 bits)', 'rsa-sha2-256 (3072 bits)', 'ssh-rsa (3072 bits)', 'ssh-ed25519' ], '... RSA with the size of the key' );
    is_deeply( $scan{hostkey}, [qw(rsa-sha2-512 rsa-sha2-256 ssh-rsa ssh-ed25519)], '... and the result of the scan is not changed' );
    ( $f, $rem ) = _gov_ssh_facts( { %scan, rsa_bits => undef, gex_bits => undef } );
    is( $rem, 'the size of the RSA host key could not be read; the size of the prime of the group exchange could not be read', 'a size that is missing is named' );
    ( $f, $rem ) = _gov_ssh_facts( { %scan, enc => [ 'x' x 65, 'a b', 'aes128-ctr', map { "alg$_" } 1 .. 500 ] } );
    is( scalar @{ $f->{enc} }, 200, 'a long list is cut' );
    is( $f->{enc}[0], 'aes128-ctr', '... names that are not valid are left out' );
    like( $rem, qr/^only the first 200 names of a list are rated$/, '... and the remark says so' );
    ( $f, $rem ) = _gov_ssh_facts( { proto => '1', ssh1_ciphers => ['3des'] } );
    is_deeply( [ $f->{protos}, $f->{kex}, $rem ], [ ['SSH-1'], [], '' ], 'a server with SSH-1 only' );
    is_deeply( ( _gov_ssh_facts( { %scan, proto => '1.99' } ) )[0]{protos}, [qw(SSH-2 SSH-1)], 'a server with both versions' );
    # a cipher that protects the data itself: the MACs are never used, and OpenSSH cannot send an empty list
    for my $c ( [ ['aes256-gcm@openssh.com'], 0 ], [ [qw(chacha20-poly1305@openssh.com aes128-gcm@openssh.com)], 0 ], [ [qw(aes256-gcm@openssh.com aes256-ctr)], 2 ], [ ['aes256-ctr'], 2 ], [ [], 2 ] )
    {
        ( $f, $rem ) = _gov_ssh_facts( { %scan, enc => $c->[0], mac => [qw(umac-64-etm@openssh.com hmac-sha1)] } );
        is( scalar @{ $f->{mac} }, $c->[1], "ciphers @{$c->[0]}: " . ( $c->[1] ? 'the MACs count' : 'the MACs do not count' ) );
        is( $rem, $c->[1] ? '' : 'the MACs are not rated, because every cipher of this server protects the data itself', '... with the remark' );
    }
    ( $f, $rem ) = _gov_ssh_facts( { %scan, enc => ['AEAD_AES_256_GCM'], mac => [qw(AEAD_AES_256_GCM hmac-sha1)] } );
    is_deeply( $f->{mac}, ['AEAD_AES_256_GCM'], 'RFC 5647: cipher and MAC are the same algorithm, no other counts' );
    ( $f, $rem ) = _gov_ssh_facts( { %scan, enc => ['aes256-gcm@openssh.com'], mac => [] } );
    is( $rem, '', 'no MAC offered: no remark' );
    like( ( _gov_ssh_facts( { proto => '2' } ) )[1], qr/^the algorithms could not be read$/, 'a server that gave no list' );
}

#--- 6. the rating ----------------------------------------------------------------------------------------------------
my $pq = sub { my %f = ( protos => ['SSH-2'], keys => [], enc => [], mac => [], year => 2027, @_ ); return join ' | ', map { $_->{pq_text} } gov_rating_ssh( \%f ) };
is( $pq->( kex => ['mlkem768x25519-sha256'] ), 'offered, but not listed | yes | no | offered, but not listed', 'quantum-safe key exchange: the default of OpenSSH 10' );
is( $pq->( kex => [ 'mlkem1024nistp384-sha384', 'ecdh-sha2-nistp384' ] ), 'yes | yes | no | offered, but not listed', '... the hybrid with P-384' );
is( $pq->( kex => ['mlkem1024-sha384'] ), 'offered, but not listed | yes | yes | offered, but not listed', '... ML-KEM-1024 alone' );
is( $pq->( kex => ['sntrup761x25519-sha512'] ), 'offered, but not listed | no | no | offered, but not listed', '... sntrup761, the default before' );
is( $pq->( kex => ['curve25519-sha256'] ), 'no | no | no | no', '... a server without it' );
is( $pq->( protos => ['SSH-1'], kex => [] ), join( ' | ', ('no - the server offers SSH-1 only') x 4 ), '... SSH-1 only' );
is( $pq->( kex => [] ), join( ' | ', ('not tested') x 4 ), '... nothing read' );

my %model = (
    bsi  => { kex => [qw(mlkem1024nistp384-sha384 ecdh-sha2-nistp384)], keys => ['ecdsa-sha2-nistp384'], enc => [qw(AEAD_AES_256_GCM aes256-ctr)], mac => ['hmac-sha2-512'] },
    nist => { kex => [qw(mlkem768x25519-sha256 ecdh-sha2-nistp384)], keys => [ 'ssh-mldsa-65', 'rsa-sha2-512 (3072 bits)' ], enc => [qw(aes128-gcm@openssh.com aes256-ctr)], mac => ['hmac-sha2-256-etm@openssh.com'] },
    cnsa => { kex => ['mlkem1024-sha384'], keys => ['ssh-mldsa-87'], enc => ['aes256-gcm@openssh.com'], mac => [] },
    cccs => { kex => [qw(ecdh-sha2-nistp256 diffie-hellman-group16-sha512)], keys => [ 'ssh-ed25519', 'rsa-sha2-256 (2048 bits)' ], enc => ['aes256-gcm@openssh.com'], mac => ['hmac-sha2-256'] },
);
for my $a ( sort keys %model )
{
    my ($r) = grep { $_->{agency}{id} eq $a } gov_rating_ssh( { protos => ['SSH-2'], year => 2027, %{ $model{$a} } } );
    is( $r->{level}, 'ok', "model server $a: accepted by its agency" );
    ($r) = grep { $_->{agency}{id} eq $a } gov_rating_ssh( { protos => [ 'SSH-2', 'SSH-1' ], year => 2027, %{ $model{$a} } } );
    is( $r->{level}, 'bad', '... and not when it also offers SSH-1' );
}

# the entries of a kind stand in the order of the table: fails, remark, not listed, quantum-safe, OK
{
    my %seen;
    my @want = qw(bad warn none pq ok);
    for my $r ( gov_rating_ssh( { protos => ['SSH-2'], keys => [], enc => [], mac => [], year => 2027, kex => [ 'ecdh-sha2-nistp384', 'curve25519-sha256', 'mlkem768nistp256-sha256', 'ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256' ] } ) )
    {
        my ($row) = grep { $_->[0] eq 'Key exchange' } @{ $r->{rows} };
        my @got = grep { !$seen{ $r->{agency}{id} }{$_}++ } map { $_->[0] } @{ $row->[1] };
        is( "@got", join( ' ', grep { my $l = $_; grep { $_ eq $l } @got } @want ), "$r->{agency}{id}: order of the entries (@got)" );
    }
}

#--- 6b. the rating of the test itself by size ------------------------------------------------------------------------
{
    my $tier = sub { my ( $cat, $n, $res ) = @_; my ( $rows, $worst ) = _ssh_audit_rate( $cat, [$n], $res ); return "$rows->[0]{tier} $worst: $rows->[0]{reason}" };
    is( $tier->( 'key', 'rsa-sha2-512', { rsa_bits => 2048 } ), 'legacy legacy: 2048-bit host key, only 112 bits of security', 'RSA 2048: legacy' );
    is( $tier->( 'key', 'rsa-sha2-256', { rsa_bits => 1024 } ), 'weak weak: 1024-bit host key, below 112 bits of security', 'RSA 1024: weak' );
    is( $tier->( 'kex', 'diffie-hellman-group-exchange-sha256', { gex_bits => 2048 } ), 'legacy legacy: 2048-bit prime accepted, only 112 bits of security', 'group exchange with 2048 bits: legacy, as DH group 14' );
    like( $tier->( 'kex', 'diffie-hellman-group14-sha256', {} ), qr/^legacy legacy: 2048-bit/, '... and as the ratings table has it' );
    like( $tier->( 'key', 'rsa-sha2-512', $_->[0] ), qr/^good good: /, "RSA $_->[1]: as in the ratings table" ) for [ { rsa_bits => 3072 }, 3072 ], [ {}, 'of unknown size' ], [ undef, 'without a probe' ];
    like( $tier->( 'kex', 'diffie-hellman-group-exchange-sha256', { gex_bits => 3072, rsa_bits => 1024 } ), qr/^good good: /, 'the size of the key does not touch the key exchange' );
    like( $tier->( 'key', 'ssh-ed448', { rsa_bits => 1024 } ), qr/^good good: /, '... nor another host key' );
    like( $tier->( 'key', 'ssh-rsa', { rsa_bits => 4096 } ), qr/^weak weak: .*SHA-1/, 'a size never makes a rating better' );
    like( $tier->( 'key', 'ssh-rsa', { rsa_bits => 1024 } ), qr/^weak weak: .*SHA-1/, '... and a weak one keeps its reason' );
    is( ( _ssh_audit_rate( 'key', ['rsa-sha2-512'], { rsa_bits => $_ } ) )[1], ( _ssh_key_rating( 'rsa', $_ ) )[0], "RSA $_: the same as in the SSH Key-tools" ) for 1024, 2047, 2048, 3071, 3072, 4096;
    is( ( _ssh_audit_rate( 'key', ["ecdsa-sha2-nistp$_"] ) )[1], ( _ssh_key_rating( 'ecdsa', $_ ) )[0], "ECDSA P-$_: the same as in the SSH Key-tools" ) for 256, 384, 521;
    like( _ssh_audit_section( 'Host-key algorithms', 'key', ['rsa-sha2-512'], { rsa_bits => 2048 } ), qr/tier-legacy">legacy<.*2048-bit host key/s, 'page: the table has it' );
}

#--- 7. the page and the PDF report --------------------------------------------------------------------------------------
{
    my ( $f, $rem ) = _gov_ssh_facts( { %scan, gex_bits => undef, enc => [ 'aes256-ctr', 'x<b>y' ] } );
    my @m = gov_rating_ssh( { %$f, year => 2027 } );
    my $h = gov_section( \@m, $rem, $GOV_SSH_INTRO );
    like( $h, qr/id="gov-rating".*it never changes the result of the test\. Not listed means/s, 'page: the section with the introduction for SSH' );
    unlike( $h, qr/assessment of the certificate/, '... and not the one for TLS' );
    like( $h, qr/The size of the prime of the group exchange could not be read\./, '... with the remark' );
    is( scalar( () = $h =~ /<details class="gov-detail"><summary>/g ), 4, '... a closed box for each agency' );
    like( $h, qr/x&lt;b&gt;y/, '... a name from the server is escaped' );
    unlike( $h, qr/<b>y/, '... everywhere' );
    is( scalar( () = $h =~ /<$_\b/g ), scalar( () = $h =~ m{</$_>}g ), "... every <$_> is closed" ) for qw(details div table tr td th span);
  SKIP: {
        skip 'PDF::API2 is not installed', 4 unless eval { require PDF::API2; 1 };
        our ( $HAVE_PDF, $VERSION ) = ( 1, '0' );
        my $txt = '';
        no warnings qw(redefine once);
        my $kit = \&main::_pdf_kit;
        local *main::_pdf_kit = sub {
            my $k = $kit->(@_);
            for my $n (qw(section para sub)) { my $c = $k->{$n}; $k->{$n} = sub { $txt .= "$n: $_[0]\n"; return $c->(@_) }; }
            my $g = $k->{grid}; $k->{grid} = sub { $txt .= 'grid: ' . join( ' | ', map { $_->[0] } @{ $_[0] } ) . "\n"; return $g->(@_) };
            return $k;
        };
        my %ctx = ( host => 'ssh.acme.com:22', banner => 'SSH-2.0-x', versions => 'SSHv2', hostkey => '', generated => 'now' );
        like( main::ssh_report_pdf( \%scan, {%ctx} ), qr/^%PDF/, 'PDF report without the option' );
        unlike( $txt, qr/Government ratings/, '... has no ratings' );
        $txt = '';
        like( main::ssh_report_pdf( \%scan, { %ctx, gov => \@m, gov_remark => $rem } ), qr/^%PDF/, 'PDF report with the option' );
        like( $txt, qr/section: Government ratings\npara: \Q$GOV_SSH_INTRO\E.*grid: \ \|\ BSI\ \|\ NIST\ \|\ NSA\ CNSA\ 2\.0\ \|\ Cyber\ Centre\n.*sub: Cyber Centre \(Canada\)/s, '... has the section, the table and the details' );
    }
    my ($form) = $src =~ /^(sub _form_ssh_audit\b.*?^\})/ms;
    like( $form, qr/name="p_govrate" value="1"\$ck>.*BSI, NIST, NSA CNSA 2\.0, Canada/s, 'form: the option, as in the online check' );
    my ($page) = $src =~ /^(sub ssh_audit_page\b.*?^\})/ms;
    like( $page, qr/my \$want_gov = \$query->param\('p_govrate'\) \? 1 : 0;.*if \(\$want_gov\) \{\s*my \( \$facts, \$remark \) = _gov_ssh_facts/s, '... it alone asks for the ratings' );
    is( scalar( () = $page =~ /_ssh_audit_section\( '(?:Host-key algorithms|Key exchange|MACs)',\s+'(?:k\w\w|mac)', \$res->\{\w+\},\s+\$res \)|_ssh_audit_verdict\(\$res\)/g ), 4, 'page: tables and result know the sizes and the ciphers' );
    unlike( ( $src =~ /^(sub gov_rating_ssh\b.*?^\})/ms )[0], qr/_ssh_audit_rate|worst/, 'the rating and the result of the test do not touch each other' );
}

#--- 8. the probe with a simulated server ------------------------------------------------------------------------------------
SKIP: {
    my $have = eval { require IO::Socket::IP; require IO::Select; require Socket; require POSIX; 1 };
    skip 'IO::Socket::IP is not available', 15 unless $have;
    our ( $SSH_AUDIT_CONNECT_TIMEOUT, $SSH_AUDIT_READ_TIMEOUT ) = ( 3, 3 );
    my $ws  = sub { pack( 'N', length $_[0] ) . $_[0] };
    my $rsa = sub { $ws->('ssh-rsa') . $ws->("\1\0\1") . $ws->( "\0\xc5" . ( "\x5a" x ( $_[0] / 8 - 1 ) ) ) };
    my $ed  = $ws->('ssh-ed25519') . $ws->( "\7" x 32 );

    # one server for some connections; it reports what each client asked for
    my $serve = sub {
        my ( $kexlist, $keylist, $prime, $conns ) = @_;
        my $srv = IO::Socket::IP->new( LocalHost => '127.0.0.1', LocalPort => 0, Listen => 2, Proto => 'tcp', ReuseAddr => 1 ) or return;
        my $port = $srv->sockport;
        pipe my $rd, my $wr or return;
        my $pid = fork();
        return unless defined $pid;
        if ( !$pid )
        {
            alarm 20; close $rd;
            for ( 1 .. $conns )
            {
                my $c   = $srv->accept or last;
                syswrite $wr, "connection\n";          # before any reply, so that none is missed
                my $sel = IO::Select->new($c);
                my $dl  = time + 3;
                my $kex = chr(20) . ( "\0" x 16 ) . $ws->($kexlist) . $ws->($keylist) . $ws->('aes256-ctr') x 2 . $ws->('hmac-sha2-256') x 2
                        . $ws->('none') x 2 . $ws->('') x 2 . chr(0) . pack( 'N', 0 );
                syswrite $c, "SSH-2.0-Simulated_1.0\r\n" . _ssh_v2_wire($kex);
                _ssh_audit_read_banner( $sel, $c, $dl );
                my @log;
                while ( defined( my $p = _ssh_audit_v2_packet( $sel, $c, $dl ) ) )
                {
                    my $t = ord $p;
                    if ( $t == 20 ) { my $k = _ssh_audit_parse_kexinit($p); push @log, "kex=$k->{kex}[0]", "keys=" . join( '+', @{ $k->{hostkey} } ); next; }
                    my $ks = ( $log[1] // '' ) =~ /^keys=(?:rsa-sha2|ssh-rsa)/ ? $rsa->(3072) : $ed;
                    if ( $t == 34 ) { push @log, 'ask=' . join( '/', unpack 'NNN', substr $p, 1 ); syswrite $c, _ssh_v2_wire( chr(31) . $ws->( "\0\xff" . ( "\xa5" x ( $prime / 8 - 1 ) ) ) . $ws->("\2") ); next; }
                    push @log, "init=$t:" . unpack( 'N', substr $p, 1, 4 );
                    # the log first: the test may stop this server as soon as it has the reply
                    syswrite $wr, join( ' ', splice @log ) . "\n";
                    syswrite $c, _ssh_v2_wire( chr( $t == 32 ? 33 : 31 ) . $ws->($ks) . $ws->("\3") . $ws->('sig') );
                    last;
                }
                syswrite $wr, join( ' ', @log ) . "\n" if @log;
                close $c;
            }
            POSIX::_exit(0);
        }
        close $srv; close $wr;
        return ( $port, $pid, $rd );
    };
    my $run = sub {
        my ( $kexlist, $keylist, $prime, $conns, %opt ) = @_;
        my ( $port, $pid, $rd ) = $serve->( $kexlist, $keylist, $prime, $conns );
        return unless $pid;
        my $r = eval { _ssh_audit_probe( Socket::inet_aton('127.0.0.1'), Socket::AF_INET(), $port ) };
        kill 'TERM', $pid if !$opt{wait};
        waitpid $pid, 0;
        my @log = <$rd>; chomp @log;
        return ( $r, [ grep { $_ ne 'connection' } @log ], scalar grep { $_ eq 'connection' } @log );
    };
    my ( $r, $log, $n ) = $run->( 'diffie-hellman-group16-sha512', 'rsa-sha2-512', 0, 1 );
    skip 'no loopback listener or fork here', 15 unless $r && $r->{kex};
    is( $r->{v2_hostkey}, '3072-bit RSA', 'DH group 16 only: the host key is read' );
    is( $log->[0], 'kex=diffie-hellman-group16-sha512 keys=rsa-sha2-512 init=30:511', '... with a value one byte shorter than the prime' );
    for my $g ( [ 15, 383 ], [ 17, 767 ], [ 18, 1023 ] )
    {
        ( $r, $log, $n ) = $run->( "diffie-hellman-group$g->[0]-sha512", 'ssh-ed25519', 0, 1 );
        is( "$r->{v2_hostkey}, " . ( $log->[0] =~ /(init=.*)/ )[0], "256-bit Ed25519, init=30:$g->[1]", "DH group $g->[0] only: the host key is read, the value fits the prime" );
    }
    ( $r, $log, $n ) = $run->( 'diffie-hellman-group-exchange-sha256', 'rsa-sha2-256', 2048, 1 );
    is_deeply( [ @$r{qw(v2_hostkey rsa_bits gex_bits)} ], [ '3072-bit RSA', 3072, 2048 ], 'group exchange only: host key and prime' );
    like( $log->[0], qr{ask=1024/1024/8192 init=32:255$}, '... asked for the smallest prime' );
    # curve25519 and Ed25519 come first: the sizes need a second connection, one for both
    ( $r, $log, $n ) = $run->( 'curve25519-sha256,diffie-hellman-group-exchange-sha256', 'ssh-ed25519,rsa-sha2-512,rsa-sha2-256', 4096, 2, wait => 1 );
    is_deeply( [ @$r{qw(v2_hostkey rsa_bits gex_bits)} ], [ '256-bit Ed25519', 3072, 4096 ], 'the sizes of the RSA key and of the prime are read too' );
    is( $n, 2, '... with one more connection' );
    like( $log->[1], qr/^kex=diffie-hellman-group-exchange-sha256 keys=rsa-sha2-512\+rsa-sha2-256 /, '... that asks for both at once' );
    ( $r, $log, $n ) = $run->( 'curve25519-sha256,diffie-hellman-group-exchange-sha256', 'rsa-sha2-512,ssh-ed25519', 2048, 2, wait => 1 );
    is_deeply( [ @$r{qw(v2_hostkey rsa_bits gex_bits)} ], [ '3072-bit RSA', 3072, 2048 ], 'the RSA key was shown already: the prime is read' );
    is( $n, 2, '... with one more connection' );
    ( $r, $log, $n ) = $run->( 'curve25519-sha256', 'ssh-ed25519', 0, 2 );
    is( $n, 1, 'nothing to ask for: one connection' );
    ( $r, $log, $n ) = $run->( 'mlkem768x25519-sha256', 'rsa-sha2-512', 0, 2 );
    is( "$r->{v2_hostkey}|$r->{kex}[0]", '|mlkem768x25519-sha256', 'a server with ML-KEM only: the host key is not read, the algorithms are' );
    is( $n, 1, '... and no second connection, it could not show more' );
}
done_testing();
