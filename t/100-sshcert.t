#
# t/100-sshcert.t - unit tests for the SSH Cert-tools engine (decode an OpenSSH
# certificate: *-cert-v01@openssh.com). Builds real, CA-signed certificates
# in-test with CryptX, decodes them through the engine, and checks every field,
# the signature verification (valid / tampered / cross-key), the per-key
# parameter extraction, the validity window and the overall assessment.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
use Math::BigInt ();
require "$FindBin::Bin/testlib.pl";

unless ( eval { require Crypt::PK::RSA; require Crypt::PK::ECC; require Crypt::PK::Ed25519;
                require Crypt::Digest::SHA256; require Crypt::Digest::MD5; require MIME::Base64; 1 } )
{
    plan skip_all => 'CryptX / MIME::Base64 not installed';
}

our $ENABLE_SSH_KEY = 1;
our $SSH_AUDIT_DB   = "$FindBin::Bin/../data/ssh_audit_db.txt";

main::load_decls(
    'sub _ssh2_blocks', 'sub _ssh2_first_body',
    'sub _ssh_gs', 'sub _ssh_hx', 'sub _ssh_gu32', 'sub _ssh_gu64', 'sub _ssh_str',
    'sub _ssh_fp', 'sub _ssh_keybits', 'sub _ssh_pub_info',
    'sub _nist_key_status', 'sub _curve256_tier', 'sub _ssh_key_rating', 'sub _ssh_rate_from_meta', 'sub _ssh_ssh2cx',
    'sub _ssh_audit_db', 'sub _ssh_audit_db_path', 'sub _ssh_curve256', 'sub _ssh_classic', 'sub _classic_ok', 'sub _ssh_rating',
    'sub _ssh_cert_base', 'sub _ssh_cert_pairs', 'sub _tier_class',
    'sub _ssh_cert_known_crit', 'sub _ssh_cert_known_ext', 'sub _sshcert_opt_row',
    'sub _ssh_cert_pubparams', 'sub _ssh_cert_decode', 'sub _ssh_cert_verify',
    'sub _ssh_cert_sigalg_rate', 'sub _ssh_cert_validity',
    'sub _ssh_cert_add_ca', 'sub _ssh_cert_parse_ca_keys',
    'sub _ssh_cert_verdict', 'sub _ssh_audit_verdict_html', 'sub _ssh_audit_badge',
);

sub esc { my $s = shift; $s = '' unless defined $s; $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s }

# ---- local SSH-wire builders (independent of the engine's emit path) --------
sub S  { pack( 'N', length $_[0] ) . $_[0] }
# 32-bit-safe uint64 pack: route through Math::BigInt so a > 32-bit serial does
# not overflow on 32-bit perls (e.g. AIX), matching the engine's own _ssh_gu64.
sub U64 {
    my $b  = ref( $_[0] ) ? $_[0] : Math::BigInt->new("$_[0]");
    my $hi = $b->copy->brsft(32)->band( Math::BigInt->new('0xFFFFFFFF') )->numify;
    my $lo = $b->copy->band( Math::BigInt->new('0xFFFFFFFF') )->numify;
    return pack( 'N2', $hi, $lo );
}
sub h2mp { my $h = shift; $h = "0$h" if length($h) % 2; my $b = pack 'H*', $h;
           $b = "\x00" . $b if length($b) && ord( substr $b, 0, 1 ) & 0x80; S($b) }

# Subject public blobs per type (raw per-type fields, no outer wrap).
sub subj_ecdsa { my $k = shift; S('nistp256') . S( $k->export_key_raw('public') ) }
sub subj_ed    { my $k = shift; S( $k->export_key_raw('public') ) }

# Build one cert: body (up to & incl. CA key) + signature. $opt overrides.
sub build_cert {
    my (%o) = @_;
    my $ctype = $o{ctype};
    my $body  = S($ctype) . S( $o{nonce} // ( 'n' x 32 ) ) . $o{subj_fields}
              . U64( $o{serial} // 1 )
              . pack( 'N', $o{role} // 1 )
              . S( $o{keyid} // 'id' )
              . S( join '', map { S($_) } @{ $o{principals} // [] } )
              . U64( $o{va} // 0 )
              . ( $o{forever} ? ( "\xff" x 8 ) : U64( $o{vb} // 0x7fffffff ) )
              . S( $o{crit} // '' )
              . S( $o{ext}  // '' )
              . S('')                               # reserved
              . S( $o{cakey} );                     # signature key (wrapped)
    return $body . S( $o{sigblob}->($body) );       # signature (wrapped)
}

sub to_line { my ( $t, $b ) = @_; "$t " . MIME::Base64::encode_base64( $b, '' ) . " comment\@host" }

# ============================================================================
# 1) ECDSA nistp256 subject, Ed25519 CA - full field + verify check
# ============================================================================
{
    my $ca  = Crypt::PK::Ed25519->new; $ca->generate_key;
    my $cakey = S('ssh-ed25519') . S( $ca->export_key_raw('public') );
    my $sub = Crypt::PK::ECC->new; $sub->generate_key('secp256r1');

    my $crit = S('force-command') . S( S('/usr/sbin/backup') )
             . S('source-address') . S( S('10.0.0.0/8') );
    my $ext  = join '', map { S($_) . S('') } qw(permit-pty permit-port-forwarding);

    my $cert = build_cert(
        ctype => 'ecdsa-sha2-nistp256-cert-v01@openssh.com',
        subj_fields => subj_ecdsa($sub),
        serial => Math::BigInt->new('0x0123456789ABCDEF'), role => 1, keyid => 'rainer@test',
        principals => [ 'alice', 'ops' ], va => 1704067200, vb => 2019686400,
        crit => $crit, ext => $ext, cakey => $cakey,
        sigblob => sub { S('ssh-ed25519') . S( $ca->sign_message( $_[0] ) ) },
    );

    my $c = _ssh_cert_decode( to_line( 'ecdsa-sha2-nistp256-cert-v01@openssh.com', $cert ) );
    ok( $c, 'ECDSA/Ed25519 cert decodes' );
    is( $c->{type}, 'ecdsa-sha2-nistp256-cert-v01@openssh.com', 'cert type' );
    is( $c->{serial}->bstr, '81985529216486895', 'serial is exact (64-bit)' );
    is( $c->{role}, 1, 'role = user' );
    is( $c->{keyid}, 'rainer@test', 'key id' );
    is_deeply( $c->{principals}, [ 'alice', 'ops' ], 'principals' );
    is( $c->{trailing}, 0, 'no trailing bytes (fully consumed)' );
    is( $c->{sig_alg}, 'ssh-ed25519', 'signature algorithm' );
    is( $c->{ca_alg},  'ssh-ed25519', 'CA key algorithm' );

    is_deeply( [ map { $_->[0] } @{ $c->{crit} } ],
               [ 'force-command', 'source-address' ], 'critical option names' );
    is( $c->{crit}[0][1], '/usr/sbin/backup', 'force-command value unwrapped' );
    is_deeply( [ map { $_->[0] } @{ $c->{ext} } ],
               [ 'permit-pty', 'permit-port-forwarding' ], 'extension names' );

    my ( $v ) = _ssh_cert_verify($c);
    is( $v, 'valid', 'signature verifies against the embedded Ed25519 CA key' );

    my $sp = _ssh_cert_pubparams( $c->{subject} );
    is( $sp->{alg}, 'ecdsa-sha2-nistp256', 'subject key type' );
    is( $sp->{rate}[0], ( gmtime time )[5] + 1900 > 2027 ? 'legacy' : 'good', 'subject key on P-256: good, legacy from 2028 on' );
    like( "@{[ map { $_->[0] } @{ $sp->{params} } ]}", qr/Curve/, 'subject params include the curve' );
}

# ============================================================================
# 2) Ed25519 subject, RSA CA (rsa-sha2-512) - verify + CA params + host role
# ============================================================================
{
    my $ca = Crypt::PK::RSA->new; $ca->generate_key( 256, 65537 );
    my $h  = $ca->key2hash;
    my $cakey = S('ssh-rsa') . h2mp( $h->{e} ) . h2mp( $h->{N} );
    my $sub = Crypt::PK::Ed25519->new; $sub->generate_key;

    my $cert = build_cert(
        ctype => 'ssh-ed25519-cert-v01@openssh.com',
        subj_fields => subj_ed($sub),
        serial => 42, role => 2, keyid => 'host.example.net',
        principals => [], va => 0, forever => 1, cakey => $cakey,
        sigblob => sub { S('rsa-sha2-512') . S( $ca->sign_message( $_[0], 'SHA512', 'v1.5' ) ) },
    );

    my $c = _ssh_cert_decode( to_line( 'ssh-ed25519-cert-v01@openssh.com', $cert ) );
    ok( $c, 'Ed25519/RSA cert decodes' );
    is( $c->{role}, 2, 'role = host' );
    is_deeply( $c->{principals}, [], 'no principals (valid for all hosts)' );
    ok( $c->{vb_max}, 'valid-before is uint64 max (forever)' );
    is( $c->{sig_alg}, 'rsa-sha2-512', 'rsa-sha2-512 signature algorithm' );
    is( $c->{ca_alg},  'ssh-rsa', 'RSA CA key algorithm' );

    my ( $v ) = _ssh_cert_verify($c);
    is( $v, 'valid', 'rsa-sha2-512 signature verifies against the RSA CA key' );

    my $cp = _ssh_cert_pubparams( $c->{cakey} );
    is( $cp->{alg}, 'ssh-rsa', 'CA key type' );
    like( "@{[ map { $_->[0] } @{ $cp->{params} } ]}", qr/exponent/i, 'CA params include the RSA exponent' );
}

# ============================================================================
# 3) ECDSA CA (ecdsa-sha2-nistp256) - verify, and tamper / cross-key rejection
# ============================================================================
{
    my $ca = Crypt::PK::ECC->new; $ca->generate_key('secp256r1');
    my $cakey = S('ecdsa-sha2-nistp256') . S('nistp256') . S( $ca->export_key_raw('public') );
    my $sub = Crypt::PK::Ed25519->new; $sub->generate_key;

    my $mk = sub {
        my $signer = shift;
        build_cert(
            ctype => 'ssh-ed25519-cert-v01@openssh.com',
            subj_fields => subj_ed($sub),
            serial => 7, role => 1, keyid => 'ecdsa-ca-test',
            principals => [ 'bob' ], va => 0, vb => 0x7fffffff, cakey => $cakey,
            sigblob => $signer,
        );
    };
    my $ecdsa_sig = sub {
        my $body = shift;
        my $rs = $ca->sign_message_rfc7518( $body, 'SHA256' );   # fixed r||s, 64 bytes
        my ( $r, $s ) = ( substr( $rs, 0, 32 ), substr( $rs, 32 ) );
        S('ecdsa-sha2-nistp256') . S( h2mp( unpack 'H*', $r ) . h2mp( unpack 'H*', $s ) );
    };

    my $c = _ssh_cert_decode( to_line( 'ssh-ed25519-cert-v01@openssh.com', $mk->($ecdsa_sig) ) );
    my ( $v ) = _ssh_cert_verify($c);
    is( $v, 'valid', 'ECDSA CA signature verifies' );

    # Tamper the signed region (flip a byte) -> must fail.
    my $bad = { %$c };
    $bad->{signed} = do { my $s = $c->{signed};
        substr( $s, 40, 1 ) = chr( ord( substr $s, 40, 1 ) ^ 0xff ); $s };
    my ( $vb ) = _ssh_cert_verify($bad);
    is( $vb, 'failed', 'a tampered signed region fails verification' );

    # Cross-key: verify against a different CA key -> must fail.
    my $other = Crypt::PK::ECC->new; $other->generate_key('secp256r1');
    my $cross = { %$c, cakey => S('ecdsa-sha2-nistp256') . S('nistp256') . S( $other->export_key_raw('public') ) };
    my ( $vc ) = _ssh_cert_verify($cross);
    is( $vc, 'failed', 'a different CA key fails verification' );
}

# ============================================================================
# 4) Ratings, validity window, type map and the hint trigger
# ============================================================================
{
    # ssh-rsa (SHA-1) signature algorithm is weak; rsa-sha2-512 is good.
    my ( $t1 ) = _ssh_cert_sigalg_rate('ssh-rsa');
    is( $t1, 'weak', 'ssh-rsa signature algorithm rated weak (SHA-1)' );
    my ( $t2 ) = _ssh_cert_sigalg_rate('rsa-sha2-512');
    is( $t2, 'good', 'rsa-sha2-512 signature algorithm rated good' );

    ok( _ssh_cert_base('ssh-dss-cert-v01@openssh.com'),      'DSA cert type recognised' );
    ok( _ssh_cert_base('ssh-ed448-cert-v01@openssh.com'),    'Ed448 cert type recognised' );
    ok( _ssh_cert_base('sk-ssh-ed25519-cert-v01@openssh.com'), 'sk-ed25519 cert type recognised' );
    ok( !_ssh_cert_base('ssh-rsa'),                          'a plain key type is not a cert type' );


    # Validity: build a tiny cert whose window is wholly in the past -> expired.
    my $ca = Crypt::PK::Ed25519->new; $ca->generate_key;
    my $cakey = S('ssh-ed25519') . S( $ca->export_key_raw('public') );
    my $sub = Crypt::PK::Ed25519->new; $sub->generate_key;
    my $past = build_cert(
        ctype => 'ssh-ed25519-cert-v01@openssh.com', subj_fields => subj_ed($sub),
        va => 1000000000, vb => 1000000100, cakey => $cakey,   # year 2001, 100s window
        sigblob => sub { S('ssh-ed25519') . S( $ca->sign_message( $_[0] ) ) },
    );
    my $cp = _ssh_cert_decode( to_line( 'ssh-ed25519-cert-v01@openssh.com', $past ) );
    is( _ssh_cert_validity($cp), 'expired', 'a window entirely in the past is reported expired' );

    my $future = build_cert(
        ctype => 'ssh-ed25519-cert-v01@openssh.com', subj_fields => subj_ed($sub),
        va => 4102444800, vb => 4102531200, cakey => $cakey,   # year 2100
        sigblob => sub { S('ssh-ed25519') . S( $ca->sign_message( $_[0] ) ) },
    );
    my $cf = _ssh_cert_decode( to_line( 'ssh-ed25519-cert-v01@openssh.com', $future ) );
    is( _ssh_cert_validity($cf), 'notyet', 'a window entirely in the future is reported not-yet-valid' );
}

# ============================================================================
# 6) Unknown critical options / extensions - flagged, raw data kept for hex
# ============================================================================
{
    ok(  _ssh_cert_known_crit()->{'force-command'},    'force-command is a known critical option' );
    ok( !_ssh_cert_known_crit()->{'my-critical-opt'},  'a vendor critical option is unknown' );
    ok(  _ssh_cert_known_ext()->{'permit-pty'},        'permit-pty is a known extension' );
    ok(  _ssh_cert_known_ext()->{'no-touch-required'}, 'no-touch-required is a known extension' );
    ok( !_ssh_cert_known_ext()->{'x-vendor-ext'},      'a vendor extension is unknown' );

    my $ca  = Crypt::PK::Ed25519->new; $ca->generate_key;
    my $cakey = S('ssh-ed25519') . S( $ca->export_key_raw('public') );
    my $sub = Crypt::PK::Ed25519->new; $sub->generate_key;
    my $crit = S('force-command') . S( S('/bin/true') )
             . S('my-critical-opt') . S( S('secret') );          # unknown
    my $ext  = S('permit-pty') . S('')
             . S('x-vendor-ext') . S("\x01\x02\x03")             # unknown, raw bytes
             . S('no-touch-required') . S('');
    my $cert = build_cert(
        ctype => 'ssh-ed25519-cert-v01@openssh.com', subj_fields => subj_ed($sub),
        crit => $crit, ext => $ext, cakey => $cakey,
        sigblob => sub { S('ssh-ed25519') . S( $ca->sign_message( $_[0] ) ) },
    );
    my $c = _ssh_cert_decode( to_line( 'ssh-ed25519-cert-v01@openssh.com', $cert ) );

    # the raw data bytes survive decoding (so the renderer can show hex)
    my ($vx) = grep { $_->[0] eq 'x-vendor-ext' } @{ $c->{ext} };
    is( $vx->[2], "\x01\x02\x03", 'unknown extension keeps its raw data bytes' );

    my $known_c = _ssh_cert_known_crit();
    my $known_e = _ssh_cert_known_ext();
    my $row_unknown_opt = _sshcert_opt_row( [ 'my-critical-opt', 'secret', S('secret') ], $known_c, 1 );
    like( $row_unknown_opt, qr/unknown/,  'unknown critical option row is marked unknown' );
    like( $row_unknown_opt, qr/rejected/, 'unknown critical option warns it will be rejected' );

    my ($vrow) = grep { $_->[0] eq 'x-vendor-ext' } @{ $c->{ext} };
    my $row_unknown_ext = _sshcert_opt_row( $vrow, $known_e, 0 );
    like( $row_unknown_ext, qr/unknown/,   'unknown extension row is marked unknown' );
    like( $row_unknown_ext, qr/0x010203/,  'unknown extension row shows the raw data as hex' );
    like( $row_unknown_ext, qr/ignored/,   'unknown extension row notes it is ignored' );

    my $row_known = _sshcert_opt_row( [ 'permit-pty', undef, '' ], $known_e, 0 );
    unlike( $row_known, qr/unknown/, 'a known extension is not flagged unknown' );
}

# ============================================================================
# 8) Trusted-CA parsing and matching (Tier-1 trust check)
# ============================================================================
{
    my $ca  = Crypt::PK::Ed25519->new; $ca->generate_key;
    my $ca_pub = $ca->export_key_raw('public');
    my $cakey  = S('ssh-ed25519') . S($ca_pub);
    my $ca_b64 = MIME::Base64::encode_base64( $cakey, '' );

    # The same CA key reaches the parser in several real-world spellings.
    my $trusted_text = join "\n",
        "ssh-ed25519 $ca_b64 ca\@example.org",                        # TrustedUserCAKeys / authorized_keys
        "\@cert-authority *.example.org ssh-ed25519 $ca_b64 hostca",  # known_hosts marker + host pattern
        "cert-authority,principals=\"alice\" ssh-ed25519 $ca_b64";    # options prefix
    my @k = _ssh_cert_parse_ca_keys($trusted_text);
    is( scalar(@k), 3, 'three CA entries parsed across the spellings' );
    is( $k[0]{blob}, $cakey, 'the parsed CA blob equals the real CA key blob' );
    is( $k[0]{type}, 'ssh-ed25519', 'CA key type captured' );
    is( $k[0]{comment}, 'ca@example.org', 'CA comment captured' );

    # A cert actually signed by this CA -> its embedded CA key matches an entry.
    my $sub = Crypt::PK::ECC->new; $sub->generate_key('secp256r1');
    my $cert = build_cert(
        ctype => 'ecdsa-sha2-nistp256-cert-v01@openssh.com', subj_fields => subj_ecdsa($sub),
        keyid => 'u', principals => [ 'alice' ], va => 0, vb => 0x7fffffff, cakey => $cakey,
        sigblob => sub { S('ssh-ed25519') . S( $ca->sign_message( $_[0] ) ) },
    );
    my $c = _ssh_cert_decode( to_line( 'ecdsa-sha2-nistp256-cert-v01@openssh.com', $cert ) );
    my $matched = grep { $_->{blob} eq $c->{cakey} } @k;
    ok( $matched, 'the signing CA is found in the trusted set (exact blob match)' );

    # A different CA key -> no match.
    my $other = Crypt::PK::Ed25519->new; $other->generate_key;
    my @ko = _ssh_cert_parse_ca_keys( 'ssh-ed25519 '
        . MIME::Base64::encode_base64( S('ssh-ed25519') . S( $other->export_key_raw('public') ), '' ) );
    my $nomatch = grep { $_->{blob} eq $c->{cakey} } @ko;
    ok( !$nomatch, 'an unrelated CA key does not match the signing CA' );

    # Garbage / empty inputs yield nothing.
    my @e1 = _ssh_cert_parse_ca_keys('');                     is( scalar @e1, 0, 'empty trusted-CA input parses to nothing' );
    my @e2 = _ssh_cert_parse_ca_keys("# just a comment\n");   is( scalar @e2, 0, 'a comment-only input parses to nothing' );
    my @e3 = _ssh_cert_parse_ca_keys("ssh-ed25519 not-base64!!!"); is( scalar @e3, 0, 'malformed base64 is rejected' );
}

# ============================================================================
# 9) Provided-CA section render (reuses the SSH Key-tools decode layout)
# ============================================================================
{
    # The CA section calls the full SSH Key-tools decode path; load that family.
    my $src = do { local $/; open my $fh, '<', "$FindBin::Bin/../decode_cer.mpl" or die; <$fh> };
    my %seen; my @names;
    while ( $src =~ /^sub (_ssh[a-z0-9_]*|_sshkey[a-z0-9_]*|_sshcert[a-z0-9_]*)\b/mg ) {
        push @names, "sub $1" unless $seen{$1}++;
    }
    { local $SIG{__WARN__} = sub {}; main::load_decls(@names); }

    my $ca  = Crypt::PK::Ed25519->new; $ca->generate_key;
    my $cakey = S('ssh-ed25519') . S( $ca->export_key_raw('public') );
    my @trusted = _ssh_cert_parse_ca_keys( 'ssh-ed25519 '
        . MIME::Base64::encode_base64( $cakey, '' ) . ' prod-ca' );

    my $render = sub {
        my ( $t, $items ) = @_;
        my $html = ''; open my $cap, '>', \$html; my $old = select($cap);
        _sshcert_ca_section( undef, $t, $items ); select($old); close $cap;
        return $html;
    };

    # CA key alone (no certificate) -> full "key decoded" layout + inspection note
    my $h1 = $render->( \@trusted, [] );
    like( $h1, qr/CA key decoded/,                 'CA-only: section heading present' );
    like( $h1, qr/authorized_keys/,                'CA-only: shows the authorized_keys form' );
    like( $h1, qr/SHA256:/,                         'CA-only: shows the SHA256 fingerprint' );
    like( $h1, qr/No certificate loaded/,          'CA-only: notes it is for inspection only' );

    # A certificate this CA signs -> "Signs the certificate" note
    my $sub = Crypt::PK::ECC->new; $sub->generate_key('secp256r1');
    my $cert = build_cert(
        ctype => 'ecdsa-sha2-nistp256-cert-v01@openssh.com', subj_fields => subj_ecdsa($sub),
        va => 0, vb => 0x7fffffff, cakey => $cakey,
        sigblob => sub { S('ssh-ed25519') . S( $ca->sign_message( $_[0] ) ) },
    );
    my $c = _ssh_cert_decode( to_line( 'ecdsa-sha2-nistp256-cert-v01@openssh.com', $cert ) );
    like( $render->( \@trusted, [$c] ), qr/Signs the certificate/, 'cert+matching CA: signs-note present' );

    # A CA that does not sign the loaded cert
    my $other = Crypt::PK::Ed25519->new; $other->generate_key;
    my @t2 = _ssh_cert_parse_ca_keys( 'ssh-ed25519 '
        . MIME::Base64::encode_base64( S('ssh-ed25519') . S( $other->export_key_raw('public') ), '' ) );
    like( $render->( \@t2, [$c] ), qr/Does not sign/, 'cert+other CA: does-not-sign note present' );
}

# ============================================================================
# 10) Error handling
# ============================================================================
{
    my $r = eval { _ssh_cert_decode('this is not a certificate'); 1 };
    ok( !$r, 'garbage input is rejected' );
    like( $@, qr/Not an SSH certificate/, 'with a helpful message' );

    my $r2 = eval { _ssh_cert_decode('ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB bob'); 1 };
    ok( !$r2, 'a plain public key is rejected (not a certificate)' );
}

# ============================================================================
# the overall assessment: what makes OpenSSH refuse the certificate comes first,
# the strength of the algorithms second
# ============================================================================
{
    my %c = ( crit => [ [ 'force-command', 'x', '' ] ], trailing => 0, sig_alg => 'rsa-sha2-512' );
    my %r = ( subject => { rate => ['good'], label => 'Ed25519' }, cakey => { rate => ['good'], label => 'RSA (4096-bit)' }, sig => 'good',
              verify => 'valid', ca_alg => 'ssh-rsa', validity => 'valid', trust => undef );
    my $v = sub {
        my ( $c, $r ) = @_;
        my $m = _ssh_cert_verdict( { %c, %$c }, { %r, %$r } );
        return join ' | ', $m->{tier}, $m->{word} // uc $m->{tier}, $m->{text};
    };
    is( $v->( {}, {} ), 'good | GOOD | all checks pass', 'assessment: good' );
    is( $v->( {}, { trust => 'trusted' } ), 'good | GOOD | all checks pass', '... signed by a CA of the trusted set' );
    is( $v->( {}, { verify => 'failed' } ), 'weak | NOT VALID | the signature does NOT verify against the embedded CA key', '... a wrong signature' );
    is( $v->( { trailing => 3 }, {} ), 'weak | NOT VALID | 3 bytes follow the signature; OpenSSH refuses such a certificate', '... bytes after the end' );
    is( $v->( { crit => [ [ 'x-vendor', '', '' ] ] }, {} ), 'weak | NOT VALID | unknown critical option x-vendor; OpenSSH rejects the certificate', '... an unknown critical option' );
    is( $v->( {}, { validity => 'expired' } ), 'weak | EXPIRED | the certificate has expired', '... expired' );
    is( $v->( {}, { validity => 'notyet' } ), 'legacy | NOT YET VALID | the certificate is not yet valid', '... not yet valid' );
    is( $v->( {}, { trust => 'unknown' } ), 'legacy | UNTRUSTED | the signing CA is not in the trusted set you provided', '... a CA that is not in the trusted set is never GOOD' );
    is( $v->( {}, { verify => 'unsupported', ca_alg => 'ssh-dss' } ), 'none | NOT CHECKED | the signature was not checked (CA key type ssh-dss)', '... a signature that was not checked is never GOOD' );
    is( $v->( {}, { sig => 'weak' } ), 'weak | WEAK | signature algorithm weak', '... SHA-1' );
    is( $v->( {}, { subject => { rate => ['legacy'], label => 'x' }, validity => 'expired', trust => 'unknown' } ),
        'weak | EXPIRED | the certificate has expired; the signing CA is not in the trusted set you provided; subject key legacy', '... several reasons: the first word, the worst color, all reasons' );
    my $h = _ssh_audit_verdict_html( _ssh_cert_verdict( { %c, sig_alg => '<x>' }, { %r, validity => 'expired', trust => 'trusted' } ) );
    like( $h, qr{<table class="kv cv-combined">.*Overall assessment.*<span class="verdict-badge verdict-weak">EXPIRED</span> the certificate has expired}s, 'box: the badge and the reason' );
    like( $h, qr{Signature: <span class="tier-good">valid</span> &middot; Validity: <span class="tier-weak">expired</span> &middot; Signing CA: <span class="tier-good">in your trusted set</span>}, '... the checks' );
    like( $h, qr{Subject key: <span class="tier-good">good</span> \(Ed25519\) &middot; CA key: .*?\(RSA, 4096-bit\) &middot; Signature algorithm: .*?\(&lt;x&gt;\)}, '... the algorithms, escaped' );
    # the remark on a 256-bit curve stands at the key, as long as the key is good
    my $detail = sub { my %k = @_; my $m = _ssh_cert_verdict( \%c, { %r, subject => { %{ $r{subject} }, %k } } ); return ( grep { $_->[0] eq 'Subject key' } @{ $m->{dims} } )[0][2] };
    my $remark = ( _curve256_tier( undef, 'ssh-ed25519' ) )[1];      # Ed25519 and P-256: the date is NIST's
    is( $detail->( alg => 'ssh-ed25519', label => 'Ed25519 (255-bit)' ), "Ed25519, 255-bit; $remark", '... the remark on a 256-bit curve' );
    is( $detail->( alg => 'ecdsa-sha2-nistp256', label => 'ECDSA nistp256 (256-bit)' ), "ECDSA nistp256, 256-bit; $remark", '... on P-256' );
    is( $detail->( alg => 'ecdsa-sha2-nistp384', label => 'ECDSA nistp384 (384-bit)' ), 'ECDSA nistp384, 384-bit', '... none on P-384' );
    is( $detail->( alg => 'ssh-ed25519', label => 'Ed25519 (255-bit)', rate => ['legacy'] ), 'Ed25519, 255-bit', '... nor when the key is legacy' );
    my ($page) = main::tool_src() =~ /^(sub _sshcert_result_section\b.*?^\})/ms;
    like( $page, qr/print _ssh_audit_verdict_html\( _ssh_cert_verdict\( \$c,/, '... at the top of the result page' );
    # valid until the second before "valid before", as in OpenSSH
    my $now = time;
    my $at = sub { return _ssh_cert_validity( { valid_after => Math::BigInt->new( $now - 100 ), valid_before => Math::BigInt->new( $now + $_[0] ) } ) };
    is( $at->(0), 'expired', 'validity: the second "valid before" is outside' );
    is( $at->(60), 'valid', '... the time before it inside' );
}

#--- a certificate that is cut short, and a line whose type is not the type inside -----------------
SKIP: {
    skip 'CryptX Ed25519 not available', 9 unless eval { require Crypt::PK::Ed25519; 1 };
    my ( $sub, $ca ) = map { my $k = Crypt::PK::Ed25519->new; $k->generate_key; $k } 1, 2;
    my $cakey = S('ssh-ed25519') . S( $ca->export_key_raw('public') );
    my $cert = build_cert( ctype => 'ssh-ed25519-cert-v01@openssh.com', subj_fields => subj_ed($sub), principals => ['alice'],
                           cakey => $cakey, sigblob => sub { S('ssh-ed25519') . S( $ca->sign_message( $_[0] ) ) } );
    my @warn;
    local $SIG{__WARN__} = sub { push @warn, @_ };
    my $c = _ssh_cert_decode( to_line( 'ssh-ed25519-cert-v01@openssh.com', $cert ) );
    ok( !$c->{short} && !defined $c->{line_type} && !$c->{trailing}, 'a whole certificate: not short, type as stated' );
    for my $cut ( 200, 120, 60, 40 )
    {
        my $t = _ssh_cert_decode( to_line( 'ssh-ed25519-cert-v01@openssh.com', substr( $cert, 0, $cut ) ) );
        ok( $t->{short}, "cut after $cut bytes: marked as cut short" );
    }
    is( scalar @warn, 0, '... and no warning of Perl for any of them' ) or diag "@warn";
    my $t = _ssh_cert_decode( to_line( 'ssh-ed25519-cert-v01@openssh.com', substr( $cert, 0, 200 ) ) );
    ok( $t->{trailing} >= 0, 'no negative count of bytes after the signature' );
    $c = _ssh_cert_decode( to_line( 'ssh-rsa-cert-v01@openssh.com', $cert ) );
    is( $c->{line_type}, 'ssh-rsa-cert-v01@openssh.com', 'the type in front of the key differs from the one inside: kept for the verdict' );
    like( main::tool_src(), qr/the certificate is cut short: a field runs past its end[^\n]*if \$c->\{short\};[\s\S]{0,400}is not the type inside it/,
          'the verdict names both as NOT VALID' );
}

#--- the field readers never read outside their data ------------------------------------------------
{
    our $SSH_SHORT;
    local $SSH_SHORT = 0;
    my @warn;
    local $SIG{__WARN__} = sub { push @warn, @_ };
    my ( $d, $o ) = ( S('abc') . "\0\0\0\x09xy", 0 );
    is( _ssh_gs( \$d, \$o ), 'abc', '_ssh_gs: a whole string' );
    is( $SSH_SHORT, 0, '... nothing counted' );
    is( _ssh_gs( \$d, \$o ), 'xy', 'a length of 9 with 2 bytes left: what is there' );
    is( $o, length $d, '... the offset stops at the end' );
    is( _ssh_gs( \$d, \$o ), '', 'at the end: an empty string' );
    is( $SSH_SHORT, 2, '... both counted' );
    $o = 0; my $big = "\xff\xff\xff\xff" . 'z';
    is( _ssh_gs( \$big, \$o ), 'z', 'a length of 2^32-1: no read past the end' );
    is( scalar @warn, 0, 'no warning of Perl' ) or diag "@warn";
}

done_testing();
