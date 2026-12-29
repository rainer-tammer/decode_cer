#
# t/43-tiles.t - the landing-tiles helpers: tool-id normalisation, the ?tool=
# URL builder, inferring which tool a results page belongs to, the availability
# gating of _tool_defs, and the tile grid rendered by _render_tiles.
#
use strict;
use warnings;
use Test::More;
use FindBin ();

BEGIN {
    *CGI::escapeHTML = sub {
        my $s = $_[0]; return '' unless defined $s;
        $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g; $s;
    } unless defined &CGI::escapeHTML;
}

require "$FindBin::Bin/testlib.pl";

our ( $ProgName, $HAVE_OPENSSL, $HAVE_PKCS12, $HAVE_KEYTOOL, $ENABLE_ONLINE_CHECK, $HAVE_JSON );
# SSH Key-tools tile is gated by _ssh_have(), which returns 0 unless
# $ENABLE_SSH_KEY is set - so the tile stays hidden in these tile tests.
our ( $ENABLE_SSH_KEY, $_SSH_HAVE );
# The OpenPGP keys & signatures tile is gated by _pgp_have(), which returns 0
# unless $ENABLE_OPENPGP is set - off here so the lists below stay as they are;
# the block after them turns it on and checks the tile's position.
our ( $ENABLE_OPENPGP, $_PGP_HAVE );
# Likewise the JWT / JWS tile (_jwt_have needs $ENABLE_JWT, JSON::PP and CryptX).
our ( $ENABLE_JWT, $HAVE_PK );
$ProgName = 'decode_cer.mpl';

our $CA_VIEWER_ON = 1;                 # gates the Cached CA Viewer tile in tests

# Globals the reference-data / cipher-policy helpers read. Declared with defined
# neutral values so load_decls' copies don't warn "uninitialized"; the empty
# file and nonexistent trust dir keep the primed-data status at "not primed",
# which is what these tile tests assume.
our $CIPHER_POLICY_FILE = '';
our $CIPHER_POLICY_URL  = '';
our $TRUSTED_CA_DIR     = '/nonexistent-trust-dir';
our $CONV_BUNDLE_TTL    = 600;         # drives the "N minutes" key-cache notice
# The SSH ratings row of the reference-data status. Off here (with $ENABLE_SSH_KEY
# unset) so the tile tests see no extra dataset; the block at the end turns it on.
our $SSH_AUDIT_ENABLE   = 0;
our $SSH_AUDIT_DB       = '/nonexistent-ssh-ratings/ssh_audit_db.txt';
no warnings 'redefine', 'once';
*main::esc        = sub { my $s = $_[0]; defined $s ? $s : '' };
*main::is_https   = sub { $_[0] && $_[0]->{https} ? 1 : 0 };
*main::ca_enabled = sub { $CA_VIEWER_ON };
use warnings 'redefine', 'once';

main::load_decls(
    'sub _norm_tool', 'sub _tool_url', 'sub _current_tool',
    'sub _tool_defs', 'sub _tile_icon', 'sub _render_tiles', 'sub _conv_ttl_human',
    'sub _ssh_have', 'sub _pgp_have', 'sub _jwt_have',
    'sub _deploy_env',   # _render_tiles' probe gate uses this for the mode
    'sub _rwprobe_enabled',   # _render_tiles' ?rwprobe=1 gate calls this
    'sub _primed_data_alerts', 'sub _primed_data_status',  # reference-data warning box
    'sub _cipher_policy_path',
    'sub _ssh_audit_db_path', 'sub _ssh_audit_generated',  # SSH ratings row of the status
);

# a minimal CGI-ish object with a param() reader
{ package MockQ;
  sub new   { bless { p => $_[1] || {} }, $_[0] }
  sub param { my ( $s, $k ) = @_; exists $s->{p}{$k} ? $s->{p}{$k} : undef }
}

#--- _norm_tool ---------------------------------------------------------------
is( _norm_tool('online'),  'online', 'known tool id passes' );
is( _norm_tool('cms'),     'cms',    'cms tool id passes' );
is( _norm_tool('pgp'),     'pgp',    'pgp (OpenPGP keys & signatures) tool id passes' );
is( _norm_tool('jwt'),     'jwt',    'jwt (JWT / JWS decoder) tool id passes' );
is( _norm_tool(' decode '),'decode', 'surrounding space trimmed' );
is( _norm_tool('bogus'),   '',       'unknown id -> empty' );
is( _norm_tool(undef),     '',       'undef -> empty' );

#--- _tool_url ----------------------------------------------------------------
is( _tool_url('online'), '/cgi-bin/decode_cer.mpl?tool=online', 'url with a tool' );
is( _tool_url(''),       '/cgi-bin/decode_cer.mpl',             'bare url (tile picker)' );
is( _tool_url(undef),    '/cgi-bin/decode_cer.mpl',             'undef -> bare url' );

#--- _current_tool (which tool a results page belongs to) ---------------------
is( _current_tool( MockQ->new({ p_onlinebtn => 1 }) ), 'online', 'online inferred from action' );
is( _current_tool( MockQ->new({ p_pfxbtn => 1 }) ),    'pfx',    'pfx inferred' );
is( _current_tool( MockQ->new({ p_jksbtn => 1 }) ),    'jks',    'jks inferred' );
is( _current_tool( MockQ->new({ p_cms => 1 }) ),       'cms',    'cms inferred' );
is( _current_tool( MockQ->new({ p_csr_new => 1 }) ),   'csr',    'csr inferred' );
is( _current_tool( MockQ->new({ p_mail => 'preview' }) ), 'csr', 'csr e-mail flow maps to the CSR tool (New query -> CSR form)' );
is( _current_tool( MockQ->new({ p_mail_csr => 'x' }) ),   'csr', 'csr e-mail flow inferred from the carried CSR too' );
is( _current_tool( MockQ->new({ p_query => 1 }) ),     'decode', 'decode inferred' );
is( _current_tool( MockQ->new({ p_ciscobtn => 'x' }) ), 'cisco', 'cisco inferred from the extract button' );
is( _current_tool( MockQ->new({ p_cisco => 1 }) ),      'cisco', 'cisco inferred from the hidden form flag' );
is( _current_tool( MockQ->new({ p_pgp => 1 }) ),        'pgp',   'OpenPGP tool inferred from its hidden form flag' );
is( _current_tool( MockQ->new({ p_jwt => 1 }) ),        'jwt',   'JWT / JWS decoder inferred from its hidden form flag' );
is( _current_tool( MockQ->new({ tool => 'online' }) ), 'online', 'tool param used on a form page' );
is( _current_tool( MockQ->new({}) ),                   '',       'nothing selected -> empty' );

#--- _tool_defs availability gating -------------------------------------------
{
    local ( $HAVE_OPENSSL, $HAVE_PKCS12, $HAVE_KEYTOOL, $ENABLE_ONLINE_CHECK ) = ( 0, 0, 0, 0 );
    local $HAVE_JSON = 0;
    local $CA_VIEWER_ON = 0;                                     # no CA cache
    my @a = grep { $_->{avail} } _tool_defs( MockQ->new({}) );
    is_deeply( [ map { $_->{id} } @a ], [qw/decode cisco truststore refdata glossary/],
               'Decode + Cisco config + Trust Store Viewer (+ always-on Reference data + Glossary) when nothing else is available' );
}
{
    local ( $HAVE_OPENSSL, $HAVE_PKCS12, $HAVE_KEYTOOL, $ENABLE_ONLINE_CHECK ) = ( 1, 1, 1, 1 );
    local $HAVE_JSON = 1;
    local $CA_VIEWER_ON = 1;
    my $q = MockQ->new({}); $q->{https} = 1;
    my @a = grep { $_->{avail} } _tool_defs($q);
    is_deeply( [ map { $_->{id} } @a ], [qw/decode csr pfx jks cms cisco jwk online truststore cachedca refdata glossary/],
               'all tools when everything is available and HTTPS, by kind: files, other formats, live checks, reference (glossary last)' );
}
SKIP: {
    skip 'CryptX (Crypt::Digest) not installed', 4 unless eval { require Crypt::Digest; 1 };
    local ( $HAVE_OPENSSL, $HAVE_PKCS12, $HAVE_KEYTOOL, $ENABLE_ONLINE_CHECK ) = ( 1, 1, 1, 1 );
    local $HAVE_JSON = 1;
    local $CA_VIEWER_ON = 1;
    local $ENABLE_OPENPGP = 1;
    local $_PGP_HAVE;
    my $q = MockQ->new({}); $q->{https} = 1;
    my @a = grep { $_->{avail} } _tool_defs($q);
    is_deeply( [ map { $_->{id} } @a ], [qw/decode csr pfx jks cms cisco jwk pgp online truststore cachedca refdata glossary/],
               'ENABLE_OPENPGP on, JWT off: the OpenPGP tile sits right after the JWK tile' );
    local ( $ENABLE_JWT, $HAVE_PK ) = ( 1, 1 );
    @a = grep { $_->{avail} } _tool_defs($q);
    is_deeply( [ map { $_->{id} } @a ], [qw/decode csr pfx jks cms cisco jwk jwt pgp online truststore cachedca refdata glossary/],
               'ENABLE_JWT on as well: JWT / JWS between JWK / JWKS and OpenPGP' );
    local $ENABLE_JWT = 0;
    ok( !( grep { $_->{id} eq 'jwt' && $_->{avail} } _tool_defs($q) ), 'ENABLE_JWT off: no JWT tile' );
    local $ENABLE_OPENPGP = 0;
    ok( !( grep { $_->{id} eq 'pgp' && $_->{avail} } _tool_defs($q) ), 'ENABLE_OPENPGP off: no OpenPGP tile' );
}
{
    local ( $HAVE_OPENSSL, $HAVE_PKCS12, $HAVE_KEYTOOL, $ENABLE_ONLINE_CHECK ) = ( 1, 1, 1, 1 );
    my @a = grep { $_->{avail} } _tool_defs( MockQ->new({}) );   # not HTTPS
    ok( !( grep { $_->{id} eq 'pfx' } @a ), 'PFX tile hidden without HTTPS' );
}

#--- _render_tiles output -----------------------------------------------------
{
    local ( $HAVE_OPENSSL, $HAVE_PKCS12, $HAVE_KEYTOOL, $ENABLE_ONLINE_CHECK ) = ( 1, 0, 0, 1 );
    local $HAVE_JSON = 0;
    local $CA_VIEWER_ON = 0;
    my @a = grep { $_->{avail} } _tool_defs( MockQ->new({}) );
    my $out = '';
    open my $fh, '>', \$out or die;
    my $old = select $fh;
    _render_tiles( MockQ->new({}), \@a );
    select $old; close $fh;
    like( $out, qr/class="tool-tiles"/,       'tiles grid rendered' );
    like( $out, qr/Run tool/,                 '"Run tool" button present' );
    like( $out, qr/\?tool=online/,            'a tile links to its tool via ?tool=' );
    like( $out, qr/\?tool=truststore/,        'the Trust Store Viewer tile is present' );
    like( $out, qr/<svg class="tile-ic"/,     'tile carries an inline icon' );
    is( scalar( () = $out =~ /class="tool-tile"/g ), 8,
        'one tile per available tool (decode + csr + online + cms + cisco + truststore + refdata + glossary here)' );
    unlike( $out, qr/tiles-seznote/, 'no key-cache security notice over plain HTTP' );
}

#--- key-cache security notice (HTTPS only) -----------------------------------
{
    is( _conv_ttl_human(), '10 minutes', '_conv_ttl_human renders the 600 s default as "10 minutes"' );
    local $CONV_BUNDLE_TTL = 90;
    is( _conv_ttl_human(), '90 seconds', '_conv_ttl_human falls back to seconds for a non-minute TTL' );
    local $CONV_BUNDLE_TTL = 300;

    local ( $HAVE_OPENSSL, $HAVE_PKCS12, $HAVE_KEYTOOL, $ENABLE_ONLINE_CHECK ) = ( 1, 1, 0, 1 );
    local $HAVE_JSON = 0;
    my $q = MockQ->new({}); $q->{https} = 1;
    my @a = grep { $_->{avail} } _tool_defs($q);
    my $out = '';
    open my $fh, '>', \$out or die;
    my $old = select $fh;
    _render_tiles( $q, \@a );
    select $old; close $fh;
    like( $out, qr/class="tiles-seznote"/,     'key-cache notice shown over HTTPS' );
    like( $out, qr/only as ciphertext/,        'notice states the material is stored only as ciphertext' );
    like( $out, qr/SHA-256 keystream cipher/,  'notice names the cipher' );
    like( $out, qr/128-bit key/,               'notice names the key size' );
    like( $out, qr/5 minutes/,             'notice carries the configured TTL (300 s -> "5 minutes")' );
    like( $out, qr/<svg class="warn-ic"/,  'notice carries the warning-triangle icon' );
}

#--- Reference data: the SSH ratings table and the age of its fetch --------------
{
    require File::Temp;
    my $td = File::Temp::tempdir( CLEANUP => 1 );
    my $iso = sub { my @t = gmtime shift;
                    sprintf '%04d-%02d-%02dT%02d:%02d:%02dZ', $t[5] + 1900, $t[4] + 1, @t[ 3, 2, 1, 0 ] };
    my $mk = sub {
        my ( $name, $hdr, $mtime ) = @_;
        my $f = "$td/$name";
        open my $w, '>', $f or die $!;
        print $w "# decode_cer SSH algorithm rating table\n";
        print $w "# generated: $hdr\n" if defined $hdr;
        print $w "# format: category|algname|tier|since|reason\nenc|aes128-ctr|good||\n";
        close $w;
        utime $mtime, $mtime, $f if $mtime;
        return $f;
    };
    my $row = sub { ( grep { $_->{key} eq 'ssh_audit' } @{ _primed_data_status() } )[0] };
    my $day = 86400;
    my $now = time;

    local $SSH_AUDIT_ENABLE = 1;
    local $SSH_AUDIT_DB     = $mk->( 'fresh.txt', $iso->( $now - 10 * $day - 60 ), $now );
    my $r = $row->();
    ok( $r, 'the reference-data status has an SSH ratings row' );
    is( $r->{label}, 'SSH algorithm ratings', 'row label' );
    is( $r->{status},   'ok', 'a table fetched 10 days ago is current' );
    is( $r->{age_days}, 10,   'the age is the "# generated:" fetch time, not the file mtime (mtime = now)' );
    is( $r->{alert},    0,    'the row does not feed the tiles warning box (that box names prime_trust.pl)' );

    $SSH_AUDIT_DB = $mk->( 'month.txt', $iso->( $now - 31 * $day - 60 ), $now );
    is( $row->()->{status}, 'ok', 'still current at 31 days (usable for one month)' );
    $SSH_AUDIT_DB = $mk->( 'old.txt', $iso->( $now - 32 * $day - 60 ), $now );
    $r = $row->();
    is( $r->{status},   'stale', 'stale once the fetch is older than 31 days, whatever the mtime says' );
    is( $r->{age_days}, 32,      'stale row reports the fetch age' );

    $SSH_AUDIT_DB = $mk->( 'nohdr.txt', undef, $now - 5 * $day - 60 );
    is( $row->()->{age_days}, 5, 'no "generated" header: falls back to the file mtime' );
    $SSH_AUDIT_DB = $mk->( 'badhdr.txt', 'yesterday', $now - 3 * $day - 60 );
    is( $row->()->{age_days}, 3, 'malformed "generated" header: falls back to the file mtime' );
    $SSH_AUDIT_DB = $mk->( 'future.txt', $iso->( $now + 2 * $day ), $now );
    is( $row->()->{age_days}, 0, 'a fetch time in the future (clock skew) reads as 0 days, not negative' );

    $SSH_AUDIT_DB = "$td/absent.txt";
    $r = $row->();
    is( $r->{status}, 'missing', 'no table: missing' );
    is( scalar @{ _primed_data_alerts() } >= 0 && !grep( { $_->{key} eq 'ssh_audit' } @{ _primed_data_alerts() } ) ? 1 : 0,
        1, 'a missing SSH table is not listed in the tiles warning box' );

    { local $SSH_AUDIT_ENABLE = 0; local $ENABLE_SSH_KEY = 0;
      is( $row->()->{status}, 'off', 'both SSH features off: the row reads "feature off"' ); }
    { local $SSH_AUDIT_ENABLE = 0; local $ENABLE_SSH_KEY = 1;
      is( $row->()->{status}, 'missing', 'SSH Cert-tools alone (ENABLE_SSH_KEY) also needs the table' ); }

    is( _ssh_audit_generated("$td/absent.txt"), undef, '_ssh_audit_generated: undef for a missing file' );
}

# The catalogue order of all seventeen tiles, whatever is available: X.509
# files, other key and token formats, live checks, reference.
{
    my $q = MockQ->new({}); $q->{https} = 1;
    is_deeply( [ map { $_->{id} } _tool_defs($q) ],
               [qw/decode csr pfx jks cms cisco jwk jwt pgp sshkey sshcert online sshaudit truststore cachedca refdata glossary/],
               'tile order: files, other formats (JWK, JWT, OpenPGP, SSH keys and certificates), live checks (TLS, SSH), reference' );
}

# Result and error pages get their "New query" / "Tools" buttons from the shared
# helpers only (_result_header at the top, page_foot or chain_controls at the
# bottom): no page prints a "New query" row of its own, which would duplicate
# the footer row and point at the tile picker instead of the tool.
{
    my $src = main::tool_src();
    my @own = $src =~ /(<p class="action-row"><a class="btn" href="\/cgi-bin\/\}\s*\.\s*esc\(\$ProgName\)\s*\.\s*qq\{">New query)/g;
    is( scalar @own, 0, 'no page prints a stand-alone "New query" button' );
    my @nq = $src =~ />New query<\/a>/g;
    is( scalar @nq, 3, '"New query" comes from three places only: result top nav, page foot, chain controls' );
}

done_testing();
