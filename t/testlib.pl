#
# t/testlib.pl - shared helper for the unit tests.
#
# decode_cer.mpl is a CGI / mod_perl script: it runs its request dispatch at
# the top level and cannot simply be require()d without a CGI environment, and
# its main block must NOT be wrapped in a named sub (that would reintroduce the
# "variable will not stay shared" closures mod_perl forbids).  So, to unit-test
# individual helper functions, we read the source and eval the specific pure
# declarations we need into a private package.  This keeps the tests honest
# (they run the real code from decode_cer.mpl, not a copy) without executing
# the request dispatch.

use strict;
use warnings;
use FindBin ();

our $TOOL_SRC;

# --- "Use of uninitialized value" makes the test file fail ---------------------
# That warning means that the tool, or the test, read a variable that was never
# set. The test that raised it can pass all the same, and then the line scrolls
# by unseen. So every test that loads this file fails when such a warning is
# raised:
#   - by the test or by code of the tool that the test loaded (load_decls), or
#   - by the tool itself when the test ran it as a CGI program (cgi_run).
# The warning is printed as usual. When the test is over, one failing test
# ("no 'uninitialized value' warning ...") lists what was seen. A warning that
# comes after done_testing (an END block) fails the file in the same way.
# A test that expects warnings catches them with "local $SIG{__WARN__}" and is
# not affected. A test that installs a handler of its own for the whole file
# hands what it does not want to pass_warning(), so that the check still sees
# it.
our @UNINIT_SEEN;            # such warnings that are not reported yet
our $UNINIT_LATE = 0;        # the test has ended (done_testing or END): report at once from now on

sub pass_warning
{
    my $m = shift;
    push @UNINIT_SEEN, $m if defined $m && !ref $m && $m =~ /Use of uninitialized value/;
    print STDERR $m if defined $m;
    uninit_report() if $UNINIT_LATE;
    return;
}

# One failing test that names the warnings seen since the last report.
# Returns the number reported.
sub uninit_report
{
    return 0 unless @UNINIT_SEEN && $INC{'Test/Builder.pm'};
    my @w = splice @UNINIT_SEEN;
    my ( %n, @order );
    for my $w (@w) { ( my $k = $w ) =~ s/\s+\z//; push @order, $k unless $n{$k}++; }
    my $tb = Test::Builder->new;
    $tb->ok( 0, $UNINIT_LATE ? q{no "uninitialized value" warning after the test ended}
                             : q{no "uninitialized value" warning while the test ran} );
    $tb->diag( scalar(@w) . ' such warning(s), each fails this test file:' );
    $tb->diag( '  ' . ( $n{$_} > 1 ? "$n{$_} x " : '' ) . $_ ) for @order[ 0 .. ( $#order > 9 ? 9 : $#order ) ];
    $tb->diag( '  ... and ' . ( @order - 10 ) . ' more' ) if @order > 10;
    return scalar @w;
}

$SIG{__WARN__} = \&pass_warning;
if ( $INC{'Test/Builder.pm'} && Test::Builder->can('done_testing') )
{
    # report before the plan is written, so the failure is an ordinary test
    no warnings 'redefine';
    my $orig = \&Test::Builder::done_testing;
    *Test::Builder::done_testing = sub { uninit_report(); $UNINIT_LATE = 1; goto &$orig; };
}
# A test with a fixed plan is reported here. Whatever comes later (an END block
# of the test itself runs after this one) is reported the moment it is raised;
# either way the report is one test more than planned, and the file fails.
END { uninit_report(); $UNINIT_LATE = 1; }

sub tool_src
{
    return $TOOL_SRC if defined $TOOL_SRC;
    my $path = "$FindBin::Bin/../decode_cer.mpl";
    open my $fh, '<', $path or die "testlib: cannot open $path: $!";
    local $/;
    $TOOL_SRC = <$fh>;
    close $fh;
    return $TOOL_SRC;
}

# Return the source text of one top-level declaration from decode_cer.mpl.
#   grab('sub foo')   -> the whole "sub foo { ... }" (closing brace in col 1)
#   grab('%BAR')      -> "our %BAR = ( ... );" or a one-line "our %BAR = ...;"
#   grab('@BAZ')      -> "our @BAZ = ( ... );"
sub grab
{
    my $name = shift;
    my $src  = tool_src();
    if ( $name =~ /^sub\s+(\S+)$/ )
    {
        my $s = $1;
        # One-line sub: "sub NAME ... { ... }" whole on a single line. Its closing
        # brace is mid-line (not in column 0), so the multi-line pattern below would
        # skip past it and swallow the *next* sub - a redefine when both are loaded.
        return "$1\n" if $src =~ /^(sub \Q$s\E\b[^\n]*\})[ \t]*$/m;
        # Multi-line sub: body closes with a brace in column 0.
        $src =~ /^sub \Q$s\E\b.*?^\}/sm
            or die "testlib: sub $s not found in decode_cer.mpl";
        return "$&\n";
    }
    if ( $name =~ /^%(\S+)$/ )
    {
        my $h = $1;
        # A one-line "our %H = ( ... );" first: the multi-line pattern would run on
        # to the next ");" in column 0 and swallow the declarations after it.
        return "$&\n" if $src =~ /^our %\Q$h\E\s*=\s*\([^\n]*\);[ \t]*(?:#[^\n]*)?$/m;
        return "$&\n" if $src =~ /^our %\Q$h\E\s*=\s*\(.*?^\);/sm;   # multi-line
        return "$&\n" if $src =~ /^our %\Q$h\E\s*=.*?;$/m;           # one-liner
        die "testlib: hash %$h not found in decode_cer.mpl";
    }
    if ( $name =~ /^\$(\S+)$/ )
    {
        my $v = $1;
        # scalar: a one-line "our $NAME = ...;" (limits, compiled patterns)
        return "$&\n" if $src =~ /^our \$\Q$v\E\s*=.*?;[^\n]*$/m;
        die "testlib: scalar \$$v not found in decode_cer.mpl";
    }
    if ( $name =~ /^\@(\S+)$/ )
    {
        my $a = $1;
        return "$&\n" if $src =~ /^our \@\Q$a\E\s*=.*?\);[ \t]*$/sm;
        die "testlib: array \@$a not found in decode_cer.mpl";
    }
    die "testlib: don't know how to grab '$name'";
}

# Resolve the openssl binary for tests that shell out to it. Honours an explicit
# override first, so the suite can be pointed at a specific build (e.g. the AIX
# /usr/local/openssl 3.5.x rather than a system openssl):
#     make test DECODE_CER_OPENSSL=/usr/local/openssl/bin/openssl
#     DECODE_CER_OPENSSL=/usr/local/openssl/bin/openssl prove -I. t/
# Order: $DECODE_CER_OPENSSL, $OPENSSL, the private 3.x build, common locations,
# then $PATH. /usr/local/openssl/bin/openssl (the recommended AIX 3.x install
# location) is tried BEFORE /usr/bin/openssl so platforms whose system openssl is
# old (AIX 7.2 ships 1.0.2, which lacks -addext) auto-pick the modern build and
# the fixture-generating tests run without needing DECODE_CER_OPENSSL forced.
# Returns '' when none is usable so callers can `plan skip_all`.
sub find_openssl
{
    for my $c ( $ENV{DECODE_CER_OPENSSL}, $ENV{OPENSSL},
                '/usr/local/openssl/bin/openssl', '/usr/bin/openssl',
                '/opt/freeware/bin/openssl', '/usr/local/bin/openssl' )
    {
        return $c if defined $c && length $c && -x $c;
    }
    my $w = `which openssl 2>/dev/null`;
    return $1 if defined $w && $w =~ /(\S+)/ && -x $1;
    return '';
}

# A trust store is used only when the web server user (here: the user running
# the tests) cannot write it. seal_trust() makes test stores look like a real
# installation: each file given, and every file in each directory given, becomes
# read-only (0444) and each directory 0555. unseal_trust() opens a directory
# again so a test can add or change a file. File::Temp removes sealed
# directories at exit without help.
sub seal_trust
{
    for my $p (@_)
    {
        next unless defined $p && length $p;
        if ( -d $p )
        {
            if ( opendir my $dh, $p )
            {
                chmod 0444, grep { -f $_ } map { "$p/$_" } readdir $dh;
                closedir $dh;
            }
            chmod 0555, $p;
        }
        elsif ( -e $p ) { chmod 0444, $p; }
    }
    return 1;
}
sub unseal_trust { chmod 0755, grep { defined && -d $_ } @_; return 1 }

# Run the tool as a plain CGI program and return what it prints: the body, or
# ( body, header block ) in list context.
#   cgi_run( 'POST', [ [ name => value ], ... ], cfg => $cfg_file, dir => $scratch_dir )
# A POST sends the fields as a form body, any other method puts them into the
# query string. A field with a third element, [ name, content, file name ], is
# a file upload; the POST is then sent as multipart/form-data. Options:
# https => 'off', origin => '...' (default: the tool's own origin, so that a
# POST counts as coming from its own page). What the run writes to the error
# log is left in "$dir/cgi-req.err".
sub cgi_run
{
    my ( $method, $fields, %o ) = @_;
    my $script = "$FindBin::Bin/../decode_cer.mpl";
    my $enc    = sub { ( my $v = shift ) =~ s/([^A-Za-z0-9_.~-])/sprintf('%%%02X',ord $1)/ge; $v };
    my $pairs  = join '&', map { $enc->( $_->[0] ) . '=' . $enc->( defined $_->[1] ? $_->[1] : '' ) } @{ $fields || [] };
    my ( $qs, $body ) = $method eq 'POST' ? ( '', $pairs ) : ( $pairs, '' );
    my $ctype = 'application/x-www-form-urlencoded';
    if ( $method eq 'POST' && grep { defined $_->[2] } @{ $fields || [] } )
    {
        my $B = 'tlBoundary7f3a9c';
        $body = join '', map {
            "--$B\r\nContent-Disposition: form-data; name=\"$_->[0]\""
          . ( defined $_->[2] ? "; filename=\"$_->[2]\"\r\nContent-Type: application/octet-stream" : '' )
          . "\r\n\r\n" . ( defined $_->[1] ? $_->[1] : '' ) . "\r\n" } @$fields;
        $body .= "--$B--\r\n";
        $ctype = "multipart/form-data; boundary=$B";
    }
    my $bf = "$o{dir}/cgi-req.body";
    open my $b, '>:raw', $bf or die "testlib: $bf: $!";
    print $b $body;
    close $b;
    local %ENV = ( %ENV,
        GATEWAY_INTERFACE => 'CGI/1.1', SERVER_NAME => 'certtool.acme.com', HTTP_HOST => 'certtool.acme.com',
        SERVER_PORT => 443, SCRIPT_NAME => '/cgi-bin/decode_cer.mpl',
        HTTP_ORIGIN => ( defined $o{origin} ? $o{origin} : 'https://certtool.acme.com' ),
        HTTPS => ( defined $o{https} ? $o{https} : 'on' ), DECODE_CER_CFG => $o{cfg},
        QUERY_STRING => $qs, REQUEST_METHOD => $method,
        CONTENT_TYPE => $ctype, CONTENT_LENGTH => length $body );
    delete $ENV{DECODE_CER_BASE_CFG};
    delete @ENV{qw(CONTENT_TYPE CONTENT_LENGTH)} unless $method eq 'POST';
    my $inc = join ' ', map { '-I' . quotemeta($_) } @INC;
    my $out = `$^X $inc \Q$script\E < \Q$bf\E 2>\Q$o{dir}\E/cgi-req.err`;
    check_tool_stderr("$o{dir}/cgi-req.err");
    my ( $head, $rest ) = split /\r?\n\r?\n/, ( defined $out ? $out : '' ), 2;
    $_ = defined $_ ? $_ : '' for $head, $rest;
    return wantarray ? ( $rest, $head ) : $rest;
}

# What the tool wrote to its error log when a test ran it as a program: every
# "uninitialized value" line in $file counts like such a warning in the test
# itself (see the top of this file). Returns the number of such lines.
sub check_tool_stderr
{
    my ($file) = @_;
    my $n = 0;
    if ( defined $file && open my $e, '<', $file )
    {
        while ( my $ln = <$e> )
        {
            next unless $ln =~ /Use of uninitialized value/;
            push @UNINIT_SEEN, "(the tool, run by this test) $ln";
            $n++;
        }
        close $e;
    }
    uninit_report() if $UNINIT_LATE;
    return $n;
}

# Run a helper program like system() in list form (no shell) and keep what it
# writes to the error output off the screen. openssl prints its progress there
# (the dots of a key generation, "writing RSA key", "Certificate request
# self-signature ok"), which only clutters a test run. Returns what system()
# returns and leaves $? as system() set it. When the program fails, its error
# output is printed after all, so a failure still shows its reason.
# Not for the tool: its error output is part of what the tests check (cgi_run,
# tool_out), and quiet_run refuses to run it.
sub quiet_run
{
    my @cmd = @_;
    die "quiet_run: not for the tool, its error output is checked (use tool_out or cgi_run)\n"
        if grep { defined $_ && /decode_cer\.mpl|prime_trust\.pl/ } @cmd;
    require File::Temp;
    my $keep = File::Temp->new( UNLINK => 1 );          # removed when it goes out of scope
    my $file = $keep->filename;
    my $saved;
    unless ( open( $saved, '>&', \*STDERR ) && open( STDERR, '>', $file ) )
    {
        open( STDERR, '>&', $saved ) if $saved;         # no redirection here: run it as it is
        return system(@cmd);
    }
    my $rc     = system(@cmd);
    my $status = $?;
    open( STDERR, '>&', $saved ) or die "quiet_run: cannot restore the error output: $!\n";
    close $saved;
    if ( $rc != 0 && open( my $h, '<', $file ) )
    {
        local $/;
        my $said = <$h>;
        close $h;
        print STDERR $said if defined $said && length $said;
    }
    $? = $status;
    return $rc;
}

# Run the tool and return what it prints, like backticks. $cmd is the command
# line without a redirection of the error output; that goes to "$dir/tool.err"
# and is checked with check_tool_stderr. For tests with a runner of their own:
#   my $page = main::tool_out( qq{$^X $inc \Q$script\E < \Q$dir\E/req.body}, $dir );
sub tool_out
{
    my ( $cmd, $dir ) = @_;
    my $out = `$cmd 2>\Q$dir\E/tool.err`;
    check_tool_stderr("$dir/tool.err");
    return $out;
}

# Eval a list of declarations (by name) into the caller's package.
# The standard-length-limit constants and the two validators built on them.
# Any test that loads a sub which enforces a limit (host names, mail addresses,
# SSH names, ...) loads these first:  main::load_decls( main::limit_decls() );
sub limit_decls
{
    return ( map( { "\$$_" } qw(
                 DNS_MAX_NAME DNS_MAX_LABEL X520_MAX_CN MAIL_MAX_LOCAL MAIL_MAX_ADDR
                 X509_MAX_SERIAL SSH_MAX_IDENT SSH_MAX_PACKET SSH_MAX_ALG_NAME
                 SSH_MAX_LIST_SHOWN HOSTLIST_MAX_BYTES HOSTLIST_MAX_NAMES ) ),
             'sub _dns_name_problem', 'sub _mail_addr_len_ok' );
}

# The drawing part of the PDF reports: everything report_pdf, pgp_report_pdf and
# ssh_report_pdf need besides their own data:
#   main::load_decls( main::pdf_decls() );
sub pdf_decls
{
    return map { "sub $_" } qw( _pdf_kit _pdf_chars _pdf_text _pdf_state _html_plain _pdf_gov _gov_where _gov_words _gov_matrix _norm_hash );
}

# What the routines that start OpenSSL need since they have a time
# limit (openssl_exec, openssl_capture):
#   main::load_decls( main::exec_decls() );
sub exec_decls
{
    return ( '$EXEC_TIMEOUT', '$HAVE_HIRES', 'sub _now', 'sub _exec_limit', 'sub _exec_timed_out' );
}

# What the routines that open a password-protected key need since the cost of
# the key derivation is checked first (load_pk, decode_key, decode_pfx,
# pfx_components, _ssh_load_any, _ssh_parse_ppk, _jks_cunprotect):
#   main::load_decls( main::kdf_decls() );
sub kdf_decls
{
    return ( map( { "\$$_" } qw(
                 KDF_MAX_ITER KDF_MAX_SCRYPT_N KDF_MAX_SCRYPT_R KDF_MAX_SCRYPT_P KDF_MAX_BCRYPT JKS_MAX_ITER
                 PPK_MAX_MEM PPK_MAX_PASSES PPK_MAX_PAR PPK_MAX_WORK ) ),
             '%KDF_OID', 'sub _ber_hdr', 'sub _ber_end', 'sub _ber_uint', 'sub _kdf_costs',
             'sub _p12_mac_iterations', 'sub _kdf_cost_problem', 'sub _ppk_cost_problem',
             'sub _num_grp', 'sub _kdf_refusal_reason', 'sub _kdf_refusal_parts', 'sub _kdf_refusal_text' );
}

# The keystore codec (JKS / JCEKS) with its constants: everything _jks_parse,
# _jks_build, jks_list and jks_extract_key need. Load after kdf_decls().
sub jks_decls
{
    return ( '$JKS_OID_JKS', '$JKS_OID_JCEKS', '$JKS_OID_RSA', '$JKS_OID_EC', '$JKS_OID_DSA', '$JKS_MAC_SALT',
             '$JKS_LIST_BUDGET',
             'sub _jks_dlen', 'sub _jks_der', 'sub _jks_dseq', 'sub _jks_doct', 'sub _jks_dint', 'sub _jks_dtlv', 'sub _jks_oid',
             'sub _jks_pw_units', 'sub _jks_pw16', 'sub _jks_pw7', 'sub _jks_have',
             'sub _jks_jprotect', 'sub _jks_junprotect', 'sub _jks_kdf', 'sub _jks_cprotect', 'sub _jks_c_params',
             'sub _jks_cunprotect', 'sub _jks_epki', 'sub _jks_pkcs8', 'sub _jks_skip_sealed',
             'sub _jks_scan', 'sub _jks_mac_ok', 'sub _jks_key_cost', 'sub _jks_open_key', 'sub _jks_parse', 'sub _jks_build',
             'sub _jks_pem', 'sub _jks_pem_cert', 'sub _jks_pem_key', 'sub jks_list', 'sub jks_extract_key' );
}

# The declarations behind the quantum-safe algorithms: their table, its look-ups and
# the reader of their private keys. grab() reads no table that a function fills, so a
# test that needs the names fills it: our %PQ_ALG = main::_pq_table();
sub pq_decls
{
    return ( 'sub _pq_table', 'sub _pq_alg', 'sub _pq_oid', 'sub _pq_size_text', 'sub _pq_spki',
             'sub _pkcs8_pq_alg', 'sub _pq_key_load', 'sub _der_items' );
}

# The helpers that turn a name of a certificate into text for the page. Many
# decoders call them (_dn_string, the general names, the user notice), so
# load_decls() adds them to a batch that uses them.
sub name_decls
{
    return ( 'sub _name_visible', 'sub _name_chars', 'sub _name_text' );
}

sub load_decls
{
    my @names = @_;
    my $pkg   = caller;
    # Extracted subs reference the tool's package globals ($CONV_TMP, %SIGALG,
    # ...) without their original 'our' declarations, so relax strict 'vars'
    # for the eval'd code; the globals resolve against $pkg.
    # Re-pulling a declaration that an earlier load_decls()/limit_decls() batch
    # already defined is intentional and harmless (the body is identical source),
    # so silence the "Subroutine redefined" warning that overlap would otherwise
    # print during `make test`.
    my $code  = "package $pkg;\nno strict 'vars';\nno warnings 'redefine';\n"
              . join( '', map { grab($_) } @names );
    if ( $code =~ /\b_name_(?:text|chars|visible)\s*\(/ )
    {
        for my $n ( name_decls() )
        {
            my ($s) = $n =~ /^sub (\S+)/;
            $code .= grab($n) unless $code =~ /^sub \Q$s\E\b/m || $pkg->can($s);
        }
    }
    local $@;
    eval $code;                      ## no critic
    die "testlib: failed to load [@names]: $@" if $@;
    return 1;
}

1;
