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

# Same idea for keytool (the JKS import test). Override with
# DECODE_CER_KEYTOOL=/path or $KEYTOOL.
sub find_keytool
{
    for my $c ( $ENV{DECODE_CER_KEYTOOL}, $ENV{KEYTOOL}, '/usr/bin/keytool' )
    {
        return $c if defined $c && length $c && -x $c;
    }
    my $w = `which keytool 2>/dev/null`;
    return $1 if defined $w && $w =~ /(\S+)/ && -x $1;
    return '';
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
    local $@;
    eval $code;                      ## no critic
    die "testlib: failed to load [@names]: $@" if $@;
    return 1;
}

1;
