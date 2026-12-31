#!/usr/bin/env perl
#
# t/135-warning-guard.t - a "Use of uninitialized value" warning makes a test
# file fail.
#
# Such a warning means that the tool, or a test, read a variable that was never
# set. The test that raises it can pass all the same; twice a warning of this
# kind reached a delivered package that way. t/testlib.pl therefore turns it
# into a failure, for every test file (all of them load testlib.pl):
#
#   - raised by the test or by tool code loaded into it: one failing test at
#     the end names the warning;
#   - raised after done_testing (an END block), or in a test with a fixed
#     plan: the same test, now one more than planned;
#   - raised by the tool when a test runs it as a CGI program (cgi_run): read
#     from the error output of that run.
#
# Other warnings stay what they were, and a test that catches warnings itself
# (local $SIG{__WARN__}) is left alone.
#
# The cases below are small test scripts of their own, run in a scratch tree
# with a copy of testlib.pl; what counts is whether each of them fails.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use File::Copy ();
require "$FindBin::Bin/testlib.pl";

my $d = File::Temp::tempdir( CLEANUP => 1 );
mkdir "$d/t" or die $!;
File::Copy::copy( "$FindBin::Bin/testlib.pl", "$d/t/testlib.pl" ) or die "copy testlib.pl: $!";
# a stand-in for the tool, for the cgi_run cases: prints a page; with QUERY_STRING "warn=1" it also
# reads a variable that was never set
{
    open my $f, '>', "$d/decode_cer.mpl" or die $!;
    print $f "#!/usr/bin/perl\nuse strict; use warnings;\nmy \$never;\n"
           . "my \$x = ( \$ENV{QUERY_STRING} // '' ) =~ /warn=1/ ? \$never + 1 : 1;\n"
           . "warn \"decode_cer: an ordinary line for the error log\\n\";\n"
           . "print \"Content-Type: text/html\\r\\n\\r\\n<html>ok</html>\\n\";\n";
    close $f;
}
my $HEAD = "use strict; use warnings;\nuse Test::More;\nuse FindBin ();\nrequire \"\$FindBin::Bin/testlib.pl\";\n";
my $n    = 0;
# run one script; returns ( exit status, everything it printed )
sub child
{
    my ($body) = @_;
    my $f = sprintf '%s/t/case%02d.t', $d, ++$n;
    open my $h, '>', $f or die $!;
    print $h $body;
    close $h;
    my $out = `$^X \Q$f\E 2>&1`;
    return ( $? >> 8, defined $out ? $out : '' );
}
my $U = q{my $never; my $s = "value: " . $never;};          # raises the warning

#--- 1. the cases that must fail ----------------------------------------------------------------
{
    my ( $rc, $out ) = child( $HEAD . "ok( 1, 'first' );\n$U\nok( 1, 'second' );\ndone_testing;\n" );
    isnt( $rc, 0, 'a warning in the middle of a test: the script fails' );
    like( $out, qr/^not ok 3 - no "uninitialized value" warning while the test ran$/m, '... with one failing test at the end' );
    like( $out, qr/^1\.\.3$/m, '... which is part of the plan (3 tests)' );
    like( $out, qr/^# 1 such warning\(s\), each fails this test file:\n#   Use of uninitialized value \$never in concatenation/m, '... that names the warning' );
    like( $out, qr/^Use of uninitialized value \$never in concatenation/m, '... and the warning itself is still printed' );
}
{
    my ( $rc, $out ) = child( $HEAD . "for ( 1 .. 3 ) { $U }\nok( 1, 'only' );\ndone_testing;\n" );
    like( $out, qr/^# 3 such warning\(s\).*\n#   3 x Use of uninitialized value/m, 'the same warning three times is counted, and listed once' );
    isnt( $rc, 0, '... and fails the script' );
}
{
    my ( $rc, $out ) = child( $HEAD . "ok( 1, 'only' );\ndone_testing;\nEND { $U }\n" );
    isnt( $rc, 0, 'a warning after done_testing (an END block): the script fails' );
    like( $out, qr/^not ok 2 - no "uninitialized value" warning after the test ended$/m, '... with a test more than planned' );
}
{
    # the same when the END block belongs to code that was compiled later (the case of t/113)
    my ( $rc, $out ) = child( $HEAD . "eval q{END { $U }}; die \$\@ if \$\@;\nok( 1, 'only' );\ndone_testing;\n" );
    isnt( $rc, 0, 'a warning in an END block of code compiled during the test: fails' );
    like( $out, qr/^not ok 2 - no "uninitialized value" warning after the test ended$/m, '... in the same way' );
}
{
    ( my $fixed = $HEAD ) =~ s/use Test::More;/use Test::More tests => 1;/;
    my ( $rc, $out ) = child( $fixed . "$U\nok( 1, 'only' );\n" );
    isnt( $rc, 0, 'a test with a fixed plan: fails as well' );
    like( $out, qr/^not ok 2 - no "uninitialized value" warning/m, '... again with a test more than planned' );
}
{
    my ( $rc, $out ) = child( $HEAD . "\$SIG{__WARN__} = sub { my \$m = shift; return if \$m =~ /^expected/; main::pass_warning(\$m); };\n"
                            . "warn \"expected: this one is dropped\\n\";\n$U\nok( 1, 'only' );\ndone_testing;\n" );
    isnt( $rc, 0, 'a test with a handler of its own that hands the rest to pass_warning: fails' );
    unlike( $out, qr/expected: this one is dropped/, '... and its own filter still works' );
}
{
    my $run = "my \$p = main::cgi_run( 'GET', [ [ warn => 1 ] ], cfg => '$d/none.cfg', dir => '$d' );\nlike( \$p, qr/ok/, 'the page came' );\ndone_testing;\n";
    my ( $rc, $out ) = child( $HEAD . $run );
    isnt( $rc, 0, 'the tool raises the warning in a run started by cgi_run: the test fails' );
    like( $out, qr/^ok 1 - the page came$/m, '... although the page came' );
    like( $out, qr/^#   \(the tool, run by this test\) Use of uninitialized value \$never in addition/m, '... and the report says that it was the tool' );
}
{
    # a test with a runner of its own uses tool_out(), or keeps the error output and has it checked
    my $run = "local \$ENV{QUERY_STRING} = 'warn=1';\nmy \$p = main::tool_out( qq{\$^X \\Q$d\\E/decode_cer.mpl}, '$d' );\n"
            . "like( \$p, qr/ok/, 'the page came' );\ndone_testing;\n";
    my ( $rc, $out ) = child( $HEAD . $run );
    isnt( $rc, 0, 'the same through tool_out(): fails' );
    like( $out, qr/^#   \(the tool, run by this test\) Use of uninitialized value/m, '... with the same report' );
    $run = "local \$ENV{QUERY_STRING} = 'warn=1';\nmy \$p = `\$^X \\Q$d\\E/decode_cer.mpl 2>\\Q$d\\E/own.err`;\n"
         . "is( main::check_tool_stderr('$d/own.err'), 1, 'one line found' );\ndone_testing;\n";
    ( $rc, $out ) = child( $HEAD . $run );
    isnt( $rc, 0, 'and through check_tool_stderr() on a file the test wrote itself' );
}

#--- 2. the cases that must pass ------------------------------------------------------------------
{
    my ( $rc, $out ) = child( $HEAD . "ok( 1, 'only' );\ndone_testing;\n" );
    is( $rc, 0, 'no warning: the script passes' );
    like( $out, qr/\Aok 1 - only\n1\.\.1\n\z/, '... and nothing is added to its output' );
}
{
    my ( $rc, $out ) = child( $HEAD . "my \@w;\n{ local \$SIG{__WARN__} = sub { push \@w, shift }; $U }\nis( scalar \@w, 1, 'caught' );\ndone_testing;\n" );
    is( $rc, 0, 'a warning the test catches itself (local $SIG{__WARN__}): passes' );
}
{
    my ( $rc, $out ) = child( $HEAD . "my \$n = 'abc' + 1;\nwarn \"something else\\n\";\nok( 1, 'only' );\ndone_testing;\n" );
    is( $rc, 0, 'other warnings ("isn\'t numeric", a warn of the test) do not fail the script' );
    like( $out, qr/isn't numeric.*something else/s, '... and are printed as before' );
}
{
    my $run = "my \$p = main::cgi_run( 'GET', [], cfg => '$d/none.cfg', dir => '$d' );\nlike( \$p, qr/ok/, 'the page came' );\ndone_testing;\n";
    my ( $rc, $out ) = child( $HEAD . $run );
    is( $rc, 0, 'a run of the tool that writes an ordinary line to its error log: passes' );
}
{
    my ( $rc, $out ) = child( $HEAD . "plan skip_all => 'nothing to do here';\n" );
    is( $rc, 0, 'a skipped test stays skipped' );
}

#--- 3. every test file is covered -----------------------------------------------------------------
{
    opendir my $h, $FindBin::Bin or die $!;
    my @t = sort grep { /\.t\z/ } readdir $h;
    closedir $h;
    cmp_ok( scalar @t, '>', 100, 'looked at ' . scalar(@t) . ' test files' );
    my @without;
    for my $t (@t)
    {
        open my $f, '<', "$FindBin::Bin/$t" or die "$t: $!";
        my $src = do { local $/; <$f> };
        close $f;
        push @without, $t unless $src =~ /^\s*require\s+["'][^"'\n]*testlib\.pl["']\s*;/m;
    }
    is( "@without", '', 'every test file loads t/testlib.pl, and with it this check' );
    # a handler for the whole file must hand on what it does not want
    my @blind;
    for my $t (@t)
    {
        open my $f, '<', "$FindBin::Bin/$t" or die "$t: $!";
        my $src = do { local $/; <$f> };
        close $f;
        next if $t eq '135-warning-guard.t';
        push @blind, $t if $src =~ /^\$SIG\{__WARN__\}\s*=/m && $src !~ /pass_warning/;
    }
    is( "@blind", '', 'a test that sets $SIG{__WARN__} for the whole file passes other warnings to pass_warning()' );
    # the tool's own error output is looked at, not thrown away
    my @deaf;
    for my $t (@t)
    {
        open my $f, '<', "$FindBin::Bin/$t" or die "$t: $!";
        my $src = do { local $/; <$f> };
        close $f;
        push @deaf, $t if $src =~ /\\Q\$script\\E[^`\n]*2>\s*\/dev\/null/;
    }
    is( "@deaf", '', 'no test runs the tool with its error output sent to /dev/null' );
}

#--- quiet_run: the progress output of a helper program stays off the screen ------------------
# openssl writes dots and "... ok" lines to the error output while it makes the
# material for a test. quiet_run keeps them back unless the program fails.
{
    my $seen = sub {                         # what reaches the error output while $code runs
        my $code = shift;
        open my $saved, '>&', \*STDERR or die $!;
        open STDERR, '>', "$d/stderr.txt" or die $!;
        my @r = $code->();
        open STDERR, '>&', $saved or die $!;
        close $saved;
        open my $h, '<', "$d/stderr.txt" or die $!;
        my $t = do { local $/; <$h> };
        close $h;
        return ( ( defined $t ? $t : '' ), @r );
    };
    my ( $out, $rc, $status ) = $seen->( sub { my $r = main::quiet_run( $^X, '-e', 'print STDERR "....+...+ noise\n"; exit 0' ); return ( $r, $? ) } );
    is( $rc, 0,     'quiet_run: a program that succeeds returns 0, as system() does' );
    is( $status, 0, '... and $? is 0' );
    is( $out, '',   '... and nothing of its error output is shown' );
    ( $out, $rc, $status ) = $seen->( sub { my $r = main::quiet_run( $^X, '-e', 'print STDERR "the reason\n"; exit 3' ); return ( $r, $? ) } );
    isnt( $rc, 0,        'quiet_run: a program that fails returns what system() returns' );
    is( $status >> 8, 3, '... $? holds its exit status' );
    is( $out, "the reason\n", '... and its error output is shown after all' );
    ( $out, $rc ) = $seen->( sub { my $r = main::quiet_run( "$d/no-such-program", 'x' ); return ($r) } );
    isnt( $rc, 0, 'quiet_run: a program that does not exist: not 0' );
    # afterwards the error output is that of the test again
    ( $out ) = $seen->( sub { print STDERR "after quiet_run\n"; return () } );
    is( $out, "after quiet_run\n", 'quiet_run hands the error output back' );
    ok( !eval { main::quiet_run( $^X, "$d/decode_cer.mpl" ); 1 }, 'quiet_run refuses to run the tool: its error output is checked' );
    like( $@, qr/not for the tool/, '... and says why' );
}

done_testing;
