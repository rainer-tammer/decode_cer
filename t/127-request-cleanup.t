#!/usr/bin/env perl
#
# t/127-request-cleanup.t - the short-lived temp files of a request are removed
# when the request ends, however it ends.
#
# Every routine that hands data to OpenSSL through a file removes that file
# itself. That does not happen when the request is cut short in between (a
# die, the time limit of the web server). So each temp file is also entered
# in a list (@REQ_TMP), and req_tmp_cleanup() removes what is still there: at
# the start of the next request of the same worker and in the END block, which
# under plain CGI runs when the process ends and under mod_perl (Registry)
# after every request.
#
# Download bundles (cvb_*.dat) are not in that list: they have to outlive the
# request and go when their time is up or on "Discard now".
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();
our ( @REQ_TMP, $REQ_TMP_PID, $EXEC_TIMEOUT, $HAVE_OPENSSL, $OPENSSL, $CONV_TMP, $CONV_TMP_RANDOM );
main::load_decls( main::exec_decls(), 'sub req_tmp_cleanup', 'sub openssl_exec', 'sub conv_tmp_dir' );
{ no warnings 'redefine'; sub _openssl_child_env { return {} } }

my $d = File::Temp::tempdir( CLEANUP => 1 );
mkdir "$d/tmp", 0700 or die;
$CONV_TMP = "$d/tmp";
sub put { my ( $f, $t ) = @_; open my $h, '>', $f or die "$f: $!"; print $h $t; close $h; return $f }
sub leftovers { opendir my $dh, "$d/tmp" or return 'unreadable'; my @f = grep { !/^\.\.?$/ } readdir $dh; closedir $dh; return join ' ', sort @f }

#--- 1. the routine itself -----------------------------------------------------------------
{
    my @f = map { put( "$d/tmp/cvx$_.in", "key material\n" ) } 1 .. 3;
    unlink $f[1];                                             # already removed by its own routine
    symlink "$d/elsewhere", "$d/tmp/cvlink" or die $!;        # a dangling link under a tracked name
    mkdir "$d/tmp/cvdir" or die $!;
    put( "$d/tmp/cvb_keep.dat", "bundle\n" );                 # a bundle: never in the list
    @REQ_TMP = ( @f, "$d/tmp/cvlink", "$d/tmp/cvdir", undef, '' );
    $REQ_TMP_PID = $$;
    req_tmp_cleanup();
    is( leftovers(), 'cvb_keep.dat cvdir', 'the listed files and the link are removed; a directory and an unlisted bundle stay' );
    is( scalar @REQ_TMP, 0, 'the list is empty afterwards' );
    is( $REQ_TMP_PID, $$, 'and belongs to this process' );
    is( eval { req_tmp_cleanup(); 1 }, 1, 'a second call with an empty list is harmless' );
    rmdir "$d/tmp/cvdir"; unlink "$d/tmp/cvb_keep.dat";
}
{
    # the list of another process (a forked child inherits its parent's list) is not acted on
    my $f = put( "$d/tmp/cvx9.in", "x\n" );
    @REQ_TMP = ($f);
    $REQ_TMP_PID = $$ + 1;
    req_tmp_cleanup();
    ok( -f $f, 'a list that belongs to another process: nothing is removed' );
    is( scalar @REQ_TMP, 0, 'but the list is taken over empty' );

    @REQ_TMP = ($f);
    $REQ_TMP_PID = $$;
    my $pid = fork();
    die "fork: $!" unless defined $pid;
    if ( !$pid ) { req_tmp_cleanup(); require POSIX; POSIX::_exit(0); }
    waitpid $pid, 0;
    ok( -f $f, 'a forked child that runs the cleanup does not remove its parent\'s files' );
    req_tmp_cleanup();
    ok( !-e $f, 'the parent does' );
}

#--- 1b. two requests in one process, as under mod_perl ------------------------------------------
# ModPerl::Registry runs the whole script again for every request, the lines
# that declare the list included. They must not carry a start value: an
# assignment there would reset the owner of the list just before the cleanup
# at the start of the request looks at it, and the cleanup would remove
# nothing (the state of the first 1.4.11 build).
{
    my ($decl) = $src =~ /^(our \@REQ_TMP;[^\n]*\nour \$REQ_TMP_PID[^\n]*\n)/m;
    ok( defined $decl, 'the two declarations stand together in the script' ) or BAIL_OUT('declarations not found');
    unlike( $decl, qr/=/, 'neither of them assigns a value' );
    my $start_of_request = sub { eval "$decl 1" or die $@; req_tmp_cleanup(); };

    @REQ_TMP = (); $REQ_TMP_PID = undef;                      # a worker that has served nothing yet
    $start_of_request->();
    my $f = put( "$d/tmp/cvcnvLEFT.in", "key material\n" );
    push @REQ_TMP, $f;                                        # request 1 creates a file and ends without removing it
    $start_of_request->();                                    # request 2 of the same worker
    ok( !-e $f, 'the next request of the same worker removes what the one before left' );
    is( scalar @REQ_TMP, 0, 'and starts with an empty list' );

    # an END block that runs although the script body never ran: no list, no owner
    my @w;
    local $SIG{__WARN__} = sub { push @w, shift };
    my $g = put( "$d/tmp/cvcnvOTHER.in", "x\n" );
    @REQ_TMP = ($g); $REQ_TMP_PID = undef;
    req_tmp_cleanup();
    is( scalar @w, 0, 'the cleanup with no owner yet gives no warning (t/113 compiles the script without running it)' ) or diag("@w");
    ok( -f $g, 'and removes nothing, because the list is not known to be this process\'s' );
    unlink $g;
}

#--- 2. a request that is cut short ------------------------------------------------------------
SKIP: {
    skip 'no /bin/sh to stand in for a hanging openssl', 4 unless -x '/bin/sh';
    put( "$d/slow-openssl", "#!/bin/sh\nexec sleep 4\n" );
    chmod 0755, "$d/slow-openssl";
    ( $HAVE_OPENSSL, $OPENSSL, $EXEC_TIMEOUT ) = ( 1, "$d/slow-openssl", 30 );
    @REQ_TMP = (); $REQ_TMP_PID = $$;
    # the web server's own limit strikes while openssl still runs
    my $r = eval {
        local $SIG{ALRM} = sub { die "request cut short\n" };
        alarm 1;
        my @x = openssl_exec( [ 'pkey', '-in', '/dev/stdin' ], "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" );
        alarm 0;
        1;
    };
    alarm 0;
    is( $@, "request cut short\n", 'the run was cut short in the middle' );
    my @left = split ' ', leftovers();
    is( scalar @left, 3, 'its three temp files are still there (one holds the key)' ) or diag("@left");
    is( scalar @REQ_TMP, 3, 'and all three are in the list' );
    req_tmp_cleanup();
    is( leftovers(), '', 'the cleanup removes them' );
}

#--- 3. the wiring ------------------------------------------------------------------------------
{
    my @l = split /\n/, $src;
    my ( $sites, @untracked ) = (0);
    for my $i ( 0 .. $#l )
    {
        next unless $l[$i] =~ /File::Temp::tempfile\(/ && $l[$i] !~ /^\s*#/;
        $sites++;
        my $near = join "\n", @l[ $i .. ( $i + 4 > $#l ? $#l : $i + 4 ) ];
        push @untracked, $i + 1 unless $near =~ /push \@REQ_TMP,/;
    }
    cmp_ok( $sites, '>=', 20, "the tool creates temp files in $sites places" );
    is( "@untracked", '', 'each of them enters its file in the request list' );

    like( $src, qr/^req_tmp_cleanup\(\);\nconv_tmp_reap\(\);$/m, 'a request starts with the cleanup (what a killed request of this worker left)' );
    like( $src, qr/^END \{ req_tmp_cleanup\(\); \}$/m, 'and the END block runs it when the request is over' );
    my ($sub) = $src =~ /(sub req_tmp_cleanup\b.*?\n\}\n)/s;
    like( $sub, qr/if \( defined \$REQ_TMP_PID && \$REQ_TMP_PID == \$\$ \)/, 'only the process the list belongs to removes anything' );
    unlike( $sub, qr/\b(?:opendir|glob|readdir|rmdir)\b/, 'the cleanup reads no directory: it removes listed paths only' );
    # a bundle must outlive the request
    my ($store) = $src =~ /(sub conv_bundle_store\b.*?\n\}\n)/s;
    unlike( $store, qr/REQ_TMP/, 'a download bundle is not entered in the list' );
}

done_testing;
