#!/usr/bin/perl
#------------------------------------------------------------------------------#
# Author : Rainer Tammer                                                       #
# e-mail : tammer@tammer.net                                                   #
# File   : gen_reference_keystore.pl                                           #
# Purpose: - build the reference keystores of the test suite with Java keytool #
#          - write them as one fixture set (text) under t/data/jks             #
#          - needs Java; the tool and its tests need none                      #
# See CHANGELOG.md for the release history.                                    #
#                                                                              #
# Copyright (C) 2026 by Rainer Tammer.                                         #
#                                                                              #
# This program is free software: you can redistribute it and/or modify it      #
# under the terms of the GNU General Public License as published by the Free   #
# Software Foundation, either version 3 of the License, or (at your option)    #
# any later version.                                                           #
#                                                                              #
# This program is distributed in the hope that it will be useful, but WITHOUT  #
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or        #
# FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for    #
# more details.                                                                #
#                                                                              #
# You should have received a copy of the GNU General Public License along with #
# this program.  If not, see <https://www.gnu.org/licenses/>.                  #
#------------------------------------------------------------------------------#

# gen_reference_keystore.pl - build the reference keystores for the tests.
#
# decode_cer reads and writes Java keystores (JKS / JCEKS) itself and starts no
# Java. Its tests start none either: they compare the tool's reader and writer
# with keystores that Java's own keytool wrote, kept as data in
# t/data/jks/<set>.fix. This script is what writes such a set. It is the only
# part of the package that needs Java, and it is run by hand, on a host that
# has a JDK or JRE, when a set is to be made or renewed:
#
#     perl tools/gen_reference_keystore.pl --run
#     perl tools/gen_reference_keystore.pl --run --keytool /usr/java8_64/jre/bin/keytool
#     perl tools/gen_reference_keystore.pl --run --set ibm8
#
# One set per Java: the default name is taken from the Java that runs
# (openjdk21, ibm8, ...), so a set written on AIX with IBM's Java stands next
# to one written with OpenJDK and the tests check the reader against both.
# A new file has to be added to MANIFEST.
#
# Options:
#     --run             build the set (without it the script only prints this help)
#     --keytool PATH    the keytool to use (default: $KEYTOOL, then $PATH, then
#                       the usual JDK locations on Linux and AIX)
#     --set NAME        name of the set (letters, digits, . _ -)
#     --dir DIR         where to write (default: ../t/data/jks next to this script)
#     --help            this text
#
# What a set holds (store password "storepw" unless noted; these are test
# values, the keys are made for the purpose and used nowhere):
#     kt_rsa.jks  kt_rsa.jceks   mykey: RSA 2048, key password keypw1
#     kt_ec.jks   kt_ec.jceks    mykey: EC P-256, key password keypw1
#     kt_dsa.jks  kt_dsa.jceks   mykey: DSA 2048, key password keypw1
#     kt_two.jks                 serverkey (EC, keypw1), otherkey (EC, keypw2),
#                                trustca (a trusted certificate)
#     kt_sec.jceks               aeskey (AES-256, keypw1), mackey (HmacSHA256,
#                                keypw2), eckey (EC, keypw1), ca (certificate)
#     kt_uml.jks                 store password "pässwörd" plus U+1F511, key
#                                password "schlüßel€1" (as UTF-8)
# A store this Java cannot write is left out with a note; the tests take what
# a set holds. kt_uml.jks is kept only when the Java VM took the password as
# UTF-8, which the script checks itself (the store's integrity value is
# recomputed here from the UTF-16 form of the password).
#
use strict;
use warnings;
use utf8;
use File::Temp ();
use File::Spec ();
use File::Basename ();
use Getopt::Long ();
use MIME::Base64 ();
use Digest::SHA ();
use Encode ();
use POSIX ();

my $STORE   = 'storepw';
my $KEY1    = 'keypw1';
my $KEY2    = 'keypw2';
my $UML_ST  = "p\x{E4}ssw\x{F6}rd\x{1F511}";            # characters; handed to keytool as UTF-8
my $UML_KEY = "schl\x{FC}\x{DF}el\x{20AC}1";

my %opt = ( dir => File::Spec->catdir( File::Basename::dirname( File::Spec->rel2abs($0) ), File::Spec->updir, 't', 'data', 'jks' ) );
Getopt::Long::GetOptions( \%opt, 'run', 'keytool=s', 'set=s', 'dir=s', 'help' ) or usage(2);
usage(0) if $opt{help} || !$opt{run};

my $KT = find_keytool( $opt{keytool} ) or die "gen_reference_keystore: no keytool found; give one with --keytool PATH\n";
my $tmp = File::Temp::tempdir( 'refksXXXXXX', TMPDIR => 1, CLEANUP => 1 );
my $LOG = File::Spec->catfile( $tmp, 'keytool.log' );
my ( $jver, $jvendor ) = java_identity();
my $set = defined $opt{set} ? $opt{set} : default_set( $jver, $jvendor );
die "gen_reference_keystore: --set takes letters, digits, . _ - only\n" unless $set =~ /\A[A-Za-z0-9][A-Za-z0-9._-]*\z/;
die "gen_reference_keystore: no such directory: $opt{dir}\n" unless -d $opt{dir};

print "keytool : $KT\nJava    : $jver ($jvendor)\nset     : $set\n";

my ( @made, @left );
build_set();
write_set( File::Spec->catfile( $opt{dir}, "$set.fix" ) );
exit 0;

#------------------------------------------------------------------------------#
# function name: usage()                                                       #
#                                                                              #
# Print the help text (the comment block at the top) and exit with $rc.        #
#------------------------------------------------------------------------------#
sub usage
{
    my $rc = shift;
    open my $me, '<', $0 or exit $rc;
    my $on = 0;
    while ( my $l = <$me> )
    {
        $on = 1 if $l =~ /^# gen_reference_keystore\.pl - /;
        next unless $on;
        last unless $l =~ /^#/;
        $l =~ s/^# ?//;
        print $l;
    }
    exit $rc;
}

#------------------------------------------------------------------------------#
# function name: find_keytool()                                                #
#                                                                              #
# The keytool to use: the path given, else $KEYTOOL, else the first one on     #
# $PATH, else the usual JDK locations on Linux and AIX. Returns '' when none   #
# is found.                                                                    #
#------------------------------------------------------------------------------#
sub find_keytool
{
    my $given = shift;
    if ( defined $given && length $given )
    {
        die "gen_reference_keystore: not executable: $given\n" unless -x $given && !-d $given;
        return $given;
    }
    my @cand = ( ( defined $ENV{KEYTOOL} && length $ENV{KEYTOOL} ? $ENV{KEYTOOL} : () ),
                 ( map { File::Spec->catfile( $_, 'keytool' ) } grep { length } File::Spec->path ),
                 '/usr/bin/keytool',
                 ( sort glob '/usr/lib/jvm/*/bin/keytool' ),
                 ( sort glob '/usr/java*/jre/bin/keytool' ),
                 ( sort glob '/usr/java*/bin/keytool' ),
                 '/opt/java/bin/keytool' );
    for my $c (@cand) { return $c if -x $c && !-d $c; }
    return '';
}

#------------------------------------------------------------------------------#
# function name: run_keytool()                                                 #
#                                                                              #
# Run keytool with @args (no shell), its output going to the log file.         #
# Returns true when it ended with exit code 0.                                 #
#------------------------------------------------------------------------------#
sub run_keytool
{
    my @args = @_;
    my $pid = fork;
    die "gen_reference_keystore: cannot fork: $!\n" unless defined $pid;
    if ( !$pid )
    {
        delete $ENV{JAVA_TOOL_OPTIONS};                 # its banner would end up in the output
        open STDIN,  '<', File::Spec->devnull or POSIX::_exit(126);
        open STDOUT, '>', $LOG                or POSIX::_exit(126);
        open STDERR, '>&', \*STDOUT           or POSIX::_exit(126);
        { exec { $KT } $KT, @args };
        POSIX::_exit(127);
    }
    waitpid $pid, 0;
    return $? == 0 ? 1 : 0;
}

#------------------------------------------------------------------------------#
# function name: keytool_said()                                                #
#                                                                              #
# What the last keytool run printed, on one line, for a message.               #
#------------------------------------------------------------------------------#
sub keytool_said
{
    open my $l, '<', $LOG or return '';
    local $/;
    my $t = <$l>;
    $t = '' unless defined $t;
    $t =~ s/\s+/ /g;
    $t =~ s/^ | $//g;
    return length($t) > 300 ? substr( $t, 0, 300 ) . ' ...' : $t;
}

#------------------------------------------------------------------------------#
# function name: java_identity()                                               #
#                                                                              #
# ( version, vendor ) of the Java behind $KT, from its own settings output;    #
# 'unknown' where the Java VM does not print them.                             #
#------------------------------------------------------------------------------#
sub java_identity
{
    run_keytool( '-J-XshowSettings:properties', '-help' );
    my $t = do { local $/; open my $l, '<', $LOG or return ( 'unknown', 'unknown' ); <$l> };
    $t = '' unless defined $t;
    my ($ver)    = $t =~ /^\s*java\.version = (.+?)\s*$/m;
    my ($vendor) = $t =~ /^\s*java\.vendor = (.+?)\s*$/m;
    my ($vm)     = $t =~ /^\s*java\.vm\.name = (.+?)\s*$/m;
    $vendor = join ', ', grep { defined && length } $vendor, $vm;
    return ( defined $ver ? $ver : 'unknown', length $vendor ? $vendor : 'unknown' );
}

#------------------------------------------------------------------------------#
# function name: default_set()                                                 #
#                                                                              #
# Name of the set when --set is not given: "ibm" or "openjdk" and the          #
# major version of the Java (openjdk21, ibm8); "java" when it is unknown.      #
#------------------------------------------------------------------------------#
sub default_set
{
    my ( $ver, $vendor ) = @_;
    my $fam = $vendor =~ /IBM|J9/i ? 'ibm' : 'openjdk';
    return 'java' unless $ver =~ /\A(\d+)(?:\.(\d+))?/;
    my $major = ( $1 == 1 && defined $2 ) ? $2 : $1;           # 1.8.0_xxx is Java 8
    return $fam . $major;
}

#------------------------------------------------------------------------------#
# function name: store_ok()                                                    #
#                                                                              #
# True when the file is a keystore of the wanted kind whose integrity value    #
# fits $password (characters). Computed here, without Java: SHA-1 over the     #
# password as UTF-16BE, the words "Mighty Aphrodite" and the store body.       #
# This is what tells whether the Java VM took a non-ASCII password as UTF-8.   #
#------------------------------------------------------------------------------#
sub store_ok
{
    my ( $file, $type, $password ) = @_;
    open my $f, '<:raw', $file or return 0;
    my $b = do { local $/; <$f> };
    close $f;
    return 0 unless defined $b && length $b > 32;
    my $magic = $type eq 'JCEKS' ? "\xCE\xCE\xCE\xCE" : "\xFE\xED\xFE\xED";
    return 0 unless substr( $b, 0, 4 ) eq $magic;
    my $body = substr( $b, 0, -20 );
    return Digest::SHA::sha1( Encode::encode( 'UTF-16BE', $password ) . 'Mighty Aphrodite' . $body ) eq substr( $b, -20 ) ? 1 : 0;
}

#------------------------------------------------------------------------------#
# function name: make_store()                                                  #
#                                                                              #
# Build one keystore: $name (file name in the set), $type (JKS or JCEKS),      #
# $password of the store (characters) and the keytool commands as array        #
# refs. "-keystore FILE -storetype TYPE -storepass PW" is added to each.       #
# The store is kept when every command worked and the store verifies; else     #
# it is left out of the set and the reason is noted. A store with a non-ASCII  #
# password is tried under several UTF-8 locales.                               #
#------------------------------------------------------------------------------#
sub make_store
{
    my ( $name, $type, $password, @cmds ) = @_;
    my $file = File::Spec->catfile( $tmp, $name );
    my $pw   = Encode::encode( 'UTF-8', $password );
    my @utf8 = $password =~ /[^\x20-\x7E]/ ? ( '-J-Dfile.encoding=UTF-8', '-J-Dsun.jnu.encoding=UTF-8' ) : ();
    # A Java VM reads its arguments in the character set of the locale. For a
    # non-ASCII password the store is therefore built under one UTF-8 locale
    # after the other, until the result verifies (names differ per system).
    my @locale = @utf8 ? ( undef, 'C.UTF-8', 'en_US.UTF-8', 'EN_US.UTF-8', 'en_US.utf8' ) : (undef);
    my $why;
  LOCALE:
    for my $loc (@locale)
    {
        local $ENV{LC_ALL} = $loc if defined $loc;
        unlink $file;
        for my $c (@cmds)
        {
            my @args = map { Encode::is_utf8($_) ? Encode::encode( 'UTF-8', $_ ) : $_ } @$c;
            next if run_keytool( @args, '-keystore', $file, '-storetype', $type, '-storepass', $pw, @utf8 );
            $why = "keytool $c->[0] failed: " . keytool_said();
            next LOCALE;
        }
        if ( store_ok( $file, $type, $password ) ) { push @made, $name; return; }
        $why = @utf8 ? 'this Java VM did not take the non-ASCII password as UTF-8 (no UTF-8 locale found)'
                     : 'the store keytool wrote does not verify';
    }
    push @left, "$name: $why";
    return;
}

#------------------------------------------------------------------------------#
# function name: build_set()                                                   #
#                                                                              #
# Build every keystore of the set in the temp directory.                       #
#------------------------------------------------------------------------------#
sub build_set
{
    my @valid = ( '-validity', '3650' );
    my %alg = ( rsa => [ '-keyalg', 'RSA', '-keysize', '2048' ],
                ec  => [ '-keyalg', 'EC',  '-keysize', '256' ],
                dsa => [ '-keyalg', 'DSA', '-keysize', '2048' ] );
    my $pair = sub {
        my ( $alias, $alg, $cn, $keypass ) = @_;
        return [ '-genkeypair', '-noprompt', '-alias', $alias, @{ $alg{$alg} }, '-dname', "CN=$cn", @valid, '-keypass', $keypass ];
    };
    for my $k (qw/rsa ec dsa/)
    {
        make_store( "kt_$k.jks",   'JKS',   $STORE, $pair->( 'mykey', $k, "kt-$k", $KEY1 ) );
        make_store( "kt_$k.jceks", 'JCEKS', $STORE, $pair->( 'mykey', $k, "kt-$k", $KEY1 ) );
    }

    # a certificate to import as a trusted entry: taken from a store of its own
    my $cader = File::Spec->catfile( $tmp, 'ca.der' );
    my $cajks = File::Spec->catfile( $tmp, 'ca.jks' );
    my $have_ca = run_keytool( '-genkeypair', '-noprompt', '-alias', 'ca', @{ $alg{ec} }, '-dname', 'CN=myca', @valid,
                               '-keypass', 'capass1', '-keystore', $cajks, '-storetype', 'JKS', '-storepass', 'capass1' )
               && run_keytool( '-exportcert', '-alias', 'ca', '-file', $cader, '-keystore', $cajks, '-storetype', 'JKS', '-storepass', 'capass1' );
    push @left, 'kt_two.jks, kt_sec.jceks: no certificate to import: ' . keytool_said() unless $have_ca;

    if ($have_ca)
    {
        make_store( 'kt_two.jks', 'JKS', $STORE,
                    $pair->( 'serverkey', 'ec', 'server', $KEY1 ),
                    $pair->( 'otherkey',  'ec', 'other',  $KEY2 ),
                    [ '-importcert', '-noprompt', '-alias', 'trustca', '-file', $cader ] );
        make_store( 'kt_sec.jceks', 'JCEKS', $STORE,
                    [ '-genseckey', '-alias', 'aeskey', '-keyalg', 'AES', '-keysize', '256', '-keypass', $KEY1 ],
                    $pair->( 'eckey', 'ec', 'fx', $KEY1 ),
                    [ '-genseckey', '-alias', 'mackey', '-keyalg', 'HmacSHA256', '-keysize', '256', '-keypass', $KEY2 ],
                    [ '-importcert', '-noprompt', '-alias', 'ca', '-file', $cader ] );
    }
    make_store( 'kt_uml.jks', 'JKS', $UML_ST, $pair->( 'mykey', 'ec', 'kt-uml', $UML_KEY ) );
    return;
}

#------------------------------------------------------------------------------#
# function name: write_set()                                                   #
#                                                                              #
# Write the set as text: a header that names the Java and the passwords,       #
# then each keystore as "== name" and its Base64 lines. Written to a temp      #
# name and renamed, so a failed run leaves an existing set as it was.          #
#------------------------------------------------------------------------------#
sub write_set
{
    my $out = shift;
    die "gen_reference_keystore: no keystore could be built:\n" . join( '', map { "  $_\n" } @left ) unless @made;
    my $t = "# Reference keystores for the decode_cer test suite, set \"$set\".\n"
          . "# Written by tools/gen_reference_keystore.pl on " . POSIX::strftime( '%Y-%m-%d', gmtime ) . ".\n"
          . "# Java: $jver ($jvendor)\n"
          . "# Test data only. Store password \"$STORE\"; key passwords \"$KEY1\" and \"$KEY2\";\n"
          . "# kt_uml.jks: see tools/gen_reference_keystore.pl. Read by t/jks-fixtures.pl.\n";
    for my $name (@made)
    {
        open my $f, '<:raw', File::Spec->catfile( $tmp, $name ) or die "gen_reference_keystore: $name: $!\n";
        my $b = do { local $/; <$f> };
        close $f;
        $t .= "== $name\n" . MIME::Base64::encode_base64( $b, "\n" );
    }
    my $part = "$out.$$.tmp";
    open my $o, '>', $part or die "gen_reference_keystore: cannot write $part: $!\n";
    print {$o} $t;
    close $o or die "gen_reference_keystore: cannot write $part: $!\n";
    my $new = !-e $out;
    rename $part, $out or do { unlink $part; die "gen_reference_keystore: cannot write $out: $!\n" };
    print "written : $out (" . scalar(@made) . " keystores: @made)\n";
    print "left out: $_\n" for @left;
    print "next    : add t/data/jks/$set.fix to MANIFEST\n" if $new;
    print "next    : prove -l t/98-jks.t t/18-jks-import.t\n";
    return;
}
