#!/usr/bin/perl
# t/106-function-headers.t - every named function of the shipped Perl scripts
# carries the standard header box directly in front of its definition:
#
#   #------------------------------------------------------------------------------#
#   # function name: <name>()                                                      #
#   #                                                                              #
#   # What the function does, hard-wrapped so that every line ends with the        #
#   # trailing '#' in column 80.                                                   #
#   #------------------------------------------------------------------------------#
#   sub <name>
#
# The first line names the function, one boxed blank line follows, then the
# prose. This keeps a description from drifting in front of the wrong function
# when a helper is inserted between a comment and its sub. A sub declared inside
# a package block (Makefile.PL's "package MY; sub test") may be named with its
# package ("MY::test"); the box itself always starts in column 1.
use strict;
use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin ();

my $root = "$FindBin::Bin/..";
my @files = qw(
    decode_cer.mpl
    prime_trust.pl
    render-doc.pl
    tools/gen_ssh_audit_db.pl
    tools/gen_reference_keystore.pl
    diag_cache.pl
    imageconvert.pl
    Makefile.PL
);
my $rule = '#' . ( '-' x 78 ) . '#';

for my $file (@files)
{
    my $path = "$root/$file";
    unless ( -f $path ) { fail("$file is present"); next; }

    # Read as UTF-8: the width is counted in characters (a comment may carry a
    # non-ASCII character such as a section sign).
    open my $fh, '<:encoding(UTF-8)', $path or die "cannot read $file: $!";
    chomp( my @L = <$fh> );
    close $fh;

    my ( $subs, @no_box, @bad_name, @no_blank, @no_prose, @bad_width, %seen, @dup ) = (0);
    for my $i ( 0 .. $#L )
    {
        next unless $L[$i] =~ /^\s*sub\s+([A-Za-z_][\w:]*)/;
        my $name = $1;
        $subs++;
        push @dup, $name if $seen{$name}++;
        if ( $i < 5 || $L[ $i - 1 ] ne $rule ) { push @no_box, $name; next; }
        my $top = $i - 2;
        $top-- while $top > 0 && $L[$top] ne $rule;
        my @box = @L[ $top .. $i - 1 ];
        push @bad_width, $name if grep { length($_) != 80 || substr( $_, -1 ) ne '#' } @box;
        ( my $l1 = $box[1] // '' ) =~ s/\s+#$//;
        my ($boxed) = $l1 =~ /^# function name: ([\w:]+)\(\)$/;
        push @bad_name, $name
            unless defined $boxed && ( $boxed eq $name || $boxed =~ /::\Q$name\E$/ );
        push @no_blank, $name unless ( $box[2] // '' ) =~ /^#\s{78}#$/;
        push @no_prose, $name unless @box >= 5 && $box[3] =~ /^# \S/;
    }

    ok( $subs > ( $file eq 'decode_cer.mpl' ? 600 : 0 ), "$file: found its functions ($subs)" );
    is( "@dup",       '', "$file: no function is defined twice" );
    is( "@no_box",    '', "$file: every function has a header box directly in front of it" );
    is( "@bad_name",  '', "$file: the first box line is \"# function name: <name>()\" for the sub that follows" );
    is( "@no_blank",  '', "$file: one boxed blank line separates the name from the prose" );
    is( "@no_prose",  '', "$file: every box describes what the function does" );
    is( "@bad_width", '', "$file: every box line is 80 columns wide and ends with \"#\"" );
}

done_testing();
