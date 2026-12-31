#!/usr/bin/perl
# t/107-top-comment.t - the shipped Perl scripts open with the standard top
# comment box (80 columns, trailing '#' in column 80):
#
#   #------------------------------------------------------------------------------#
#   # Author : Rainer Tammer                                                       #
#   # e-mail : tammer@tammer.net                                                   #
#   # File   : <file name>                                                         #
#   # Purpose: - <what the script is for>                                          #
#   #          - <more, optional>                                                  #
#   # See CHANGELOG.md for the release history.                                    #
#   #                                                                              #
#   # Copyright (C) <year[-year]> by Rainer Tammer.                                #
#   #                                                                              #
#   # <the three GPLv3 notice paragraphs, wrapped>                                 #
#   #------------------------------------------------------------------------------#
use strict;
use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin ();

my $root  = "$FindBin::Bin/..";
my @files = qw(
    decode_cer.mpl prime_trust.pl render-doc.pl tools/gen_ssh_audit_db.pl tools/gen_reference_keystore.pl
    diag_cache.pl imageconvert.pl crl_proxy_test.pl Makefile.PL
);
my $rule = '#' . ( '-' x 78 ) . '#';
my $gpl  = join ' ',
    'This program is free software: you can redistribute it and/or modify it',
    'under the terms of the GNU General Public License as published by the Free',
    'Software Foundation, either version 3 of the License, or (at your option)',
    'any later version.',
    'This program is distributed in the hope that it will be useful, but WITHOUT',
    'ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or',
    'FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for',
    'more details.',
    'You should have received a copy of the GNU General Public License along with',
    'this program.  If not, see <https://www.gnu.org/licenses/>.';
( my $gpl_norm = $gpl ) =~ s/\s+/ /g;

for my $file (@files)
{
    open my $fh, '<:encoding(UTF-8)', "$root/$file" or do { fail("$file is readable"); next; };
    chomp( my @L = <$fh> );
    close $fh;
    my $i = $L[0] =~ /^#!/ ? 1 : 0;
    is( $L[$i], $rule, "$file: the top comment box starts right after the shebang" );
    my $end = $i + 1;
    $end++ while $end < @L && $L[$end] ne $rule;
    my @box = @L[ $i .. $end ];
    ok( !grep( { length($_) != 80 || substr( $_, -1 ) ne '#' } @box ), "$file: every box line is 80 columns wide" );
    my @t = map { ( my $x = $_ ) =~ s/^# ?//; $x =~ s/\s*#$//; $x } @box[ 1 .. $#box - 1 ];
    ( my $base = $file ) =~ s{.*/}{};
    is( $t[0], 'Author : Rainer Tammer',       "$file: Author line" );
    is( $t[1], 'e-mail : tammer@tammer.net',   "$file: e-mail line" );
    is( $t[2], "File   : $base",               "$file: File line names the file" );
    like( $t[3], qr/^Purpose: - \S/,           "$file: Purpose line" );
    my $j = 4;
    $j++ while $j < @t && $t[$j] =~ /^ {9}(?:- | {2})\S/;
    is( $t[$j], 'See CHANGELOG.md for the release history.', "$file: CHANGELOG pointer" );
    is( $t[ $j + 1 ], '', "$file: blank line before the copyright" );
    like( $t[ $j + 2 ], qr/^Copyright \(C\) \d{4}(?:-\d{4})? by Rainer Tammer\.$/, "$file: copyright line" );
    is( $t[ $j + 3 ], '', "$file: blank line after the copyright" );
    ( my $lic = join ' ', grep { length } @t[ $j + 4 .. $#t ] ) =~ s/\s+/ /g;
    is( $lic, $gpl_norm, "$file: full GPLv3 notice" );
}

done_testing();
