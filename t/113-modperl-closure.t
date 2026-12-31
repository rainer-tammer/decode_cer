#!/usr/bin/perl
#
# t/113-modperl-closure.t - no named sub closes over a file-scoped lexical.
#
# ModPerl::Registry compiles the script as the body of a handler sub, so every
# named sub of the script becomes a sub inside that sub. A named sub that uses
# a "my" variable of the file scope then keeps the variable of the FIRST
# request for the life of the Apache child ("Variable ... will not stay
# shared"), and the server writes that warning to the error log each time a
# child compiles the script. State that subs share has to be "our".
#
# The test compiles decode_cer.mpl the way the Registry does - wrapped in a
# sub, not run - and expects no such warning.
#
use strict;
use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin ();

my $file = "$FindBin::Bin/../decode_cer.mpl";
open my $fh, '<', $file or die "$file: $!";
my $src = do { local $/; <$fh> };
close $fh;
$src =~ s/^__(?:END|DATA)__\r?\n.*\z//ms;
$src =~ s/\A#![^\n]*\n/\n/;                       # keep the line numbers

my @closure;
my @other;
{
    local $SIG{__WARN__} = sub {
        my $w = shift;
        if ( $w =~ /will not stay shared/ ) { push @closure, $w; }
        else                                 { push @other,   $w; }
    };
    local @ARGV = ();
    my $ok = eval "package ModPerlClosureTest;\n#line 1 \"decode_cer.mpl\"\nsub handler {\n#line 1 \"decode_cer.mpl\"\n$src\n}\n1;";
    if ( !$ok && $@ =~ /Can't locate (\S+) in \@INC/ )
    {
        plan skip_all => "a required module is not installed on this host ($1)";
    }
    ok( $ok, 'decode_cer.mpl compiles as the body of a handler sub' ) or diag($@);
}
is( scalar @closure, 0, 'no named sub uses a file-scoped "my" variable' )
    or diag( join '', @closure );

# the request variables that are "my" at file scope on purpose are used at file
# scope only; anything shared with a sub is declared with "our"
my @file_my = $src =~ /^my\s+([\$\@%]\w+)/mg;
cmp_ok( scalar @file_my, '<=', 6, 'few file-scoped "my" variables (' . join( ' ', @file_my ) . ')' );

done_testing();
