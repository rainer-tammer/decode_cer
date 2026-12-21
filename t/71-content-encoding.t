#
# t/71-content-encoding.t - S2: _raw_http_body never inflates a transfer-encoded body. max_size() caps the
# bytes on the wire, but decoded_content() would expand a gzip/deflate bomb in
# memory before any length check; so a response carrying a Content-Encoding is
# refused outright, and an ordinary body is returned verbatim (no transform).
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( map { "sub $_" } qw/_raw_http_body/ );

# Minimal stand-in for an HTTP::Response: header() + content() only.
package FakeRes;
sub new { my ( $c, %h ) = @_; bless { %h }, $c }
sub header  { my ( $s, $k ) = @_; $s->{hdr}{$k} }
sub content { $_[0]->{body} }
package main;

# 1-2: a plain body is returned unchanged, with no error.
{
    my $r = FakeRes->new( hdr => {}, body => "\x30\x03\x02\x01\x05" );
    my ( $body, $err ) = main::_raw_http_body($r);
    is( $err,  undef,                 'no content-encoding -> no error' );
    is( $body, "\x30\x03\x02\x01\x05", 'raw body returned verbatim' );
}

# 3-4: gzip Content-Encoding is refused; the (possibly bomb) body is NOT returned.
{
    my $r = FakeRes->new( hdr => { 'Content-Encoding' => 'gzip' },
                          body => "\x1f\x8b\x08\x00" );
    my ( $body, $err ) = main::_raw_http_body($r);
    is( $body, undef,             'gzip body is not returned' );
    ok( defined $err && length $err, 'gzip -> refusal reason' );
}

# 5: other encodings (deflate, br, ...) are refused the same way.
for my $enc (qw/deflate br compress x-gzip/) {
    my $r = FakeRes->new( hdr => { 'Content-Encoding' => $enc }, body => 'x' );
    my ( undef, $err ) = main::_raw_http_body($r);
    ok( $err, "Content-Encoding: $enc refused" );
}

# 6: an empty Content-Encoding header is treated as absent (not a refusal).
{
    my $r = FakeRes->new( hdr => { 'Content-Encoding' => '' }, body => 'abc' );
    my ( $body, $err ) = main::_raw_http_body($r);
    is( $err,  undef, 'empty Content-Encoding -> not refused' );
    is( $body, 'abc', 'body returned for empty Content-Encoding' );
}

# The source never calls decoded_content on a fetched body (would inflate).
{
    my $src = main::tool_src();
    unlike( $src, qr/->\s*decoded_content/, 'no decoded_content() call on fetched bodies' );
}

done_testing();
