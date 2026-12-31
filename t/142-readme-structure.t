#!/usr/bin/perl
#
# t/142-readme-structure.t - the order of README.md, and its diagrams.
#
# README.md is read from top to bottom by someone who installs the tool, and
# used as a reference later. Its order is: what the tool is, the overview
# (Features, Usage), the tools in the order of their tiles, how the checks
# work, installation and operation, security, upgrading, reference. This test
# keeps that order when a chapter is added:
#
#   - every chapter is set off by a rule, no title is used twice, every link
#     into the page has its target;
#   - the tool chapters follow the tiles (_tool_defs in decode_cer.mpl);
#   - the groups follow each other as listed above;
#   - the Features chapter stays an overview with a pointer to each tool.
#
# Diagrams: each ```mermaid block of README.md has one entry in
# tools/gen-help-pdf.sh, in the order of the page, and one A3 PDF in help/.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

my $root = "$FindBin::Bin/..";
my $md = do { open my $f, '<:encoding(UTF-8)', "$root/README.md" or die "README.md: $!"; local $/; <$f> };
my @L  = split /\n/, $md;

# chapters (## outside a code block): [ title, first line, last line ]
my ( @chap, $fence );
for my $i ( 0 .. $#L )
{
    if ( $L[$i] =~ /^```/ ) { $fence = !$fence; next }
    next if $fence;
    if ( $L[$i] =~ /^## (.+?)\s*$/ ) { $chap[-1][2] = $i - 1 if @chap; push @chap, [ $1, $i, $#L ]; }
}
ok( !$fence, 'every code block of README.md is closed' );
cmp_ok( scalar @chap, '>=', 40, 'README.md has its chapters (' . scalar(@chap) . ')' );
my %pos = map { $chap[$_][0] => $_ } 0 .. $#chap;
sub body { my $c = $chap[ $pos{ $_[0] } ]; return join "\n", @L[ $c->[1] + 1 .. $c->[2] ] }

#--- 1. form ---------------------------------------------------------------------------------------
{
    is( scalar( keys %pos ), scalar @chap, 'no chapter title is used twice' );
    my @norule;
    for my $c (@chap)
    {
        my $i = $c->[1] - 1;
        $i-- while $i >= 0 && $L[$i] =~ /^\s*$/;
        push @norule, $c->[0] unless $i >= 0 && $L[$i] eq '---';
    }
    is( join( ' | ', @norule ), '', 'every chapter is set off by a rule (---) above it' );
    my @empty = grep { body($_) !~ /\S/ } map { $_->[0] } @chap;
    is( join( ' | ', @empty ), '', 'no chapter is empty' );

    # GitHub's anchor of a heading
    my $slug = sub { my $t = lc shift; $t =~ s/[^\w\- ]+//g; $t =~ s/ /-/g; $t };
    my ( %anchor, $f2 );
    for my $l (@L)
    {
        if ( $l =~ /^```/ ) { $f2 = !$f2; next }
        next if $f2;
        $anchor{ $slug->($1) }++ if $l =~ /^#{2,4} (.+?)\s*$/;
    }
    my @links = $md =~ /\]\(#([^)\s]+)\)/g;
    cmp_ok( scalar @links, '>=', 10, 'the page links into itself (' . scalar(@links) . ' links)' );
    is( join( ' ', grep { !$anchor{$_} } @links ), '', '... and every such link has its heading' );
    is( join( ' ', grep { $anchor{$_} > 1 } map { $slug->( $_->[0] ) } @chap ), '', 'no chapter shares its anchor with another heading' );
}

#--- 2. the tool chapters follow the tiles -------------------------------------------------------------
{
    my ($defs) = main::tool_src() =~ /^(sub _tool_defs\b.*?^\})/sm;
    ok( defined $defs, '_tool_defs found' ) or $defs = '';
    my @tiles = $defs =~ /\{ id => '(\w+)', title => /g;
    cmp_ok( scalar @tiles, '>=', 15, 'the tool has its tiles (' . scalar(@tiles) . ')' );
    my %chapter_of = (
        decode => 'Decode PEM / DER',       csr      => 'Generating a CSR',  pfx     => 'PKCS#12 / PFX',
        jks    => 'Java KeyStore',          cms      => 'CMS / PKCS#7',      cisco   => 'Cisco configuration extraction',
        jwk    => 'JWK / JWKS viewer',      jwt      => 'JWT / JWS decoder', pgp     => 'OpenPGP keys & signatures',
        sshkey => 'SSH Key-tools',          sshcert  => 'SSH Cert-tools',    online  => 'Check a live server',
        sshaudit   => 'SSH cipher test (server audit)',
        truststore => 'Trust Store Viewer and Cached CA Viewer',
        cachedca   => 'Trust Store Viewer and Cached CA Viewer',
    );
    my %elsewhere = ( refdata => 'Trust Store Viewer and Cached CA Viewer', glossary => 'Glossary' );     # described there
    is( join( ' ', grep { !$chapter_of{$_} && !$elsewhere{$_} } @tiles ), '', 'every tile has its place in README.md (a new tile needs a chapter and an entry here)' );
    is( join( ' | ', grep { !exists $pos{$_} } values %chapter_of, values %elsewhere ), '', '... and each of these chapters exists' );
    my ( $last, @out ) = (-1);
    for my $t ( grep { $chapter_of{$_} } @tiles )
    {
        my $p = $pos{ $chapter_of{$t} };
        next unless defined $p;
        push @out, "$t ($chapter_of{$t})" if $p < $last;
        $last = $p;
    }
    is( join( ' | ', @out ), '', 'the tool chapters stand in the order of the tiles' );
    like( body('Trust Store Viewer and Cached CA Viewer'), qr/Reference data/, 'the Reference data tile is described with the viewers' );
}

#--- 3. the groups follow each other ---------------------------------------------------------------------
{
    my @order = (
        'Scope and trust model', 'A short introduction to certificates',                      # what it is
        'Features', 'Usage',                                                                    # overview
        'Decode PEM / DER', 'PDF report, conversion and download',                              # the tools
        'Checks on a certificate', 'Trust verification', 'Revocation',                          # the checks
        'Certificate Transparency (SCT signature verification)', 'Validation & check flows',
        'Requirements', 'Installation', 'Configuration',                                        # setup
        'Forward proxy and the local network', 'Running under mod_perl',
        'Priming the trust stores and CA cache (`prime_trust.pl`)', 'E-mail options',
        'Private key handling', 'Security notes',                                               # security
        'Upgrading',
        'Helper scripts', 'Documentation', 'Glossary', 'Licensing',                             # reference
    );
    is( join( ' | ', grep { !exists $pos{$_} } @order ), '', 'the chapters that mark the groups exist' );
    my @wrong = grep { ( $pos{ $order[$_] } // -1 ) <= ( $pos{ $order[ $_ - 1 ] } // -1 ) } 1 .. $#order;
    is( join( ' | ', map { "$order[$_] before $order[$_-1]" } @wrong ), '', 'overview, tools, checks, setup, security, upgrading, reference: in this order' );
    is( $chap[0][0],  'Scope and trust model', 'the page opens with what the tool is and is not' );
    is( $chap[-1][0], 'Licensing',             '... and ends with the licence' );
    cmp_ok( $pos{'Installation'} - $pos{'Requirements'}, '==', 1, 'Installation follows Requirements directly' );
    # the upgrade steps: one section per step, oldest first, none missing in the row of releases named
    my @from = body('Upgrading') =~ /^### From (\S+)(?: \/ \S+)? to (\S+)\s*$/mg;
    cmp_ok( scalar @from, '>=', 20, 'Upgrading has its steps (' . ( @from / 2 ) . ')' );
    my @gap;
    for ( my $i = 2 ; $i < @from ; $i += 2 ) { push @gap, "$from[$i-1] -> $from[$i]" if $from[$i] ne $from[ $i - 1 ]; }
    is( join( ' | ', @gap ), '', '... each step starts where the one before ended' );
    my ($ver) = main::tool_src() =~ /^our \$VERSION\s*=\s*'([^']+)'/m;
    is( $from[-1], $ver, "... and the last one ends at this version ($ver)" );
}

#--- 3b. install from git -------------------------------------------------------------------------------
# The commands are meant to be copied, so the tag in them has to be this release
# (a tag is the bare version number).
{
    my $i = body('Installation');
    my ($g) = $i =~ /^### How-To install from git\s*\n(.*?)^### /ms;
    ok( defined $g, 'Installation has the sub-topic "How-To install from git"' ) or $g = '';
    my ($ver) = main::tool_src() =~ /^our \$VERSION\s*=\s*'([^']+)'/m;
    is_deeply( [ $g =~ /^TAG=(\S+)/mg ], [$ver], "its commands name this release ($ver)" );
    my %url; $url{$_}++ for $g =~ m{(https://github\.com/\S+)}g;
    is( join( ' ', sort keys %url ), 'https://github.com/rainer-tammer/decode_cer.git', '... and one repository address' );
    for my $c ( 'git clone --branch $TAG --depth 1', 'git fetch --depth 1 origin tag $TAG', 'git checkout $TAG', 'git archive --format=tar.gz', '-c http.proxy=' )
    {
        like( $g, qr/\Q$c\E/, "it has the command: $c" );
    }
    like( $g, qr/not into the docroot/, '... and says where not to clone' );
    like( $i, qr/^### Placing the files$/m, 'the section it leads to exists' );
}

#--- 4. Features is the overview -------------------------------------------------------------------------
{
    my $f = body('Features');
    my $lines = () = $f =~ /\n/g;
    cmp_ok( $lines, '<', 200, "the Features chapter is an overview ($lines lines; the details are in the chapters)" );
    like( $f, qr/`Features\.md`/, 'it points to Features.md for the full list' );
    for my $c ( 'Decode PEM / DER', 'Checks on a certificate', 'Trust verification', 'Revocation', 'PKCS#12 / PFX', 'Java KeyStore',
                'CMS / PKCS#7', 'JWK / JWKS viewer', 'Check a live server', 'Trust Store Viewer and Cached CA Viewer',
                'PDF report, conversion and download' )
    {
        ( my $a = lc $c ) =~ s/[^\w\- ]+//g; $a =~ s/ /-/g;
        like( $f, qr/\]\(#\Q$a\E\)/, "it links to the chapter \"$c\"" );
    }
}

#--- 5. diagrams ------------------------------------------------------------------------------------------
{
    my @blocks;                                       # first lines of each mermaid block, with the chapter
    for my $c (@chap)
    {
        my @b = body( $c->[0] ) =~ /^```mermaid\s*\n(.*?)^```/msg;
        push @blocks, map { [ $c->[0], $_ ] } @b;
    }
    my $sh = do { open my $f, '<', "$root/tools/gen-help-pdf.sh" or die "gen-help-pdf.sh: $!"; local $/; <$f> };
    my @list = $sh =~ /^\s+"(\d\d-[a-z0-9-]+)\|[^"]+"/mg;
    is( scalar @list, scalar @blocks, 'tools/gen-help-pdf.sh lists one PDF per mermaid block of README.md (' . scalar(@blocks) . ')' );
    my %once; $once{$_}++ for @list;
    is( join( ' ', grep { $once{$_} > 1 } sort keys %once ), '', '... no name twice' );
    is( join( ' ', grep { !-s "$root/help/$_.a3.pdf" } @list ), '', '... and each PDF is in help/' );
    my @files = map { m{([^/]+)\.a3\.pdf\z} ? $1 : () } glob("$root/help/*.a3.pdf");
    is( join( ' ', grep { !$once{$_} } @files ), '', 'help/ holds no A3 PDF that the list does not name' );
    is( join( ' ', grep { $md !~ /\]\(help\/\Q$_\E\.a3\.pdf\)/ } @list ), '', 'README.md links every one of them' );
    # the list is in the order of the page: a word that only this diagram has, per entry
    my %mark = (
        '01-input-pipeline'    => qr/normalize_blob|split into (?:PEM )?blocks|decode_one/,
        '02-chain-building'    => qr/harvest CA certs/,
        '03-revocation-crl'    => qr/CRL check \(opt-in\)/,
        '04-revocation-ocsp'   => qr/OCSP check \(opt-in\)/,
        '05-sct-verification'  => qr/embedded SCTs/,
        '06-ct-log-list-prime' => qr/fetch CT log list/,
        '07-trust-verification' => qr/RFC 5280 path validation/,
        '08-jwk-jwks-decode'   => qr/JWK or JWKS \(JSON\)/,
        '09-cipher-rating'     => qr/cipher suite<br\/>\(from the enumeration\)/,
        '10-crl-priming'       => qr/harvest CRL DP URLs/,
        '11-cisco-extraction'  => qr/_cisco_to_pem/,
        '12-openpgp-key-decode' => qr/OpenPGP key<br\/>/,
        '13-jwt-jws-decode'    => qr/Token\(s\): compact/,
        '14-openpgp-signature-verify' => qr/Signature: detached/,
    );
    my @off;
    for my $i ( 0 .. $#list )
    {
        my $m = $mark{ $list[$i] };
        next unless $m && $blocks[$i];
        push @off, "entry " . ( $i + 1 ) . " ($list[$i]) is not block " . ( $i + 1 ) . " (in \"$blocks[$i][0]\")" unless $blocks[$i][1] =~ $m;
    }
    is( join( ' | ', @off ), '', 'the list has the order of the diagrams in README.md, so each PDF gets its own diagram' );
    is( join( ' ', grep { !$mark{$_} } @list ), '', '... and this test knows every entry (a new diagram needs a line here)' );
    my %where = ( '08-jwk-jwks-decode' => 'JWK / JWKS viewer', '11-cisco-extraction' => 'Cisco configuration extraction',
                  '13-jwt-jws-decode' => 'JWT / JWS decoder', '10-crl-priming' => 'Priming the trust stores and CA cache (`prime_trust.pl`)' );
    for my $s ( sort keys %where )
    {
        my ($i) = grep { $list[$_] eq $s } 0 .. $#list;
        is( defined $i && $blocks[$i] ? $blocks[$i][0] : 'missing', $where{$s}, "the diagram $s stands in the chapter of its tool" );
    }
    like( $md, qr/address from the cache or the manifest:<br\/>does it pass the address guard\?/, 'the CRL priming diagram shows the address guard' );
}

done_testing;
