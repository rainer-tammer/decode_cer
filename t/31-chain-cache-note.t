#
# t/31-chain-cache-note.t - the "Dashed nodes were completed ..." caption must
# live INSIDE the Certificate chain box (render_chain), keyed on the presence of
# cache-completed/dashed nodes, and NOT be emitted by chain_controls (where it
# printed on every from-cache page, even with no chain diagram). Source-level
# regression guard: render_chain and chain_controls both contain heredocs/markup
# that make eval-extraction awkward, so this asserts on the source text.
#
use strict; use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin ();

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };

my ($render) = $src =~ /(sub render_chain\b.*?\n\}\n)/s;
my ($ctrls)  = $src =~ /(sub chain_controls\b.*?\n\}\n)/s;
ok( $render, 'render_chain() located' );
ok( $ctrls,  'chain_controls() located' );

# fragment that lives within a single qq{} literal (the full sentence is split
# across concatenated literals in the source)
my $NOTE = qr/Dashed nodes were completed from the local CA/;

# the caption now lives in render_chain, keyed on the dashed (cache) nodes
like( $render, $NOTE,                       'caption text is in render_chain' );
like( $render, qr/\$cache_note\s*=\s*\@cache_id/, 'caption gated on cache-completed nodes' );

# and it is injected inside the chain box, between the Mermaid diagram and the
# chain-text list (not trailing outside the tool-section)
like( $render, qr/<pre class="mermaid">.*?\$cache_note.*?class="chain-text"/s,
      'caption sits inside the box, after the diagram' );

# chain_controls must no longer print the caption itself
unlike( $ctrls, $NOTE, 'chain_controls no longer emits the caption' );

# the chain diagram collapses byte-identical duplicates (a PKCS#12 may carry the
# same CA cert twice, e.g. an ELSTER .pfx) and labels a node by the cert's own
# basicConstraints (is_ca), not by whether something here is issued by it.
like( $render, qr/\{ !\$seen\{ lc _fp\( \$_->\{der\} \)/,
      'render_chain dedups byte-identical certs by fingerprint' );
like( $render, qr/\$m->\{is_ca\}\s*\?\s*'intermediate CA'/,
      'a node is a CA by its own basicConstraints, not its graph position' );
unlike( $render, qr/!\$is_parent\{\$idx\} \? 'end-entity'/,
      'the old graph-position role heuristic is gone' );

done_testing();
