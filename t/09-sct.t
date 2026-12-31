#
# t/09-sct.t - Certificate Transparency SCTs (RFC 6962):
#   * _parse_sct_list / _sct_entries: parse the SignedCertificateTimestampList
#     wire format (timestamps + full structs).
#   * _tbs_without_sct: reconstruct the precert TBSCertificate (strip the SCT
#     list extension), re-encoding valid DER.
#   * _sct_signed_blob / _sct_verify: RFC 6962 3.2 signature verification. The
#     end-to-end signature check needs CryptX (Crypt::PK::ECC); it skips when
#     CryptX is absent (the structural checks still run).
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp qw/tempdir/;
use MIME::Base64 ();
use Digest::SHA ();
require "$FindBin::Bin/testlib.pl";

our ( $VERIFY_SCT, $HAVE_PK, $CA_CACHE, $CT_LOG_LIST, %CT_LOGS_MEM, $CT_LOGS_LOADED, %REF_UNSAFE, %REF_FILE_WARNED );

main::load_decls(
    ( map { "sub $_" } qw/
        _tlv _der_oid _der_len _extensions_der _spki_from_cert_der
        _parse_sct_list _sct_list_bytes _sct_entries _sct_entries_of
        _web_writable _ref_file_refused
        _ct_log_file _ct_logs _tbs_without_sct _sct_signed_blob _sct_verify _sct_badge/ ),
);

#--- _parse_sct_list (timestamps) --------------------------------------------
sub mk_sct {
  my $ms = shift;
  my $hi = int( $ms / 4294967296 ); my $lo = $ms % 4294967296;
  # version(1) logid(32) timestamp(8) extensions(2=00 00) sig(hash,sa,len,bytes)
  my $sct = "\x00" . ("\x00" x 32) . pack('N',$hi) . pack('N',$lo)
          . "\x00\x00" . "\x04\x03\x00\x02\xAB\xCD";
  return pack('n', length $sct) . $sct;
}
my $body = mk_sct(1762041600000) . mk_sct(1700000000000);
my $list = pack('n', length $body) . $body;
my @ts = main::_parse_sct_list($list);
is( scalar @ts, 2, 'two SCT timestamps parsed' );
is( $ts[0], 1762041600000, 'first timestamp (ms) correct' );
my @e0 = main::_parse_sct_list(''); is( scalar @e0, 0, 'empty input -> no SCTs' );

#--- _sct_entries (full structs) ---------------------------------------------
{
  my $logid = pack('C32', 1..32);
  my $sig   = "\x30\x06\xDE\xAD\xBE\xEF\x11\x22";       # fake DER-ish signature
  my $sct   = "\x00" . $logid . pack('N2', 0, 1762041600000 % 4294967296)
            . "\x00\x00" . "\x04\x03" . pack('n', length $sig) . $sig;
  my $one   = pack('n', length $sct) . $sct;
  my $wire  = pack('n', length $one) . $one;
  my @en = main::_sct_entries($wire);
  is( scalar @en, 1, 'one SCT entry parsed' );
  is( $en[0]{log_id_hex}, unpack('H*', $logid), 'log_id_hex extracted' );
  is( $en[0]{hash_alg}, 4, 'hash_alg (sha256) extracted' );
  is( $en[0]{sig_alg},  3, 'sig_alg (ecdsa) extracted' );
  is( $en[0]{signature}, $sig, 'signature bytes extracted' );
}

#--- openssl-backed structural + verification tests --------------------------
my $OSSL = main::find_openssl();
SKIP: {
  skip 'no usable openssl', 1 unless $OSSL;
  my $dir = tempdir( CLEANUP => 1 );
  sub ossl { my @a=@_; main::quiet_run($OSSL,@a)==0 or die "openssl @a: $?"; }
  sub slurp { my $f=shift; open my $h,'<',$f or die $!; binmode $h; local $/; <$h> }
  sub der { my $n=shift; ossl(qw/x509 -in/,"$dir/$n.pem",qw/-outform DER -out/,"$dir/$n.der"); slurp("$dir/$n.der") }

  # issuer (root) + a leaf with NO SCT extension (the precert-equivalent TBS)
  ossl(qw/genrsa -out/, "$dir/ca.key", '2048');
  open my $rc,'>',"$dir/ca.cnf" or die $!;
  print $rc "[req]\ndistinguished_name=dn\n[dn]\n[e]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n"; close $rc;
  ossl(qw/req -x509 -new -key/,"$dir/ca.key",qw/-sha256 -days 3 -subj/,'/CN=CT Test CA','-extensions','e','-config',"$dir/ca.cnf",'-out',"$dir/ca.pem");
  ossl(qw/genrsa -out/, "$dir/leaf.key", '2048');
  ossl(qw/req -new -key/,"$dir/leaf.key",'-subj','/CN=leaf.example','-out',"$dir/leaf.csr");
  open my $lc,'>',"$dir/leaf.ext" or die $!; print $lc "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n"; close $lc;
  ossl(qw/x509 -req -in/,"$dir/leaf.csr",'-CA',"$dir/ca.pem",'-CAkey',"$dir/ca.key",'-set_serial','4242',qw/-sha256 -days 2 -extfile/,"$dir/leaf.ext",'-out',"$dir/leaf.pem");
  my $leaf = der('leaf'); my $ca = der('ca');

  #--- _tbs_without_sct structural: build a leaf WITH a (dummy) SCT ext -------
  # a well-formed SCTList octet string as the extension value
  my $sctlist = do { my $b = mk_sct(1700000000000); pack('n', length $b) . $b };
  my $sctval  = "\x04" . pack('H*', main::_der_len(length $sctlist)) . $sctlist;   # OCTET STRING wrapper
  my $hex     = unpack('H*', $sctval);
  open my $se,'>',"$dir/sleaf.ext" or die $!;
  print $se "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n1.3.6.1.4.1.11129.2.4.2=DER:" . join(':', unpack('(A2)*',$hex)) . "\n"; close $se;
  ossl(qw/x509 -req -in/,"$dir/leaf.csr",'-CA',"$dir/ca.pem",'-CAkey',"$dir/ca.key",'-set_serial','4243',qw/-sha256 -days 2 -extfile/,"$dir/sleaf.ext",'-out',"$dir/sleaf.pem");
  my $sleaf = der('sleaf');

  ok( index($sleaf, pack('H*','2b06010401d679020402')) >= 0, 'built leaf carries the SCT-list extension' );
  my $tbs = main::_tbs_without_sct($sleaf);
  ok( defined $tbs && length $tbs, '_tbs_without_sct returns bytes' );
  is( ord(substr($tbs,0,1)), 0x30, 'stripped TBS is a SEQUENCE' );
  ok( index($tbs, pack('H*','2b06010401d679020402')) < 0, 'SCT OID is gone from the stripped TBS' );
  # DER length header of the stripped TBS matches its actual content length
  {
    my ($t,$hl,$len) = main::_tlv($tbs, 0);
    is( $hl + $len, length $tbs, 'stripped TBS length header is valid DER' );
  }

  #--- _sct_signed_blob structural -------------------------------------------
  my $e = { timestamp => 1700000000000, ext => '', hash_alg => 4, sig_alg => 3 };
  my $blob = main::_sct_signed_blob($leaf, $ca, $e);
  ok( defined $blob, '_sct_signed_blob builds a blob' );
  is( substr($blob,0,2), "\x00\x00", 'blob starts version(0) sigtype(0)' );
  is( substr($blob,10,2), "\x00\x01", 'blob entry_type = precert_entry(1)' );
  # issuer_key_hash == SHA-256 of the issuer SPKI
  is( substr($blob,12,32), Digest::SHA::sha256( main::_spki_from_cert_der($ca) ),
      'blob carries issuer_key_hash = SHA-256(issuer SPKI)' );

  #--- end-to-end signature verification (needs CryptX) ----------------------
  SKIP: {
    eval { require Crypt::PK::ECC; 1 } or skip 'Crypt::PK::ECC (CryptX) not installed', 6;

    # a synthetic CT "log": EC P-256 key; its public SPKI feeds the log list
    ossl(qw/ecparam -name prime256v1 -genkey -noout -out/, "$dir/log.key");
    ossl(qw/pkey -in/, "$dir/log.key", qw/-pubout -outform DER -out/, "$dir/log.pub.der");
    my $logpub = slurp("$dir/log.pub.der");
    my $logid  = Digest::SHA::sha256($logpub);
    my $logid_hex = unpack('H*', $logid);
    my $logb64 = MIME::Base64::encode_base64($logpub, '');

    # sign the real RFC 6962 blob with the log key (ECDSA-SHA256, DER signature)
    open my $bf,'>',"$dir/blob.bin" or die $!; binmode $bf; print $bf $blob; close $bf;
    ossl(qw/dgst -sha256 -sign/, "$dir/log.key", '-out', "$dir/blob.sig", "$dir/blob.bin");
    my $sig = slurp("$dir/blob.sig");

    my $ent = { timestamp => 1700000000000, ext => '', hash_alg => 4, sig_alg => 3,
                log_id => $logid, log_id_hex => $logid_hex, signature => $sig };

    # processed CT log table
    # (in a directory of its own, sealed: the list is read only when the user
    # running the tool cannot write it, see t/131-ref-file-writable.t)
    mkdir "$dir/ref" or die $!;
    my $tsv = "$dir/ref/ct-logs.tsv";
    open my $th,'>',$tsv or die $!; print $th "$logid_hex\t$logb64\tusable\tSynthetic Test Log\n"; close $th;
    main::seal_trust("$dir/ref");

    local $VERIFY_SCT   = 1;
    local $HAVE_PK      = 1;
    local $CT_LOG_LIST  = $tsv;
    local %CT_LOGS_MEM  = ();
    local $CT_LOGS_LOADED = 0;

    is( main::_sct_verify($ent, $leaf, $ca), 'valid',
        'a correctly signed SCT verifies against the log key' );

    # tamper: change the timestamp after signing -> blob differs -> invalid
    my $bad = { %$ent, timestamp => 1700000001000 };
    is( main::_sct_verify($bad, $leaf, $ca), 'invalid',
        'a tampered timestamp fails verification' );

    # wrong issuer -> wrong issuer_key_hash -> invalid
    is( main::_sct_verify($ent, $leaf, $leaf), 'invalid',
        'the wrong issuer fails verification' );

    # issuer absent -> not verified (noissuer)
    is( main::_sct_verify($ent, $leaf, undef), 'noissuer',
        'a missing issuer is reported, not guessed' );

    # unknown log -> nolog
    { local %CT_LOGS_MEM = (); local $CT_LOGS_LOADED = 1;   # loaded but empty
      is( main::_sct_verify($ent, $leaf, $ca), 'nolog', 'an unknown log is reported' ); }

    my ($cls,$lbl) = main::_sct_badge('valid');
    is( $cls, 'st-success', 'valid badge uses the success class' );
  }
}

done_testing();
