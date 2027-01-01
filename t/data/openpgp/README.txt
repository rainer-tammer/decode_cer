OpenPGP test fixtures for t/108-openpgp.t
=========================================

Public keys only, with placeholder identities (@acme.com). None of them is in
use anywhere; the secret halves were discarded when the keys were made.

  alice.asc / alice.gpg  Ed25519 (EdDSA legacy) + Cv25519 encryption subkey +
                         Ed25519 signing subkey with back-signature, 2-year
                         expiry, certified by bob (armoured and binary)
  bob.asc                RSA 3072, no expiry
  carol.asc              ECDSA NIST P-256
  dave.asc               ECDSA brainpoolP384r1
  erin.asc               DSA 2048 + ElGamal 2048
  grace.asc              RSA 1024
  heidi.asc              Ed25519, expired 2020-12-31
  ivan.asc               Ed25519, key revoked, second user ID revoked
  legacy.asc             a key as GnuPG 1.x made them around 2000: DSA 1024 +
                         ElGamal 2048, SHA-1 self-signatures, cipher
                         preferences CAST5 / 3DES / IDEA, no key flags, no
                         features, no expiry
  v4-openpgpjs.asc       v4 Curve25519 key made by OpenPGP.js
  v6-curve25519.asc      v6 Ed25519 + X25519 (RFC 9580), no expiry
  v6-curve448.asc        v6 Ed448 + X448, 2-year expiry
  v6-rsa3072.asc         v6 RSA 3072
  rfc9980-mldsa65.asc    v6 ML-DSA-65+Ed25519 with ML-KEM-768+X25519, and a
                         detached signature of the text "Testing" (RFC 9980)
  rfc9980-slhdsa128s.asc the same with SLH-DSA-SHAKE-128s

How they were made: the v4 keys with GnuPG 2.4.4 in batch mode
(--quick-gen-key / --quick-add-key / --quick-revoke-uid, ivan's key revoked by
importing the revocation certificate GnuPG wrote to openpgp-revocs.d,
--faked-system-time for heidi); the v6 keys and v4-openpgpjs.asc with
OpenPGP.js 6.4.0 (generateKey, format 'armored'); legacy.asc packet by packet
with CryptX (the ElGamal subkey's public part from a GnuPG-made key) and then
checked with "gpg --check-sigs". The expected fingerprints in the test come from
GnuPG (v4) and OpenPGP.js (v6), not from decode_cer.

The two rfc9980 files are the sample keys and signatures the authors of RFC 9980
publish with its source (github.com/openpgp-pqc/draft-openpgp-pqc, test-vectors).
