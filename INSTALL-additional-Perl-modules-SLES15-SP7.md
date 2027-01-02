# Installing the Perl prerequisites on SLES 15 SP7 from a repository

`decode_cer` needs two Perl modules that SUSE does not ship for SLES 15 SP7:

```
Warning: prerequisite Crypt::OpenSSL::X509 0 not found.
Warning: prerequisite Crypt::X509 0 not found.
```

This document describes how to install both as RPM packages from the openSUSE
Build Service (OBS) project `devel:languages:perl` instead of building them
with `cpan`.

One further module, `Crypt::Argon2`, is needed **only** for the optional SSH
Key-tools (encrypted PuTTY PPK v3 files). It needs no repository workaround — a plain
`cpanm Crypt::Argon2` builds it — and is covered in its own section at the end
(*Optional: Crypt::Argon2*), with Rocky/RHEL notes.

Tested on 2026-12-05 with SLES 15 SP7, x86_64, `decode_cer` 1.4.6.

> **These specifics are a snapshot.** The RPM versions, the repository
> signing-key fingerprint and its dates, and the exact dependency version
> numbers quoted below were current on the test date (2026-12-05) and drift over
> time as the OBS project rebuilds packages and rotates its project key. They are
> kept for provenance and to help you recognise what you see — the procedure does
> not depend on the exact values.

## Summary

```
zypper ar -f https://download.opensuse.org/repositories/devel:/languages:/perl/SLE_15_SP7/ devel_languages_perl
zypper in --from devel_languages_perl perl-Convert-ASN1 perl-Crypt-OpenSSL-X509 perl-Crypt-X509
#   -> accept the repository key
#   -> answer "2" to the dependency problem (see step 3)
zypper mr -d devel_languages_perl
```

All commands must be run as `root`.

## Background

| Perl module            | RPM package               | Version in OBS (2026-12-05) |
|------------------------|---------------------------|-----------------------------|
| `Crypt::OpenSSL::X509` | `perl-Crypt-OpenSSL-X509` | 2.1.5-150700.1.1 (x86_64)   |
| `Crypt::X509`          | `perl-Crypt-X509`         | 0.550.0-150700.4.1 (noarch) |
| `Convert::ASN1`        | `perl-Convert-ASN1`       | 0.370.0-150700.2.1 (noarch) |

`Convert::ASN1` is a dependency of both modules. SLES 15 SP7 ships
`perl-Convert-ASN1` 0.27 in the Basesystem module, which is too old for
`Crypt::OpenSSL::X509` 2.x (needs 0.33 or newer). It therefore has to come
from the OBS repository as well.

Neither of the two modules was found in these SLES 15 SP7 repositories:
Basesystem, Containers, Desktop Applications, Development Tools, Legacy,
Server Applications, the SLES product repository, and SUSE Package Hub.

## Step 1: Check whether the packages are available by now

```
zypper se --provides 'perl(Crypt::OpenSSL::X509)' 'perl(Crypt::X509)'
```

If this lists packages from a SUSE repository, install those and skip the rest
of this document. If it prints `No matching items found.`, continue.

## Step 2: Add the OBS repository

The URL and the alias are two separate arguments. Mind the space between them.

```
zypper ar -f \
  https://download.opensuse.org/repositories/devel:/languages:/perl/SLE_15_SP7/ \
  devel_languages_perl
```

Do not set a priority with `-p`. The repository is disabled again in step 4,
so it does not need to be ranked against the SUSE repositories.

## Step 3: Install the packages

```
zypper in --from devel_languages_perl perl-Convert-ASN1 perl-Crypt-OpenSSL-X509 perl-Crypt-X509
```

`--from` makes zypper take all three packages from the OBS repository,
including `perl-Convert-ASN1`, which also exists in an older version in the
SLES Basesystem module.

zypper asks two questions.

### 3a: Repository signing key

```
New repository or package signing key received:

  Repository:       devel_languages_perl
  Key Fingerprint:  E362 93D8 346F 4304 83C7 21E2 C81E 0C59 B0CA 3E51
  Key Name:         devel:languages:perl OBS Project <devel:languages:perl@build.opensuse.org>
  Key Algorithm:    RSA 4096
  Key Created:      Thu Sep 25 14:41:11 2025
  Key Expires:      Sat Dec  4 13:41:11 2027

Do you want to reject the key, trust temporarily, or trust always? [r/t/a/?] (r):
```

Compare the fingerprint. The one above was valid on 2026-12-05; OBS project
keys are renewed from time to time, so a different fingerprint after the
expiry date is expected.

- `t` trusts the key for this run only. This is enough for a one-off install.
- `a` imports the key permanently.

With `t`, rpm prints one `NOKEY` warning per package during installation:

```
warning: ...perl-Crypt-OpenSSL-X509-2.1.5-150700.1.1.x86_64.rpm: Header V3 RSA/SHA256 Signature, key ID b0ca3e51: NOKEY
```

This is harmless. zypper has already verified the signatures; the warning only
says that the key is not in the rpm keyring.

### 3b: Dependency problem

```
Problem: 1: nothing provides 'perl(Convert::ASN1) >= 0.330' needed by the to be installed perl-Crypt-OpenSSL-X509-2.1.5-150700.1.1.x86_64
 Solution 1: do not install perl-Crypt-OpenSSL-X509-2.1.5-150700.1.1.x86_64
 Solution 2: break perl-Crypt-OpenSSL-X509-2.1.5-150700.1.1.x86_64 by ignoring some of its dependencies

Choose from above solutions by number or cancel [1/2/c/d/?] (c):
```

Answer `2`.

This is a packaging inconsistency in the OBS build, not a real missing
dependency:

- `perl-Crypt-OpenSSL-X509` requires `perl(Convert::ASN1) >= 0.330`.
- `perl-Convert-ASN1` 0.370.0 provides `perl(Convert::ASN1) = 0.37`.
- RPM compares version segments as integers, so `37 < 330` and the check
  fails. Perl compares the same numbers as decimals, so `0.37 >= 0.33` and the
  module loads without complaint.

You can confirm the provide with:

```
zypper info -r devel_languages_perl --provides perl-Convert-ASN1
```

zypper then shows the transaction. Confirm with `y`:

```
The following 4 NEW packages are going to be installed:
  perl-Convert-ASN1 perl-Crypt-OpenSSL-X509 perl-Crypt-X509 perl-Time-Local

The following 4 packages have no support information from their vendor:
  perl-Convert-ASN1 perl-Crypt-OpenSSL-X509 perl-Crypt-X509 perl-Time-Local
```

`perl-Time-Local` is pulled in automatically as a dependency.

## Step 4: Disable the repository

```
zypper mr -d devel_languages_perl
```

`devel:languages:perl` is a rolling development project with several thousand
Perl packages. Leaving it enabled lets later `zypper in` calls pick Perl
packages from it instead of from SUSE.

## Step 5: Verify

```
perl -MConvert::ASN1 -MCrypt::OpenSSL::X509 -MCrypt::X509 \
  -e 'print "$Convert::ASN1::VERSION $Crypt::OpenSSL::X509::VERSION $Crypt::X509::VERSION\n"'
```

This must print three version numbers and no error. Then, in the `decode_cer`
source directory:

```
perl Makefile.PL
```

The two `prerequisite ... not found` warnings must be gone.

## Side effects on the system

- **No SUSE support.** The four packages come from an openSUSE community
  project. zypper lists them as having no support information.
- **`zypper verify` reports an unmet dependency** for
  `perl-Crypt-OpenSSL-X509`, because of the ignored check from step 3b. Do not
  let it "repair" this by removing the package.
- **`Time::Local` is replaced system-wide.** `perl-Time-Local` 1.35 installs
  into `vendor_perl`, which precedes the core library directory in `@INC`.
  Every Perl script on the host now loads this version instead of the one
  bundled with the system Perl. The `timelocal`/`timegm` interface is the
  same.
- **`Convert::ASN1` is newer than the SLES version.** Other software using it
  (for example `perl-ldap`) runs against 0.37 instead of 0.27. If the SLES
  package `perl-Convert-ASN1` 0.27 is already installed, `--from` replaces it
  with the OBS build and zypper shows this as a vendor change. This case was
  not exercised on the test system, where the package was not installed
  before.

## Updating later

The packages receive no updates while the repository is disabled. To update
them:

```
zypper mr -e devel_languages_perl
zypper up perl-Convert-ASN1 perl-Crypt-OpenSSL-X509 perl-Crypt-X509 perl-Time-Local
zypper mr -d devel_languages_perl
```

If the dependency problem from step 3b appears again, answer `2` again.

## Removing everything again

```
zypper rm perl-Crypt-OpenSSL-X509 perl-Crypt-X509 perl-Convert-ASN1 perl-Time-Local
zypper rr devel_languages_perl
```

Check the removal summary before confirming: if other installed packages
depend on `perl-Convert-ASN1`, zypper lists them for removal too. In that
case, keep `perl-Convert-ASN1` out of the `zypper rm` command.

## Other SLES 15 service packs

The OBS project also publishes `SLE_15_SP5` and `SLE_15_SP6` targets under the
same base URL. Replace `SLE_15_SP7` in the repository URL accordingly. These
were not tested, and the package versions and the dependency problem may
differ.

## Alternative without the ignored dependency

To keep the RPM database free of the unmet dependency, install only
`perl-Convert-ASN1` and `perl-Crypt-X509` from the repository and build the
third module from CPAN:

```
zypper in gcc make libopenssl-devel
cpan Crypt::OpenSSL::X509
```

On a stock SLES 15 SP7 box `libopenssl-devel` (OpenSSL 3.x headers) conflicts
with the already-installed `libopenssl-1_1-devel`. Accept the removal of
`libopenssl-1_1-devel` (zypper "Solution 1"): only the 1.1 dev headers go, the
1.1 runtime libraries stay, and the XS module then builds against the 3.x
headers that match the system OpenSSL. The same prerequisite covers the
optional XS module `Crypt::OpenSSL::PKCS12`; see the SLES notes in `README.md`.

## Optional: a newer CryptX (SSH Key-tools, OpenPGP, JWT)

`CryptX` (the `Crypt::PK::*`, `Crypt::Mode::CBC`, ... modules) is required for the
optional **SSH Key-tools** (`ENABLE_SSH_KEY = 1`) &ndash; decoding, generating and
converting SSH keys is done entirely with CryptX. SLES 15 SP7 already ships
`perl-CryptX`, but the stock build is **too old** for the SSH Key-tools, so
`make test` skips `t/97-sshkey.t` with *"CryptX (Crypt::PK::* / Crypt::Mode::CBC /
...) not installed"* and the SSH tiles stay hidden. **CryptX 0.093** (RPM
`perl-CryptX-0.93.0`) or newer fixes it.

The **OpenPGP Key-tools** tile (`ENABLE_OPENPGP`, on by default) uses
CryptX too. It needs only `Crypt::Digest` to appear, so it also runs on an older
build; a signature whose algorithm that build lacks (Ed448, for example) is then
shown as *not checked*. The **JWT / JWS** tile (`ENABLE_JWT`, on by default)
needs `Crypt::PK::RSA` and `Crypt::PK::ECC` and, for EdDSA tokens,
`Crypt::PK::Ed25519` / `Crypt::PK::Ed448`; an EdDSA token is shown as *not
checked* when the build lacks them. CryptX 0.093 covers every algorithm both
tiles verify.

### SLES 15 SP7

The newer build is in **SUSE Package Hub** / the `devel:languages:perl` OBS
project (the same one used above). Ask zypper first &ndash; it reports the update
candidate and its exact RPM name:

```
zypper install perl-CryptX
#   -> 'perl-CryptX' is already installed, but an update candidate from
#      devel:languages:perl is offered, e.g.
#      perl-CryptX-0.93.0-150700.1.1.x86_64
```

Then install that candidate explicitly. It is a **vendor change**
(`openSUSE` -> `obs://build.opensuse.org/devel:languages:perl`), which zypper asks
you to confirm:

```
zypper install perl-CryptX-0.93.0-150700.1.1.x86_64
#   -> accept the vendor change (openSUSE -> devel:languages:perl)
```

The exact RPM release (`-150700.1.1`) may differ as the repository is updated;
take the name zypper offers. Verify:

```
perl -MCryptX -e 'print "CryptX $CryptX::VERSION OK\n"'
```

Re-run `make test`: `t/97-sshkey.t` now runs instead of being skipped.

## Optional: Crypt::Argon2 (SSH Key-tools, PuTTY PPK v3)

`Crypt::Argon2` is needed **only** for the optional **SSH Key-tools**
(`ENABLE_SSH_KEY = 1`) when writing or reading a **PuTTY PPK v3** file with a
passphrase (the Argon2 KDF). Without it the tool still runs: an encrypted v3
request degrades to a v2-encrypted `.ppk`, and an encrypted v3 file is shown
with its public half only. You only need this if you enable that feature and
work with encrypted PPK v3 files.

Unlike the two modules above, it needs **no OBS repository and no system Argon2
package**: the CPAN distribution **bundles its own copy of libargon2** and
compiles it privately, so it builds with nothing more than a C toolchain. No
`libargon2`/`libargon2-devel` has to be installed.

### SLES 15 SP7

Unlike CryptX, there is **no `perl-Crypt-Argon2` RPM** in the SLES 15 SP7 repos
(including SUSE Package Hub and the `devel:languages:perl` OBS project) &ndash;
`zypper install perl-Crypt-Argon2` reports *"Package 'perl-Crypt-Argon2' not
found"*. Install it from CPAN instead, which is confirmed to build cleanly:

```
zypper in gcc make            # C toolchain, if not already present
cpanm Crypt::Argon2
```

`cpanm` pulls the build-time prerequisite (`Dist::Build`) in automatically. If
`cpanm` itself is missing, SUSE ships `perl-App-cpanminus` in the same
`devel:languages:perl` OBS repository used above (see `README.md`).

Verify:

```
perl -MCrypt::Argon2 -e 'print "Crypt::Argon2 $Crypt::Argon2::VERSION OK\n"'
```

### Rocky / RHEL (and other EL clones)

The same CPAN build works there too:

```
dnf install gcc make perl-devel perl-App-cpanminus   # perl-App-cpanminus is in EPEL
cpanm Crypt::Argon2
```

If you prefer a distribution RPM over a CPAN build, enable EPEL and check
whether it carries the module for your release — it is packaged for Fedora and
EPEL, though the exact availability varies by EL version:

```
dnf install epel-release
dnf install perl-Crypt-Argon2        # name/availability may vary by EL release
```

Either route installs the same module; the `cpanm` build is the portable
fallback when no RPM is available. Because the distribution bundles libargon2,
neither route needs a separate system Argon2 library.
