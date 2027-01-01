# Publishing `decode_cer` as a pre-built container image

> ## 🚧 UNDER CONSTRUCTION 🚧
>
> **This is a design note for a future release — not yet implemented.** None of the
> workflow, registry publishing, in-image deploy kit, or signing described here is
> wired up in the current build. Section 9 lists the code changes still to be made.
> Do not follow the operator or maintainer runbooks yet; they describe the target
> state, not what ships today.

This document is the complete design and runbook for publishing the `decode_cer`
container to a public registry so operators can **pull a ready-built, signed image**
instead of building it from source.

It is a design note — **nothing here is wired up yet**. Section 9 lists the exact
code changes required; the rest is the target architecture plus the maintainer and
operator runbooks.

## 0. Decisions (locked)

| Question | Decision |
|---|---|
| Registry | **GHCR** — `ghcr.io/rainer-tammer/decode_cer` |
| Configuration / deploy kit | **In-image deploy kit** (extracted by the image itself) |
| Image variants | **One image** (it contains no JRE; the tool needs none) |
| Architectures | **amd64 only** |
| Supply-chain | **cosign signature + SBOM, from the first publish** |

## 1. Why this is mostly packaging, not re-architecture

`decode_cer`'s container is already built for this:

- **The image is stateless.** All site configuration, TLS material and customer CA
  roots live on the host under `/etc/decode_cer` and are bind-mounted into the
  container (read-only for config, see `decode_cer.container`). Nothing
  admin-specific is baked into the image at build time.
- **`make container_configure` already runs *after* deploy, against the host.** It
  edits `/etc/decode_cer/decode_cer.cfg` — it never touches the image. So whether
  the image was built locally or pulled from GHCR is irrelevant to it.

That leaves exactly **two gaps** between "build it yourself" and "pull it":

1. **The image reference** must point at `ghcr.io/...` instead of
   `localhost/decode_cer` (build → push; and the Quadlet `Image=` line).
2. **The deploy kit** (`install.sh`, `configure.sh`, the config templates and the
   Quadlet units) must reach a host that has **no git checkout**. This is what the
   *in-image deploy kit* solves.

Everything else — including `configure.sh` — is unchanged.

## 2. The published image

- **Repository:** `ghcr.io/rainer-tammer/decode_cer`
- **Base:** Red Hat UBI 9 (freely redistributable), **linux/amd64** only.
- **Contents:** unchanged from today's build — the pinned, from-source OpenSSL
  (`OPENSSL_VERSION`, currently 3.5.10, verified against `known_openssl_sha256`), the
  CryptX / `Crypt::Argon2` / X.509 Perl stack, Apache and the app. No JRE: the
  JKS tab works without Java since 1.4.10.
- **Tags per release:**

  | Tag | Meaning |
  |---|---|
  | `:X.Y.Z`, with a level `:X.Y.Z.L` (e.g. `:1.4.12.1`) | Immutable, exact `$VERSION`. **Pin production to the digest of this.** |
  | `:X.Y` (e.g. `:1.4`) | Moving — latest patch of that minor. |
  | `:latest` | Moving — latest release. Convenience only. |
  | `@sha256:…` | The content digest. The only reference that is truly immutable. |

- **OCI labels** (already present in `Containerfile`, extended at publish time):
  `org.opencontainers.image.source` → the GitHub repo, `…​.version` → `$VERSION`,
  `…​.revision` → the commit SHA, `…​.licenses` → `GPL-3.0-or-later`,
  `…​.base.name`/`…​.base.digest` → the pinned UBI9.

The intermediate `localhost/decode_cer-openssl:<ver>` builder image is **not**
published; it exists only as a build stage the final image `COPY --from`s.

## 3. The in-image deploy kit

A host that pulls the image has no `./container` directory, so the image carries its
own deployment kit and can lay it down on demand.

**What's in the kit** (the files `install.sh`/`configure.sh` read from their own
directory today):

```
install.sh              decode_cer.cfg.container     decode_cer.container
configure.sh            decode_cer.env.container     decode_cer-prime.container
ctl                     CONTAINER.install.md         (+ any *.volume / *.network units)
```

(`decode_cer.base.cfg` is image-fixed and already baked in at
`/opt/decode_cer/etc/` — it is **not** part of the host kit.)

**How it's delivered:** the kit is baked into the image at
`/usr/share/decode_cer/deploy/`, and the entrypoint gains one subcommand that copies
it to a mounted directory:

```sh
# extract the deploy kit next to you, then deploy from it exactly as from a checkout
mkdir decode_cer-deploy && cd decode_cer-deploy
podman run --rm -v "$PWD:/out:Z" \
    ghcr.io/rainer-tammer/decode_cer:1.4.12.1 install-assets
sudo ./install.sh          # same install.sh as the source build
```

The entrypoint stays a no-op for the normal case (Apache) and only diverts when the
first argument is `install-assets`:

```sh
# entrypoint.sh (sketch — see §9)
if [ "$1" = "install-assets" ]; then
    dest="${2:-/out}"
    cp -a /usr/share/decode_cer/deploy/. "$dest"/
    echo "Deploy kit written to $dest"
    exit 0
fi
# …existing /run/httpd setup…
exec /usr/sbin/httpd -DFOREGROUND
```

Because the kit comes from the **same image** as the app, the kit version and the
running image can never drift — there is exactly one artifact to track (the image
tag/digest).

## 4. Operator runbook — deploy from the published image

```sh
# 1. (Recommended) verify the image signature before pulling it into service.
#    See §7 for the identity/issuer to pin.
cosign verify \
  --certificate-identity-regexp '^https://github.com/rainer-tammer/decode_cer/\.github/workflows/publish\.ya?ml@refs/tags/[0-9.]+$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/rainer-tammer/decode_cer:1.4.12.1

# 2. Pull (optionally by digest for reproducibility)
podman pull ghcr.io/rainer-tammer/decode_cer:1.4.12.1

# 3. Lay down the deploy kit from the image
mkdir decode_cer-deploy && cd decode_cer-deploy
podman run --rm -v "$PWD:/out:Z" ghcr.io/rainer-tammer/decode_cer:1.4.12.1 install-assets

# 4. Install the service (creates /etc/decode_cer, installs the Quadlet units)
sudo ./install.sh

# 5. Configure the site — THIS IS `make container_configure`, unchanged
sudo ./configure.sh            # SERVER_NAME, proxy, contact, ENABLE_SSH_KEY, …

# 6. Drop in TLS cert + key and any customer CA roots under /etc/decode_cer/…
#    (as per CONTAINER.install.md), then start it:
sudo systemctl daemon-reload
sudo systemctl start decode_cer.service

# 7. Verify
curl -skI https://<host>/cgi-bin/decode_cer.mpl | head -1
```

`configure.sh` behaves exactly as in a source deploy: it seeds
`/etc/decode_cer/decode_cer.cfg` from the kit's `decode_cer.cfg.container` and edits
it in place. Re-run it any time to change settings; it never rebuilds or re-pulls the
image.

**Upgrading** is: `cosign verify` the new tag → `podman pull` it → update the Quadlet
`Image=` (or let `podman auto-update` do it for a moving tag) → `systemctl restart`.
The host config in `/etc/decode_cer` is preserved across upgrades.

## 5. Maintainer runbook — publishing

Two ways to publish; CI is the norm.

**Manual (from a build host):**

```sh
make container                               # build localhost/decode_cer:$VERSION
make container_push REGISTRY=ghcr.io/rainer-tammer   # tag + push :X.Y.Z :X.Y :latest
# then sign + attest by digest (see §7, §8)
```

**CI (the normal path):** push the release tag and let GitHub Actions do it (§6).
This matches the existing release flow (`prepare_release.md` → tag `X.Y.Z` or `X.Y.Z.L`, without a `v`).

## 6. GitHub Actions workflow (`.github/workflows/publish.yml`)

Triggers on the release tag, the bare version number. Builds amd64, runs the test suite, pushes the three
tags, generates an SBOM, and signs — all keyless via the workflow's OIDC identity.

```yaml
name: publish-image
on:
  push:
    tags: ['[0-9]+.[0-9]+.[0-9]+', '[0-9]+.[0-9]+.[0-9]+.[0-9]+']

permissions:
  contents: read
  packages: write        # push to GHCR
  id-token: write        # keyless cosign signing via OIDC

jobs:
  publish:
    runs-on: ubuntu-latest
    env:
      IMAGE: ghcr.io/${{ github.repository }}      # ghcr.io/rainer-tammer/decode_cer
    steps:
      - uses: actions/checkout@v4

      - name: Derive version
        id: v
        run: echo "ver=$GITHUB_REF_NAME" >> "$GITHUB_OUTPUT"

      - name: Build image (amd64)
        run: |
          # build.sh builds localhost/decode_cer:$VERSION (pinned OpenSSL + UBI9)
          ./container/build.sh
          podman tag localhost/decode_cer:${{ steps.v.outputs.ver }} \
                     "$IMAGE:${{ steps.v.outputs.ver }}"

      - name: Test the built image
        run: ./container/test-image.sh "$IMAGE:${{ steps.v.outputs.ver }}"   # see §9

      - name: Log in to GHCR
        uses: redhat-actions/podman-login@v1
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}

      - name: Push tags
        id: push
        run: |
          V=${{ steps.v.outputs.ver }}; MINOR=$(echo "$V" | cut -d. -f1,2)   # 1.4, also for 1.4.12.1
          podman tag  "$IMAGE:$V" "$IMAGE:$MINOR"
          podman tag  "$IMAGE:$V" "$IMAGE:latest"
          podman push "$IMAGE:$V"
          podman push "$IMAGE:$MINOR"
          podman push "$IMAGE:latest"
          DIGEST=$(podman inspect --format '{{index .RepoDigests 0}}' "$IMAGE:$V")
          echo "ref=$DIGEST" >> "$GITHUB_OUTPUT"      # ghcr.io/…@sha256:…

      - name: Install cosign + syft
        uses: sigstore/cosign-installer@v3
      - uses: anchore/sbom-action/download-syft@v0

      - name: SBOM (SPDX JSON)
        run: syft "${{ steps.push.outputs.ref }}" -o spdx-json > sbom.spdx.json

      - name: Sign + attest (keyless, by digest)
        env: { COSIGN_YES: "true" }
        run: |
          cosign sign "${{ steps.push.outputs.ref }}"
          cosign attest --type spdxjson --predicate sbom.spdx.json \
                        "${{ steps.push.outputs.ref }}"

      - name: Attach SBOM to the GitHub release
        uses: softprops/action-gh-release@v2
        with: { files: sbom.spdx.json }
```

Notes:
- **Sign by digest**, never by a moving tag — `steps.push.outputs.ref` is the
  `@sha256:…` reference, so the signature can't be pointed at different content later.
- GitHub Actions provenance/attestation (`actions/attest-build-provenance`) can be
  added as a second attestation if you want SLSA provenance on top of the signature.
- The OpenSSL-from-source stage makes the build a few minutes long; that's expected
  and happens once per release.

## 7. Signing & verification (cosign, keyless)

**Signing** happens in CI with no long-lived key: cosign gets a short-lived
certificate from Sigstore bound to the workflow's OIDC identity
(`https://github.com/rainer-tammer/decode_cer/.github/workflows/publish.yml@refs/tags/X.Y.Z`),
and the signature + certificate go to the Rekor transparency log and the registry.

**Operators verify** with the identity + issuer (see the command in §4). Publish that
exact `cosign verify` invocation in `CONTAINER.install.md` so operators can copy it.
Pin production to the **digest** the verify step confirmed.

There is no private key for you to store or rotate — the trust root is "this image
was built by *this* GitHub workflow in *this* repo."

## 8. SBOM

`syft` produces an SPDX-JSON bill of materials (every RPM, every CPAN module, the
OpenSSL build), attached two ways:

- As a **cosign attestation** on the image digest (`cosign attest … --type spdxjson`),
  verifiable with `cosign verify-attestation`.
- As a file on the **GitHub release**, for humans.

Operators (or a scanner) can pull and inspect it:

```sh
cosign verify-attestation --type spdxjson \
  --certificate-identity-regexp '…publish…' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/rainer-tammer/decode_cer:1.4.12.1 | jq -r '.payload' | base64 -d | jq .
```

This is where the pinned OpenSSL version shows up as a verifiable claim, not just a
build-time detail.

## 9. Changes required in the repo (to implement later — no code yet)

| File | Change |
|---|---|
| `container/build.sh` | Keep the local `localhost/decode_cer:$VERSION` build. Add opt-in push: a `REGISTRY=` knob (and/or `PUSH=1`) that tags `…/decode_cer:$VERSION` and `podman push`es it. Default behaviour unchanged. |
| `container/Containerfile` | `COPY` the deploy kit into `/usr/share/decode_cer/deploy/`. Extend the `LABEL` block with `source` / `revision` / `licenses` / `base.*` (revision/base via `--build-arg`). |
| `container/entrypoint.sh` | Add the `install-assets [dest]` subcommand (copy `/usr/share/decode_cer/deploy/.` → dest, then exit) ahead of the `exec httpd` path. |
| `container/install.sh` | Point the image check/pull at `ghcr.io/…` (overridable), instead of assuming a local `localhost/decode_cer` build. The kit it reads is the one `install-assets` just wrote, so its `$HERE`-relative logic is unchanged. |
| `container/decode_cer.container`, `…-prime.container` | `Image=ghcr.io/rainer-tammer/decode_cer:1.4.12.1` (digest-pinnable). Optionally add `AutoUpdate=registry` for a moving tag. Keep a documented `localhost/…` override for source builds. |
| `container/test-image.sh` (new) | A thin smoke test used by CI (and `make container` locally): run the image, hit `?rwprobe=1` and the home page, assert HTTP 200 and the expected RW/RO paths. |
| `Makefile.PL` | A `container_push` target wrapping `build.sh` + the push knobs. |
| `.github/workflows/publish.yml` (new) | The workflow in §6. |
| `MANIFEST` | Add the new `container/test-image.sh` (and keep the deploy-kit files, which already ship). The workflow lives under `.github/`, which `MANIFEST.SKIP` excludes from the dist — that's fine, it belongs to the repo, not the tarball. |
| `CONTAINER.install.md` | Add an "**Option B — pull the published image**" section (the §4 runbook) alongside the existing build-from-source option, and the `cosign verify` command. |
| `make doc` / `MANIFEST` | Wire `CONTAINER.publish.md` into `make doc` (twin) and ship it, or keep it maintainer-only like `prepare_release.md`. Recommendation: ship it — operators benefit from §4, §7. |

None of these change the application (`decode_cer.mpl`) or how the service runs; they
are packaging and supply-chain only.

## 10. Versioning & digest pinning

- `$VERSION` in `decode_cer.mpl` stays the single source of truth; the image tag is
  derived from it (as `build.sh` already does).
- **Production pins the digest** (`Image=ghcr.io/…@sha256:…`), obtained from the
  signed `:X.Y.Z` tag after `cosign verify`. Moving tags (`:X.Y`, `:latest`) are for
  convenience and `podman auto-update`, not for locked deployments.
- One tag per released version, mirroring the CHANGELOG. No `:latest`-only releases.

## 11. Security considerations

- **No secrets in the image.** Config, TLS keys and CA roots are host-side under
  `/etc/decode_cer`; the image is inert without them. (The release hygiene check
  already greps the app/container tree for customer domains and secrets.)
- **Public attack surface awareness.** The image is a cert/key *toolbox*; the SSH
  Key-tools and online checks are HTTPS-gated and off or on per host config, not per
  image. Publishing the image exposes no site and no data.
- **Provenance.** Signature + SBOM + the pinned UBI9 base and pinned OpenSSL give a
  verifiable chain from "a tagged commit in this repo" to "the bytes you run."
- **Redistribution.** UBI9 is freely redistributable; GPL-3.0 source is the repo.

## 12. Rollout checklist (ordered)

1. Create the GHCR package (first push creates it) and set its visibility **public**;
   link it to the repo.
2. `build.sh`: add the `REGISTRY=`/`PUSH=` knobs and a `container_push` target.
3. Bake the deploy kit into the image (`Containerfile` COPY) and add the
   `install-assets` entrypoint subcommand.
4. Point the Quadlet units + `install.sh` at the GHCR image (digest-pinnable), keep a
   `localhost/…` override for source builds.
5. Add `test-image.sh` and the `publish.yml` workflow (build → test → push → SBOM →
   sign), with `id-token: write` + `packages: write`.
6. Add the `cosign verify` command and the "Option B — pull" runbook to
   `CONTAINER.install.md`; decide whether to ship `CONTAINER.publish.md`.
7. Cut the next release tag; let CI publish. **Validate on a clean host with no
   checkout:** `cosign verify` → pull → `install-assets` → `install.sh` →
   `configure.sh` → start → `?rwprobe=1` green.
8. Document the published image and the verify command in the README.

---

*This is a design note for a future release. `$VERSION` is unchanged; no build or
application code has been modified.*
