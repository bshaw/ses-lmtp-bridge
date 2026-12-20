# ses-lmtp-bridge

Delivers Amazon SES inbound mail (stored in S3, announced through SNS/SQS) to an LMTP server such as Dovecot.

**Status: early pre-release (0.x).** It runs, and it's ready for early adopters, but expect bugs. Pin the image
by digest, read the changelog before you update (a breaking change bumps the minor version until 1.0), and please
report what you find in an [issue](https://github.com/bshaw/ses-lmtp-bridge/issues/new/choose). To deploy it,
follow the [usage guide](docs/usage.md). See [NOTICE.md](NOTICE.md) for the project this grew from.

> **Post-quantum only.** Every connection ses-lmtp-bridge makes (to AWS and to your LMTP server) uses TLS 1.3
> with hybrid ML-KEM key exchange, and there is deliberately no way to turn this off, because mail captured in
> transit today could be decrypted once quantum computers mature ("harvest now, decrypt later"). If your LMTP
> server, proxy or network path can't negotiate ML-KEM (for example Dovecot built against OpenSSL older than 3.5,
> or a TLS-intercepting proxy), the bridge won't connect, and we won't add a bypass.
>
> The only plain-HTTP traffic is what AWS and operators require by design: the link-local AWS credential
> endpoints (instance metadata and container credentials), and the bridge's own `/metrics` and `/healthz`
> endpoints, which carry no mail and belong on a private network.

## Verify a release

Each release publishes one multi-arch image (linux/amd64 and linux/arm64) at `ghcr.io/bshaw/ses-lmtp-bridge`,
tagged `vX.Y.Z`, `vX.Y` and `vX`. Releases are built and signed by GitHub Actions on `main`, with no long-lived
keys. Use the digest from the release's `image.txt` (or its notes), not a tag: tags can move, digests can't.
These commands need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3 or later and the
[GitHub CLI](https://cli.github.com/) 2.97.0 or later (earlier versions match `--signer-workflow` too loosely).

Every release is signed by the same workflow, so the signature alone would also accept an older release's
image. Pin it to the commit the version's tag points at: release tags can't be moved or deleted.

```sh
image=ghcr.io/bshaw/ses-lmtp-bridge@sha256:...   # from image.txt
commit=$(gh api repos/bshaw/ses-lmtp-bridge/git/ref/tags/vX.Y.Z --jq .object.sha)

# The signature: made by the release workflow on main, from that commit.
cosign verify \
  --certificate-identity https://github.com/bshaw/ses-lmtp-bridge/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-sha "$commit" \
  "$image"

# The build provenance (SLSA), from the same workflow and commit.
gh attestation verify "oci://$image" --repo bshaw/ses-lmtp-bridge \
  --signer-workflow bshaw/ses-lmtp-bridge/.github/workflows/release.yml --source-ref refs/heads/main \
  --source-digest "$commit"

# The release itself is immutable: its tag and assets can't change after publishing.
gh release verify vX.Y.Z --repo bshaw/ses-lmtp-bridge
gh release download vX.Y.Z --repo bshaw/ses-lmtp-bridge --dir release
gh release verify-asset vX.Y.Z release/SHA256SUMS --repo bshaw/ses-lmtp-bridge
(cd release && sha256sum -c SHA256SUMS)
```

Each platform image has an SPDX SBOM, attached to the release (`ses-lmtp-bridge-linux-amd64.spdx.json`,
`ses-lmtp-bridge-linux-arm64-v8.spdx.json`, and one for the index) and attested to the image's digest. To check
one, find the platform image's digest in the index (for example
`skopeo inspect --raw "docker://$image" | jq '.manifests[] | {digest, platform}'`), then run the
`gh attestation verify` command above (with `--source-digest`) on `oci://ghcr.io/bshaw/ses-lmtp-bridge@<that digest>` with
`--predicate-type https://spdx.dev/Document/v2.3`.

The build is reproducible: the release workflow builds the image twice, on amd64 and arm64 runners, and
publishes only if the digests match. To rebuild it yourself, with the Go version in `go.mod`, fetch only the
commit the tag points at. Leave the tags out: Go stamps the binary with the module version, which it reads from
a tag on the commit, and the release was built before its tag existed.

```sh
commit=$(gh api repos/bshaw/ses-lmtp-bridge/git/ref/tags/vX.Y.Z --jq .object.sha)
git init ses-lmtp-bridge && cd ses-lmtp-bridge
git fetch --depth 1 --no-tags https://github.com/bshaw/ses-lmtp-bridge.git "$commit"
git checkout FETCH_HEAD
VERSION=vX.Y.Z KO_DOCKER_REPO=ghcr.io/bshaw/ses-lmtp-bridge \
  scripts/ko build --bare --push=false --oci-layout-path /tmp/oci ./cmd/ses-lmtp-bridge
jq -r '.manifests[0].digest' /tmp/oci/index.json   # the digest in the release's image.txt
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately as described in [SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE).
