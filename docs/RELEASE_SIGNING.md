# Gateway release signing

Gateway issue #186 follows the runtime's release path, scaled to two static Go
binaries. Per the maintainer's 2026-12-08 ruling, **v1.1.0 is the first signed
binary release**. v1.0.0 remains a signed tag only; it is not moved or backfilled.

## Public authority

- Region: `eu-west-1`.
- Alias: `alias/ori-gateway-release-2026-12`.
- Key ARN: `arn:aws:kms:eu-west-1:825385241658:key/6ab55c74-514a-400a-96e1-092c175efd6e`.
- Spec/usage: `ECC_NIST_EDWARDS25519`, `SIGN_VERIFY`; private key generated inside KMS.
- Algorithm/message: `ED25519_SHA_512`, `RAW`.
- Raw public key (padded Base64): `tqbIdiSNdovHgQ/TFTxkmHczfZxZibzCGblwTxfv8Ww=`.
- Raw public-key SHA-256: `3df4aca5cddca045ce6d78443e6ade3d3e4852b77561622f4c000c8e80e97522`.

Retrieved from the exact key on 2026-12-07. This authority is separate from
runtime release signing and gateway operational identities.

## Access and approval

`ori-gateway-github-release-signer` trusts only GitHub OIDC with audience
`sts.amazonaws.com` and subject
`repo:ori-platform/ori-gateway:environment:release-signing`.
`ori-gateway-release-signer` trusts IAM user Martins with MFA. Both roles have
public-key read and constrained signing access to the exact key; the manual
role also has DescribeKey. The key policy denies signing outside these roles.
Account administrators retain key administration authority.

The signing environment requires AdeGneus or Donkross360, prevents self-review,
disables administrator bypass, and admits only `v*` tags. The temporary `main`
deployment policy was removed on 2026-12-08. Version tags have an active
no-update/no-deletion ruleset with no bypass actors, as an administrator read
it back on 2026-12-13. The preflight checks that the ruleset is active, covers
`refs/tags/v*` with no exclusion, and blocks update and deletion. It cannot
check the bypass list, because GitHub returns `bypass_actors` only to a caller
with write access to the ruleset. A bypass actor added later is therefore
visible only to an administrator's read. Immutable releases are
enabled. These settings and the three `ORI_RELEASE_*` environment variables
were read back during setup. AWS credentials come from short-lived OIDC;
there is no additional GitHub protection-read token or secret.

Before approving signing, the reviewer must independently confirm that the tag
names the intended commit on `main`, that the tagged workflow is the reviewed
release workflow, and that the release notes describe that revision. The
preflight's ancestry check runs from the tagged revision itself. Any verified
tag signature is admitted; the gateway tag creation is restricted to the repository Admin role by a separate
active `v*` creation ruleset. Preflight checks the active creation rule and its tag coverage, but cannot
read its bypass list with the workflow token. Administrators must check that
list; GitHub enforces it. Preflight does not impose an SSH signer allowlist. This does not change runtime protections. Environment approval is the operative human
boundary, not the signature check alone.

## Release path

Only a version-tag push starts the workflow. There is no manual release trigger.
Preflight verifies the annotated tag's signature and embedded name, tag syntax,
checkout identity, ancestry on main, release notes, approval environment and
tag protections. Each job verifies module integrity. Preflight runs the supply-chain
guard before allowing dependent jobs. The guard permits OIDC write access only in the protected
`sign` job and refuses dependency caching in release jobs. Actions are SHA-pinned
and runner hardening matches the gateway's existing CI.

The tagged revision runs the full CI test, formatting, vet, pre-commit, lint,
workflow-policy and race gates before building. Two static Linux targets (`amd64`, `arm64`) are built
twice and compared byte for byte in the same environment. The build date is the
commit date. KMS signs the exact ASCII `SHA256SUMS` bytes with two ordered rows
naming `ori-gateway-VERSION-linux-amd64` and
`ori-gateway-VERSION-linux-arm64`, binding the expected version into the signed
bytes. `SHA256SUMS.sig` is the raw 64-byte Ed25519 signature.

Publication is draft-first. The draft is read with `gh release view --json
assets`, which can find drafts; the published-release-by-tag API is used only
after publication. The exact asset set and downloaded draft bytes are verified
before publication. The published object must then report `immutable: true`.
If it does not, the release is deleted, the signed tag is retained, and the run
fails. This follows the maintainer's chosen runtime model: there can be a short
public exposure before the mutable release is deleted. Deletion cannot undo
prior downloads; the operator must investigate that failure before another
release. Final public downloads are verified again.

Failed drafts remain for inspection. **Delete a failed draft before rerunning**
the workflow to avoid duplicate drafts for the same tag. Inspect it first with
`gh release view TAG --repo ori-platform/ori-gateway --json isDraft,assets`.
Only after confirming it is the failed draft, delete that release with
`gh release delete TAG --repo ori-platform/ori-gateway --yes`. Never use
`--cleanup-tag`, move the tag, or delete a successful immutable release.

## Verify a downloaded release

Obtain the verifier and public anchor from a reviewed source revision. Download
all four assets into one directory, then run:

```sh
python3 scripts/release_checksums.py verify /path/to/downloads --version v1.1.0
/path/to/downloads/ori-gateway-1.1.0-linux-amd64 --version
```

Use the matching arm64 binary on an arm64 host. Requires Python 3 and OpenSSL
with Ed25519 support. Verify the signature and binary digests before execution,
then confirm `--version` reports the intended release and source commit. The
verifier requires the expected version and refuses a signed set naming another
version. This authenticates artifact identity, not release freshness; choose
the expected version from a trusted source.
There is no installer, automatic update or bootstrap script.

## Proof boundary and remaining work

The operator completed the manual MFA challenge on 2026-12-07: the signature
verified and a one-byte mutation was rejected (operator-reported terminal
result). CloudTrail `ori-security-audit` was logging management events with no
source exclusions; storage retention and access controls have not been audited.

Hosted OIDC, protected approval, production signing, immutable publication and
arm64 execution have not been exercised. Emergency-disable/backup procedures
remain to be assigned and verified. A signed binary proves neither deployment
behaviour nor physical authority.

Post-publication verification downloads the immutable public assets in a separate
read-only job and checks their exact set, sizes, signature and version-bound
digests. Only after that succeeds does a separate metadata-only job promote a
final release to Latest; prereleases are never promoted. Verification failure
or failed immutability enforcement opens an incident issue. Setup failures do
not claim an artifact failed verification.

A daily and manually dispatchable audit verifies all published releases and
runs the pinned Go vulnerability scanner against downloaded binaries without
executing them. Drafts are excluded. This audit scope is not a new support
policy. Repeated audit failures append the current failure list and run link to an
existing open incident; operators must
inspect run logs and resolve incidents themselves. These new orchestration
paths are locally tested with simulated GitHub responses; a tagged production
release and a hosted scheduled audit remain unverified.
