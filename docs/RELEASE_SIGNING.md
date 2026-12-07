# Gateway release signing

Gateway issue #186 defines the signed-release path. This document records the
new authority and the implementation's current proof boundary.

## Public authority

- Region: `eu-west-1`.
- Alias: `alias/ori-gateway-release-2026-12`.
- Key ARN: `arn:aws:kms:eu-west-1:825385241658:key/6ab55c74-514a-400a-96e1-092c175efd6e`.
- Spec/usage: `ECC_NIST_EDWARDS25519`, `SIGN_VERIFY`; private key generated inside KMS.
- Algorithm/message: `ED25519_SHA_512`, `RAW`.
- Raw public key (padded Base64): `tqbIdiSNdovHgQ/TFTxkmHczfZxZibzCGblwTxfv8Ww=`.
- Raw public-key SHA-256: `3df4aca5cddca045ce6d78443e6ade3d3e4852b77561622f4c000c8e80e97522`.

Retrieved from the exact key on 2026-12-07. This key is separate from runtime
release signing and from gateway operational identities.

## Access and approval

`ori-gateway-github-release-signer` trusts only GitHub OIDC with audience
`sts.amazonaws.com` and subject
`repo:ori-platform/ori-gateway:environment:release-signing`.
`ori-gateway-release-signer` trusts IAM user Martins with MFA. Both roles have
public-key read and constrained signing access to the exact key; the manual
role also has DescribeKey. The key policy explicitly denies signing outside
these two roles. Account administrators retain key administration authority.

The signing environment requires AdeGneus or Donkross360, prevents self-review,
disables administrator bypass, and admits `v*` tags plus reviewed `main` tooling for existing-tag releases. Version tags have an
active no-update/no-deletion ruleset with no bypass actors. Immutable releases
are enabled. These settings and the three `ORI_RELEASE_*` environment variables
were read back on 2026-12-07. CloudTrail `ori-security-audit` was logging
management events with no management-source exclusions; storage retention and
access controls have not yet been audited for this ceremony.

## Release path

The tag-triggered workflow checks the annotated tag's verified signature,
tag syntax, checked-out commit, ancestry on main, reviewed notes, approval
environment and tag rules before proceeding. Tests precede builds. Two static
Linux targets (`amd64`, `arm64`) are built twice and compared byte for byte.
The build date is the commit date. The workflow signs the exact ASCII
`SHA256SUMS` bytes, with two ordered rows naming the binaries, using KMS.
`SHA256SUMS.sig` is the raw 64-byte detached Ed25519 signature.

Artifacts are published draft-first. The draft's complete asset set is checked
and downloaded for verification before publication. The published release must
report immutability or the release is removed while retaining the burned tag.
The final public downloads are verified again. A failed draft remains for
inspection; reruns do not overwrite it or its assets.

Signing and publication require a successful administrative read confirming
repository immutability. Disabled, unknown or unreadable settings stop before
publication. Because the ordinary workflow token cannot perform that read,
configure repository secret `ORI_RELEASE_PROTECTION_READ_TOKEN` with a
short-lived, fine-grained credential limited to this repository and the read
permissions needed for administration, environments and rulesets. It must have
no write permissions. The secret has not yet been configured. Never put an
administrator's broad personal token in this secret. A GitHub App providing
equivalent read-only access is preferable for a durable automation setup.

`workflow_dispatch` takes a required `release_tag` and a `publish` boolean
(default false). It runs only from `main`; other workflow branches are refused.
The only admitted manual backfill is `v1.0.0`, whose source checkout is pinned
directly to `e75a9646425d67757a67b45086cf119fa1a857cd` in the workflow.
Other historical releases need an explicit reviewed addition. Tag-push builds
use the triggering commit directly. Neither source checkout consumes an
unconstrained dispatch input or a computed job-output revision.
The signed tag is resolved once, checked as an ancestor of main, and its exact
commit is passed to separate source checkouts for tests and builds. Signing and
publication re-resolve the tag and refuse a changed identity. `publish=false`
stops before signing. `publish=true` requests the protected approval environment;
it never removes the required reviewer. A dry run does not prove production
OIDC assumption, approval, KMS signing or public artifact delivery.

## Verify a downloaded release

Obtain this script and its public anchor from a reviewed source revision.
Download all four release assets into one directory, then run:

```sh
python3 scripts/release_checksums.py verify /path/to/downloads
```

Requires Python 3 and OpenSSL with Ed25519 support. Verification checks the
signature and each binary digest; checksums alone do not authenticate a release.
Do not execute downloaded binaries before verification succeeds. There is no
installer, auto-update or bootstrap script in this release path.

## Proof and outstanding gates

- Manual MFA challenge completed by the operator on 2026-12-07: signature verified and one-byte mutation rejected (operator-reported terminal result).
- GitHub OIDC signing through the protected environment.
- Reviewed release workflow execution and immutable public delivery.
- Assignment and verification of emergency-disable/backup procedures.
- Deployment or hardware qualification; a signed binary is not deployment proof.

## Existing v1.0.0 tag

At implementation time `v1.0.0` already names
`e75a9646425d67757a67b45086cf119fa1a857cd`, before this workflow exists, and
that revision has no `docs/releases/v1.0.0.md`. Adding a workflow to main does
not retroactively run it for this tag. Never move or recreate that signed tag.
The manual workflow builds this existing tag using reviewed tooling from main.
After this change merges, run a build-only check first:

```sh
gh workflow run release.yml --ref main -f release_tag=v1.0.0 -f publish=false
```

Inspect the run and binary provenance. Once the maintainer approves publication:

```sh
gh workflow run release.yml --ref main -f release_tag=v1.0.0 -f publish=true
```

The protected signing job still needs an independent reviewer. The environment
also permits `main` so that this reviewed backfill workflow can reach that job;
no other branch policy is admitted by preflight. This tooling is not itself
included in the tagged gateway binary. The tag remains unchanged.
