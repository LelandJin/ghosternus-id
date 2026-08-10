# ADR 0001: GitHub Pages is the public-key read plane

- Status: Accepted
- Date: 2026-08-10

## Context

Ghosternus needs a small, inspectable first version of a public SSH identity directory. Private keys must remain device-bound, while servers need a stable location for active public keys and revocation metadata. A multi-user write service, account recovery, and Secure Enclave-backed SSH Agent are not part of this registry MVP.

## Decision

Use a public GitHub repository as the auditable source and GitHub Pages as a static, read-only distribution plane.

Every profile contains device metadata and public keys, plus a detached SSH signature made by a profile root key. The build verifies the exact profile bytes, recalculates OpenSSH fingerprints, excludes revoked devices from the `authorized_keys` response, and publishes the original signed evidence beside the generated response.

Consumers pin the root fingerprint during first enrollment. Pages never receives a private key, password, recovery secret, or authentication token.

## Consequences

- The registry can be audited and reproduced from Git history.
- SSH access continues after Pages is unavailable because servers use locally installed keys.
- Pages compromise cannot preserve continuity for a consumer that correctly pins the original root fingerprint.
- Registration and revocation writes are manual until a narrowly scoped write service or GitHub App is added.
- Pages is not the production account backend and must not become one.
- Key installation must replace a managed block rather than append indefinitely, or revocation will be ineffective.
