# Ghosternus ID

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)

Ghosternus ID is an experimental, read-only directory of signed SSH public-key profiles. It gives Ghosternus a stable URL for discovering a user's active device keys while keeping every private key on the device that created it.

The first published profile is deliberately non-operational: the demo private keys were destroyed after the fixture was signed, so they cannot authenticate to any server.

## Public endpoints

After GitHub Pages deploys:

- Directory: `https://lelandjin.github.io/ghosternus-id/`
- Active demo keys: `https://lelandjin.github.io/ghosternus-id/u/demo.keys`
- Signed demo profile: `https://lelandjin.github.io/ghosternus-id/u/demo.json`
- Root key and detached signature: `https://lelandjin.github.io/ghosternus-id/u/demo/`

Inspect a key response before installing it:

```sh
curl --fail --silent --show-error --location \
  https://lelandjin.github.io/ghosternus-id/u/demo.keys
```

Do not repeatedly append this response to `~/.ssh/authorized_keys`. A Ghosternus-managed installer should atomically replace a marked block so a revoked device is actually removed.

## Trust model

- GitHub contains public material only: profiles, public keys, fingerprints, and detached signatures.
- Each `profile.json` is signed with the profile's root key under the SSH signature namespace `ghosternus-id-profile-v1`.
- The build rejects malformed fields, unsafe handles, duplicate keys, fingerprint mismatches, unsupported algorithms, altered signatures, and unexpected files.
- A server or Ghosternus client must pin the root fingerprint during enrollment. The self-signature proves continuity only after that initial trust decision.
- GitHub Pages is the distribution plane, not an authentication or secret-storage service.

This repository does not yet implement account registration, automatic writes, Secure Enclave key generation, or the Ghosternus SSH Agent. Those belong to the next client/backend phases.

## Profile layout

```text
profiles/<handle>/
├── profile.json
├── profile.json.sig
└── root.pub
```

The JSON contract is published in [`schema/profile.schema.json`](schema/profile.schema.json). The executable validator in `src/registry.mjs` is authoritative for builds.

To sign an updated profile with a protected root key stored outside this repository:

```sh
ssh-keygen -Y sign \
  -f /secure/path/to/root-key \
  -n ghosternus-id-profile-v1 \
  profiles/<handle>/profile.json
```

Never add that private root key or a device private key to this repository.

## Local verification

Requires Node.js 20 or later and OpenSSH with `ssh-keygen -Y` support.

```sh
npm test
npm run build
```

The build writes a disposable static site to `dist/`. GitHub Actions repeats the tests and signature validation before every Pages deployment.

## Security reports

Do not disclose private keys, tokens, or exploitable details in a public issue. Use this repository's private vulnerability reporting form instead.

## License

Released under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`LicenseRef-MITNC-1.0`).
