import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, parse, resolve, sep } from "node:path";

const allowedAlgorithms = new Set([
  "ecdsa-sha2-nistp256",
  "sk-ecdsa-sha2-nistp256@openssh.com",
  "sk-ssh-ed25519@openssh.com",
  "ssh-ed25519",
  "ssh-rsa",
]);
const registryBaseURL = "https://lelandjin.github.io/ghosternus-id";

export function renderProfilePage(profile, rootFingerprint) {
  const activeDevices = profile.devices.filter((device) => device.revokedAt === null);
  const deviceRows = profile.devices.map((device) => {
    const revoked = device.revokedAt !== null;
    return `
      <li class="device${revoked ? " revoked" : ""}">
        <div>
          <strong>${escapeHtml(device.name)}</strong>
          <span class="status">${revoked ? "Revoked" : "Active"}</span>
        </div>
        <code>${escapeHtml(device.fingerprint)}</code>
      </li>`;
  }).join("");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(profile.displayName)} · Ghosternus ID</title>
  <link rel="stylesheet" href="../../assets/style.css">
</head>
<body>
  <main>
    <a class="brand" href="../../">Ghosternus ID</a>
    <section class="card">
      <p class="eyebrow">PUBLIC SSH IDENTITY</p>
      <h1>${escapeHtml(profile.displayName)}</h1>
      <p class="handle">@${escapeHtml(profile.handle)}</p>
      <p>${activeDevices.length} active device${activeDevices.length === 1 ? "" : "s"}</p>
      <div class="command"><code>curl -fsSL ${registryBaseURL}/u/${escapeHtml(profile.handle)}.keys</code></div>
      <p class="warning">Inspect the keys before installing them. Replace a managed block; do not append repeatedly.</p>
    </section>
    <section class="card">
      <h2>Devices</h2>
      <ul class="devices">${deviceRows}
      </ul>
    </section>
    <section class="card evidence">
      <h2>Verification</h2>
      <p>Root fingerprint</p>
      <code>${escapeHtml(rootFingerprint)}</code>
      <p><a href="root.pub">Root public key</a> · <a href="profile.json.sig">Profile signature</a> · <a href="../${escapeHtml(profile.handle)}.json">Signed profile</a></p>
    </section>
  </main>
</body>
</html>
`;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll("\"", "&quot;")
    .replaceAll("'", "&#39;");
}

export function buildRegistry({ profilesDirectory, outputDirectory }) {
  const resolvedProfilesDirectory = resolve(profilesDirectory);
  const resolvedOutputDirectory = resolve(outputDirectory);
  if (resolvedOutputDirectory === parse(resolvedOutputDirectory).root ||
      resolvedOutputDirectory === resolvedProfilesDirectory ||
      resolvedOutputDirectory.startsWith(`${resolvedProfilesDirectory}${sep}`) ||
      resolvedProfilesDirectory.startsWith(`${resolvedOutputDirectory}${sep}`)) {
    throw new Error("Refusing to use an unsafe registry output directory");
  }
  if (existsSync(resolvedOutputDirectory)) {
    for (const entry of readdirSync(resolvedOutputDirectory)) {
      rmSync(join(resolvedOutputDirectory, entry), { recursive: true, force: true });
    }
  }

  const profileEntries = readdirSync(resolvedProfilesDirectory, { withFileTypes: true });
  for (const entry of profileEntries) {
    if (!entry.isDirectory()) {
      throw new Error(`Profiles directory contains unexpected file: ${entry.name}`);
    }
  }
  const handles = profileEntries.map((entry) => entry.name).sort();

  mkdirSync(resolvedOutputDirectory, { recursive: true });
  const usersDirectory = join(resolvedOutputDirectory, "u");
  mkdirSync(usersDirectory, { recursive: true });
  const publishedProfiles = [];

  for (const handle of handles) {
    const profileDirectory = join(resolvedProfilesDirectory, handle);
    const expectedFiles = new Set(["profile.json", "profile.json.sig", "root.pub"]);
    for (const entry of readdirSync(profileDirectory, { withFileTypes: true })) {
      if (!entry.isFile() || !expectedFiles.has(entry.name)) {
        throw new Error(`Profile ${handle} contains unexpected file: ${entry.name}`);
      }
    }
    const profilePath = join(profileDirectory, "profile.json");
    const profileBytes = readFileSync(profilePath);
    const profile = JSON.parse(profileBytes.toString("utf8"));
    const rootPublicKey = readFileSync(join(profileDirectory, "root.pub"), "utf8");
    const signature = readFileSync(join(profileDirectory, "profile.json.sig"), "utf8");

    validateProfile(profile, handle);
    verifyProfileSignature({
      handle,
      profileBytes,
      rootPublicKey,
      signature,
    });

    const rootKey = parsePublicKey(rootPublicKey);
    writeFileSync(join(usersDirectory, `${handle}.keys`), authorizedKeysForProfile(profile));
    writeFileSync(join(usersDirectory, `${handle}.json`), profileBytes);

    const evidenceDirectory = join(usersDirectory, handle);
    mkdirSync(evidenceDirectory, { recursive: true });
    writeFileSync(join(evidenceDirectory, "root.pub"), rootKey.normalized + "\n");
    writeFileSync(join(evidenceDirectory, "profile.json.sig"), signature);
    writeFileSync(
      join(evidenceDirectory, "index.html"),
      renderProfilePage(profile, rootKey.fingerprint),
    );
    publishedProfiles.push(profile);
  }

  const assetsDirectory = join(resolvedOutputDirectory, "assets");
  mkdirSync(assetsDirectory, { recursive: true });
  writeFileSync(join(assetsDirectory, "style.css"), siteStyles);
  const schemaBytes = readFileSync(
    join(dirname(resolvedProfilesDirectory), "schema", "profile.schema.json"),
  );
  JSON.parse(schemaBytes.toString("utf8"));
  const schemaDirectory = join(resolvedOutputDirectory, "schema");
  mkdirSync(schemaDirectory, { recursive: true });
  writeFileSync(join(schemaDirectory, "profile.schema.json"), schemaBytes);
  writeFileSync(join(resolvedOutputDirectory, "index.html"), renderIndexPage(publishedProfiles));
  writeFileSync(join(resolvedOutputDirectory, ".nojekyll"), "");

  return handles;
}

function renderIndexPage(profiles) {
  const cards = profiles.map((profile) => {
    const activeCount = profile.devices.filter((device) => device.revokedAt === null).length;
    return `
      <a class="profile-link" href="u/${escapeHtml(profile.handle)}/">
        <strong>${escapeHtml(profile.displayName)}</strong>
        <span>@${escapeHtml(profile.handle)} · ${activeCount} active device${activeCount === 1 ? "" : "s"}</span>
      </a>`;
  }).join("");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Ghosternus ID</title>
  <link rel="stylesheet" href="assets/style.css">
</head>
<body>
  <main>
    <p class="eyebrow">DEVICE-BOUND SSH IDENTITIES</p>
    <h1>Ghosternus ID</h1>
    <p class="lede">Public SSH keys with signed profiles. Private keys never belong in this registry.</p>
    <section class="profiles">${cards}
    </section>
  </main>
</body>
</html>
`;
}

const siteStyles = `
:root { color-scheme: dark; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif; }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; color: #f7f8ff; background: radial-gradient(circle at 20% 0%, #303859, #11131f 48%); }
main { width: min(760px, calc(100% - 32px)); margin: 0 auto; padding: 72px 0; }
h1 { margin: 8px 0; font-size: clamp(2.25rem, 7vw, 4rem); letter-spacing: -0.05em; }
h2 { margin-top: 0; }
a { color: #b9c7ff; }
.brand { display: inline-block; margin-bottom: 24px; text-decoration: none; font-weight: 700; }
.eyebrow { color: #9eacdc; font-size: .75rem; font-weight: 700; letter-spacing: .16em; }
.lede, .handle, .warning { color: #aab0c7; }
.card, .profile-link { border: 1px solid #343a55; border-radius: 20px; background: rgba(27, 30, 47, .86); box-shadow: 0 20px 60px rgba(0, 0, 0, .22); }
.card { margin: 16px 0; padding: 24px; }
.profiles { display: grid; gap: 12px; margin-top: 36px; }
.profile-link { display: flex; justify-content: space-between; gap: 16px; padding: 20px; text-decoration: none; }
.profile-link span { color: #aab0c7; }
.command { overflow-x: auto; margin-top: 20px; padding: 14px; border-radius: 12px; background: #0d0f18; }
.devices { list-style: none; margin: 0; padding: 0; }
.device { padding: 14px 0; border-top: 1px solid #343a55; }
.device:first-child { border-top: 0; }
.device div { display: flex; justify-content: space-between; gap: 12px; margin-bottom: 6px; }
.device code, .evidence code { color: #c9d2ff; overflow-wrap: anywhere; }
.status { color: #7ee2ad; }
.revoked { opacity: .58; }
.revoked .status { color: #ff9eaa; }
@media (max-width: 560px) { main { padding: 40px 0; } .profile-link { flex-direction: column; } }
`;

export function authorizedKeysForProfile(profile) {
  const keys = profile.devices
    .filter((device) => device.revokedAt === null)
    .map((device) => parsePublicKey(device.publicKey).normalized)
    .join("\n");
  return keys.length === 0 ? "" : `${keys}\n`;
}

export function validateProfile(profile, expectedHandle) {
  assertPlainObject(profile, "Profile");
  assertExactFields(
    profile,
    ["schemaVersion", "handle", "displayName", "updatedAt", "devices"],
    "profile",
  );
  if (profile.schemaVersion !== 1) {
    throw new Error(`Profile schemaVersion must be 1, got ${profile.schemaVersion}`);
  }
  if (!/^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/u.test(profile.handle)) {
    throw new Error(`Profile has invalid handle: ${profile.handle}`);
  }
  if (profile.handle !== expectedHandle) {
    throw new Error(`Profile handle ${profile.handle} does not match directory ${expectedHandle}`);
  }
  assertDisplayString(profile.displayName, "Profile displayName");
  parseTimestamp(profile.updatedAt, "Profile updatedAt");
  if (!Array.isArray(profile.devices) || profile.devices.length === 0) {
    throw new Error("Profile must contain at least one device");
  }
  if (profile.devices.length > 64) {
    throw new Error("Profile may contain at most 64 devices");
  }

  const deviceIDs = new Set();
  const fingerprints = new Set();
  for (const [index, device] of profile.devices.entries()) {
    assertPlainObject(device, `Device ${index}`);
    assertExactFields(
      device,
      ["id", "name", "publicKey", "fingerprint", "createdAt", "revokedAt"],
      "device",
    );
    if (typeof device.id !== "string" || !/^[a-z0-9][a-z0-9-]{0,63}$/u.test(device.id)) {
      throw new Error(`Profile has invalid device id: ${device.id}`);
    }
    if (deviceIDs.has(device.id)) {
      throw new Error(`Profile has duplicate device id: ${device.id}`);
    }
    deviceIDs.add(device.id);
    assertDisplayString(device.name, `Device ${device.id} name`);
    if (typeof device.publicKey !== "string" || device.publicKey.length > 16_384) {
      throw new Error(`Device ${device.id} has invalid publicKey`);
    }
    if (typeof device.fingerprint !== "string" ||
        !/^SHA256:[A-Za-z0-9+/]{43}$/u.test(device.fingerprint)) {
      throw new Error(`Device ${device.id} has invalid fingerprint`);
    }
    const createdAt = parseTimestamp(device.createdAt, `Device ${device.id} createdAt`);
    let revokedAt = null;
    if (device.revokedAt !== null) {
      revokedAt = parseTimestamp(device.revokedAt, `Device ${device.id} revokedAt`);
      if (revokedAt < createdAt) {
        throw new Error(`Device ${device.id} revocation precedes its creation`);
      }
    }

    const key = parsePublicKey(device.publicKey);
    if (device.fingerprint !== key.fingerprint) {
      throw new Error(`Device ${device.id} fingerprint does not match its public key`);
    }
    if (fingerprints.has(device.fingerprint)) {
      throw new Error(`Device ${device.id} has a duplicate key fingerprint`);
    }
    fingerprints.add(device.fingerprint);
  }
}

function assertPlainObject(value, label) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
}

function assertExactFields(value, expectedFields, label) {
  const expected = new Set(expectedFields);
  for (const field of Object.keys(value)) {
    if (!expected.has(field)) {
      throw new Error(`Profile has unexpected ${label} field: ${field}`);
    }
  }
  for (const field of expectedFields) {
    if (!Object.hasOwn(value, field)) {
      throw new Error(`Profile is missing ${label} field: ${field}`);
    }
  }
}

function assertDisplayString(value, label) {
  if (typeof value !== "string" || value.length === 0 || value.length > 80 ||
      value.trim() !== value || /[\u0000-\u001f\u007f]/u.test(value)) {
    throw new Error(`${label} is invalid`);
  }
}

function parseTimestamp(value, label) {
  if (typeof value !== "string" ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/u.test(value)) {
    throw new Error(`${label} must be an RFC 3339 UTC timestamp`);
  }
  const timestamp = Date.parse(value);
  if (!Number.isFinite(timestamp)) {
    throw new Error(`${label} is invalid`);
  }
  return timestamp;
}

export function verifyProfileSignature({
  handle,
  profileBytes,
  rootPublicKey,
  signature,
}) {
  if (!/^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/u.test(handle)) {
    throw new Error(`Cannot verify signature for invalid handle: ${handle}`);
  }

  const rootKey = parsePublicKey(rootPublicKey);
  const directory = mkdtempSync(join(tmpdir(), "ghosternus-id-verify-"));
  try {
    const allowedSignersPath = join(directory, "allowed_signers");
    const signaturePath = join(directory, "profile.sig");
    writeFileSync(allowedSignersPath, `${handle} ${rootKey.normalized}\n`, { mode: 0o600 });
    writeFileSync(signaturePath, signature, { mode: 0o600 });

    const verified = spawnSync(
      "ssh-keygen",
      [
        "-Y",
        "verify",
        "-f",
        allowedSignersPath,
        "-I",
        handle,
        "-n",
        "ghosternus-id-profile-v1",
        "-s",
        signaturePath,
      ],
      { encoding: "utf8", input: profileBytes },
    );
    if (verified.status !== 0) {
      throw new Error(`Profile signature verification failed for ${handle}`);
    }
    return true;
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

export function parsePublicKey(line) {
  if (typeof line !== "string" || /BEGIN [A-Z ]*PRIVATE KEY/.test(line)) {
    throw new Error("Only public OpenSSH keys are allowed");
  }

  const parts = line.trim().split(/\s+/u);
  if (parts.length < 2 || !allowedAlgorithms.has(parts[0])) {
    throw new Error("Unsupported or malformed OpenSSH public key");
  }

  const blob = Buffer.from(parts[1], "base64");
  if (blob.length < 8 || blob.toString("base64").replace(/=+$/u, "") !== parts[1].replace(/=+$/u, "")) {
    throw new Error("Malformed OpenSSH public key data");
  }

  const algorithmLength = blob.readUInt32BE(0);
  const embeddedAlgorithm = blob.subarray(4, 4 + algorithmLength).toString("utf8");
  if (embeddedAlgorithm !== parts[0]) {
    throw new Error("OpenSSH key type does not match its encoded data");
  }

  const digest = createHash("sha256").update(blob).digest("base64").replace(/=+$/u, "");
  return {
    algorithm: parts[0],
    fingerprint: `SHA256:${digest}`,
    normalized: parts.join(" "),
  };
}
