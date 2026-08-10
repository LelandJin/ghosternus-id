import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  authorizedKeysForProfile,
  buildRegistry,
  parsePublicKey,
  renderProfilePage,
  validateProfile,
  verifyProfileSignature,
} from "../src/registry.mjs";

const demoDeviceKey =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAbsvqvBUo0Q7291o+T9z3w9jpArpFVWe6Y/2keZLHKE ghosternus-id-demo-device";

function validProfile() {
  return {
    schemaVersion: 1,
    handle: "demo",
    displayName: "Ghosternus Demo",
    updatedAt: "2026-08-10T00:00:00Z",
    devices: [
      {
        id: "demo-mac",
        name: "Demo Mac",
        publicKey: demoDeviceKey,
        fingerprint: "SHA256:H4b7uZqgOym/V9CrHOGZBfGXYqc55rkxBToJUs1lESw",
        createdAt: "2026-08-10T00:00:00Z",
        revokedAt: null,
      },
    ],
  };
}

test("parsePublicKey derives the OpenSSH fingerprint from the key blob", () => {
  assert.deepEqual(parsePublicKey(demoDeviceKey), {
    algorithm: "ssh-ed25519",
    fingerprint: "SHA256:H4b7uZqgOym/V9CrHOGZBfGXYqc55rkxBToJUs1lESw",
    normalized: demoDeviceKey,
  });
});

test("parsePublicKey rejects private key material", () => {
  assert.throws(
    () => parsePublicKey(`-----BEGIN OPENSSH PRIVATE KEY-----
not-a-real-key
-----END OPENSSH PRIVATE KEY-----`),
    /Only public OpenSSH keys are allowed/u,
  );
});

test("authorizedKeysForProfile omits revoked devices", () => {
  const revokedKey =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM6cC9UnNRIXBPQjnzqHqZYIZiG9vsAsnM7S+XA1Erju ghosternus-id-demo-root";
  const profile = {
    devices: [
      { id: "demo-mac", publicKey: demoDeviceKey, revokedAt: null },
      { id: "old-mac", publicKey: revokedKey, revokedAt: "2026-08-10T00:00:00Z" },
    ],
  };

  assert.equal(authorizedKeysForProfile(profile), `${demoDeviceKey}\n`);
});

test("authorizedKeysForProfile emits an empty file when every device is revoked", () => {
  const profile = validProfile();
  profile.devices[0].revokedAt = "2026-08-10T01:00:00Z";

  assert.equal(authorizedKeysForProfile(profile), "");
});

test("validateProfile rejects a device fingerprint that does not match its public key", () => {
  const profile = validProfile();
  profile.devices[0].fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

  assert.throws(
    () => validateProfile(profile, "demo"),
    /fingerprint does not match/u,
  );
});

test("validateProfile rejects a profile stored under another handle", () => {
  assert.throws(
    () => validateProfile(validProfile(), "another-user"),
    /does not match directory/u,
  );
});

test("validateProfile rejects the same key registered to two devices", () => {
  const profile = validProfile();
  profile.devices.push({
    ...profile.devices[0],
    id: "second-mac",
    name: "Second Mac",
  });

  assert.throws(
    () => validateProfile(profile, "demo"),
    /duplicate key fingerprint/u,
  );
});

test("validateProfile rejects handles that are unsafe as URL paths", () => {
  const profile = validProfile();
  profile.handle = "../demo";

  assert.throws(
    () => validateProfile(profile, "../demo"),
    /invalid handle/u,
  );
});

test("validateProfile rejects malformed profile fields", async (t) => {
  const cases = [
    {
      name: "unsupported schema version",
      mutate: (profile) => { profile.schemaVersion = 2; },
      expected: /schemaVersion/u,
    },
    {
      name: "unexpected profile field",
      mutate: (profile) => { profile.forbiddenField = "must-not-ship"; },
      expected: /unexpected profile field/u,
    },
    {
      name: "empty device list",
      mutate: (profile) => { profile.devices = []; },
      expected: /at least one device/u,
    },
    {
      name: "unsafe device id",
      mutate: (profile) => { profile.devices[0].id = "../mac"; },
      expected: /invalid device id/u,
    },
    {
      name: "revocation before creation",
      mutate: (profile) => { profile.devices[0].revokedAt = "2026-08-09T00:00:00Z"; },
      expected: /precedes its creation/u,
    },
  ];

  for (const entry of cases) {
    await t.test(entry.name, () => {
      const profile = validProfile();
      entry.mutate(profile);
      assert.throws(() => validateProfile(profile, "demo"), entry.expected);
    });
  }
});

test("verifyProfileSignature accepts a profile signed by its root key", () => {
  const directory = mkdtempSync(join(tmpdir(), "ghosternus-id-signature-test-"));
  try {
    const rootPath = join(directory, "root");
    const profilePath = join(directory, "profile.json");
    const profileBytes = Buffer.from("{\"handle\":\"demo\"}\n", "utf8");
    writeFileSync(profilePath, profileBytes);

    const generated = spawnSync(
      "ssh-keygen",
      ["-q", "-t", "ed25519", "-N", "", "-f", rootPath],
      { encoding: "utf8" },
    );
    assert.equal(generated.status, 0, generated.stderr);

    const signed = spawnSync(
      "ssh-keygen",
      ["-Y", "sign", "-f", rootPath, "-n", "ghosternus-id-profile-v1", profilePath],
      { encoding: "utf8" },
    );
    assert.equal(signed.status, 0, signed.stderr);

    assert.equal(
      verifyProfileSignature({
        handle: "demo",
        profileBytes,
        rootPublicKey: readFileSync(`${rootPath}.pub`, "utf8"),
        signature: readFileSync(`${profilePath}.sig`, "utf8"),
      }),
      true,
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("verifyProfileSignature rejects a profile changed after signing", () => {
  const profileDirectory = join(process.cwd(), "profiles", "demo");
  const original = readFileSync(join(profileDirectory, "profile.json"));
  const tampered = Buffer.from(
    original.toString("utf8").replace("Ghosternus ID Demo", "Tampered Demo"),
    "utf8",
  );

  assert.throws(
    () => verifyProfileSignature({
      handle: "demo",
      profileBytes: tampered,
      rootPublicKey: readFileSync(join(profileDirectory, "root.pub"), "utf8"),
      signature: readFileSync(join(profileDirectory, "profile.json.sig"), "utf8"),
    }),
    /signature verification failed/u,
  );
});

test("buildRegistry publishes only active keys from a signed profile", () => {
  const outputDirectory = mkdtempSync(join(tmpdir(), "ghosternus-id-site-test-"));
  try {
    writeFileSync(join(outputDirectory, "stale.keys"), "must be removed\n");
    assert.deepEqual(
      buildRegistry({
        profilesDirectory: join(process.cwd(), "profiles"),
        outputDirectory,
      }),
      ["demo"],
    );
    assert.equal(
      readFileSync(join(outputDirectory, "u", "demo.keys"), "utf8"),
      `${demoDeviceKey}\n`,
    );
    assert.equal(
      JSON.parse(readFileSync(join(outputDirectory, "u", "demo.json"), "utf8")).handle,
      "demo",
    );
    assert.match(
      readFileSync(join(outputDirectory, "u", "demo", "index.html"), "utf8"),
      /Ghosternus ID Demo/u,
    );
    assert.match(
      readFileSync(join(outputDirectory, "index.html"), "utf8"),
      /href="u\/demo\/"/u,
    );
    assert.equal(
      JSON.parse(readFileSync(join(outputDirectory, "schema", "profile.schema.json"), "utf8")).title,
      "Ghosternus ID profile",
    );
    assert.equal(existsSync(join(outputDirectory, "stale.keys")), false);
  } finally {
    rmSync(outputDirectory, { recursive: true, force: true });
  }
});

test("buildRegistry rejects unrecognized files beside a signed profile", () => {
  const fixtureDirectory = mkdtempSync(join(tmpdir(), "ghosternus-id-profile-test-"));
  const outputDirectory = mkdtempSync(join(tmpdir(), "ghosternus-id-output-test-"));
  try {
    const demoDirectory = join(fixtureDirectory, "demo");
    cpSync(join(process.cwd(), "profiles", "demo"), demoDirectory, { recursive: true });
    writeFileSync(join(demoDirectory, "do-not-publish.key"), "PRIVATE MATERIAL");

    assert.throws(
      () => buildRegistry({ profilesDirectory: fixtureDirectory, outputDirectory }),
      /unexpected file/u,
    );
  } finally {
    rmSync(fixtureDirectory, { recursive: true, force: true });
    rmSync(outputDirectory, { recursive: true, force: true });
  }
});

test("buildRegistry refuses unsafe output directories", () => {
  const fixtureDirectory = mkdtempSync(join(tmpdir(), "ghosternus-id-unsafe-output-test-"));
  try {
    const profilesDirectory = join(fixtureDirectory, "profiles");
    cpSync(join(process.cwd(), "profiles"), profilesDirectory, { recursive: true });

    assert.throws(
      () => buildRegistry({ profilesDirectory, outputDirectory: profilesDirectory }),
      /unsafe registry output directory/u,
    );

    assert.throws(
      () => buildRegistry({
        profilesDirectory,
        outputDirectory: join(profilesDirectory, "nested-output"),
      }),
      /unsafe registry output directory/u,
    );
  } finally {
    rmSync(fixtureDirectory, { recursive: true, force: true });
  }
});

test("renderProfilePage escapes profile and device names", () => {
  const profile = validProfile();
  profile.displayName = "<script>bad()</script>";
  profile.devices[0].name = "Mac <Admin>";

  const html = renderProfilePage(profile, "SHA256:root");

  assert.doesNotMatch(html, /<script>bad\(\)<\/script>/u);
  assert.match(html, /&lt;script&gt;bad\(\)&lt;\/script&gt;/u);
  assert.match(html, /Mac &lt;Admin&gt;/u);
  assert.match(
    html,
    /curl -fsSL https:\/\/lelandjin\.github\.io\/ghosternus-id\/u\/demo\.keys/u,
  );
});
