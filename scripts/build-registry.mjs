#!/usr/bin/env node

import { buildRegistry } from "../src/registry.mjs";

const options = {
  profilesDirectory: "profiles",
  outputDirectory: "dist",
};

for (let index = 2; index < process.argv.length; index += 1) {
  const argument = process.argv[index];
  const value = process.argv[index + 1];
  if (argument === "--profiles" && value) {
    options.profilesDirectory = value;
    index += 1;
  } else if (argument === "--output" && value) {
    options.outputDirectory = value;
    index += 1;
  } else {
    throw new Error(`Unknown or incomplete argument: ${argument}`);
  }
}

const handles = buildRegistry(options);
process.stdout.write(`Validated and built ${handles.length} profile(s): ${handles.join(", ")}\n`);
