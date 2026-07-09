#!/usr/bin/env node
// Comet UserPromptSubmit hook: suggest /comet:engage when the user types a keyword.
//
// Reads a JSON payload on stdin; returns a payload that may include a
// `systemReminder` field. Safe to no-op on any input shape we do not recognise.

import { readFileSync } from "node:fs";

const PATTERNS = [
  /^\s*(?:engage|comet(?:\s+engage)?)\s+(\S+)/i,
  /\brun\s+kill\s+chain\s+on\s+(\S+)/i,
  /\bcomet\s+against\s+(\S+)/i,
];

function readStdin() {
  try {
    return readFileSync(0, "utf8");
  } catch {
    return "";
  }
}

function main() {
  const raw = readStdin();
  if (!raw) {
    process.stdout.write("{}");
    return 0;
  }
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    process.stdout.write(raw);
    return 0;
  }
  const prompt = payload.prompt || payload.user_prompt || payload.userPrompt || "";
  if (typeof prompt !== "string" || prompt.length === 0) {
    process.stdout.write(JSON.stringify(payload));
    return 0;
  }
  for (const re of PATTERNS) {
    const m = prompt.match(re);
    if (m) {
      const target = m[1];
      payload.systemReminder =
        `Detected engagement intent for target ${target}. ` +
        `Consider running: /comet:engage ${target}`;
      break;
    }
  }
  process.stdout.write(JSON.stringify(payload));
  return 0;
}

process.exit(main());
