#!/usr/bin/env node
// Comet PostToolUse hook: sanitize Bash / WebFetch output for prompt-injection markers.
//
// Reads a JSON payload on stdin of the form:
//   { tool_name, tool_input, tool_result: { content | stdout | ... }, ... }
// Writes a JSON payload on stdout with tool_result content replaced by the sanitized text.
// Non-matching tool_name: pass through unchanged.
//
// Exit codes: 0 = ok, 1 = error (non-fatal, Claude Code will log).

import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

const TARGET_TOOLS = new Set(["Bash", "WebFetch"]);

function readStdin() {
  try {
    return readFileSync(0, "utf8");
  } catch {
    return "";
  }
}

function pythonBin() {
  // Prefer COMET_PYTHON override, fall back to python, then python3.
  return process.env.COMET_PYTHON || "python";
}

function sanitize(text) {
  const bin = pythonBin();
  const res = spawnSync(bin, ["-m", "comet.sanitize.prompt_injection"], {
    input: text,
    encoding: "utf8",
    timeout: 10_000,
  });
  if (res.status !== 0) {
    // Failure is non-fatal; surface a warning on stderr and pass input through.
    process.stderr.write(
      `comet/post-tool-use-sanitize: sanitizer failed (status=${res.status}): ${res.stderr}\n`,
    );
    return text;
  }
  if (res.stderr) process.stderr.write(res.stderr);
  return res.stdout;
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
  } catch (e) {
    process.stderr.write(`comet/post-tool-use-sanitize: invalid JSON on stdin: ${e.message}\n`);
    process.stdout.write(raw);
    return 1;
  }

  const toolName = payload.tool_name || payload.toolName || "";
  if (!TARGET_TOOLS.has(toolName)) {
    process.stdout.write(JSON.stringify(payload));
    return 0;
  }

  const result = payload.tool_result || payload.toolResult || {};
  // Claude Code may present content at .content (string) or .stdout (string);
  // keep both in sync after sanitization.
  for (const key of ["content", "stdout", "output", "text"]) {
    if (typeof result[key] === "string" && result[key].length > 0) {
      result[key] = sanitize(result[key]);
    }
  }
  payload.tool_result = result;
  process.stdout.write(JSON.stringify(payload));
  return 0;
}

process.exit(main());
