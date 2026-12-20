// Log redactor: hide secrets that commonly leak into plain-text logs.
//
// This standalone entrypoint scans each chunk of text for three kinds
// of sensitive values and swaps them for fixed placeholder tags:
//   API-style keys  -> [KEY]
//   email addresses -> [EMAIL]
//   card numbers    -> [CARD]
//
// The substitution order is deliberate. Keys are handled first so that
// an "@"-looking fragment inside a long key token is consumed as part
// of the key instead of being partially rewritten as an email address.

import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// Patterns are built once here rather than inside the hot path, because
// redacting a large log would otherwise pay the compile cost repeatedly.
const keyPattern = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const emailPattern = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const cardPattern = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

// Apply the three replacements to one string, in the order noted above.
// The placeholders are intentionally generic: they tell a reader that a
// secret was present (and which kind) without leaking any of its digits.
function redact(text: string): string {
  // Cheap pre-check: a clean chunk cannot contain any of the three
  // shapes unless it has an "@", an "_", or a run of four digits.
  const mightContainSecret =
    text.includes("@") || text.includes("_") || /\d{4}/.test(text);
  if (!mightContainSecret) {
    return text;
  }
  let result = text.replace(keyPattern, "[KEY]");
  result = result.replace(emailPattern, "[EMAIL]");
  result = result.replace(cardPattern, "[CARD]");
  return result;
}

// Collect the work items waiting in /input, if the directory exists
// and actually holds any ".in" files.
function listInputFiles(): string[] {
  try {
    return readdirSync("/input").filter((name) => name.endsWith(".in"));
  } catch {
    return [];
  }
}

function run(): void {
  const inputs = listInputFiles();

  if (inputs.length > 0) {
    // File mode: every /input/<name>.in becomes /output/<name>.out
    // with the same redaction applied to its full contents.
    mkdirSync("/output", { recursive: true });
    for (const name of inputs) {
      const original = readFileSync(join("/input", name), "utf8");
      const outputName = name.slice(0, -".in".length) + ".out";
      writeFileSync(join("/output", outputName), redact(original));
    }
    return;
  }

  // Fallback mode: no input files, so read stdin (fd 0) to EOF and
  // write the redacted text straight to stdout.
  const stdinText = readFileSync(0, "utf8");
  process.stdout.write(redact(stdinText));
}

run();
