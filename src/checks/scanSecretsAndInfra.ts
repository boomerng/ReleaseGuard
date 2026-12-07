import { z } from "zod";
import { ScanResult, Severity } from "./checkResult"; {
  severity: Severity;
}

export const AWS_KEY_PATTERN = /AKIA[\w]{16}|ASIA[\w]{28}/gi;

const SECRET_PATTERNS: { regex: RegExp; name: string }[] = [
  { regex: AWS_KEY_PATTERN, name: "AWS Access Key" },
  {
    regex: /(Bearer\s+[A-Za-z0-9_\-\.]+)/gi,
    name: "Bearer Token",
  },
  {
    regex: /-----BEGIN (RSA|OPENSSH|PGP|EC) PRIVATE KEY-----/,
    name: "Private Key Header",
  },
  {
    regex: /\*[^,\s]*:[^,\s]*/gi,
    name: "Wildcard IAM Policy",
  },
  {
    regex: /"Action":\s*"S3:*\/\*"|"Effect":\s*"Allow".*"Resource":\s*".*\*[^,\s].*\*:s3:/i,
    name: "Public S3 ACL",
  },
  {
    regex: /(\d+\.){3}\d+\/\d+/g,
    name: "CIDR Block",
  },
];

/**
 * Scans a diff for secrets and infrastructure issues.
 * @param diff The unified diff to scan
 * @returns Array of findings with severity, rule, line, and snippet
 */
export function scanSecretsAndInfra(diff: string): ScanResult[] {
  const findings: ScanResult[] = [];

  // Split into lines while preserving context
  const lines = diff.split(/\r?\n/);
  let currentLine = 0;

  for (const rawLine of lines) {
    // Update new-file line counter when a hunk header appears (e.g., "@@ -1,3 +5,4 @@")
    const hunkMatch = rawLine.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunkMatch) {
      currentLine = Number(hunkMatch[1]) - 1;
      continue;
    }

    // Skip diff file headers and metadata
    if (
      rawLine.startsWith("diff --git ") ||
      rawLine.startsWith("index ") ||
      rawLine.startsWith("--- ") ||
      rawLine.startsWith("+++ ") ||
      rawLine.startsWith("\\")
    ) {
      continue;
    }

    // Removed lines exist only in the old file; do not advance new-file line count
    if (rawLine.startsWith("-")) {
      continue;
    }

    // Added lines (+) and context lines (' ') advance new-file line count
    if (rawLine.startsWith("+") || rawLine.startsWith(" ")) {
      currentLine += 1;
    }

    // Only scan added lines so removed/context lines don't trigger false positives
    if (!rawLine.startsWith("+")) {
      continue;
    }

    const content = rawLine.slice(1);
    const trimmed = content.trim();
    if (trimmed === "") continue;

    for (const { regex, name } of SECRET_PATTERNS) {
      const match = trimmed.match(regex);
      if (match && match[0]) {
        const matchStart = match.index ?? 0;
        const snippetEnd = Math.min(trimmed.length, Math.min(50, matchStart + 25));
        const snippet = trimmed.substring(0, snippetEnd) + "...";

        findings.push({
          severity: "error",
          rule: name,
          line: currentLine,
          snippet: `added ${name}: ${snippet}`,
        });
      }
    }
  }

  return findings;
}
