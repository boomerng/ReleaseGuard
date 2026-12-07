#!/usr/bin/env node
/**
 * Release Readiness CLI
 *
 * Standalone CLI runner that exposes the same checks as the MCP server.
 * Run with: npx tsx src/cli.ts <command> [repo-path]
 */

import { generateReleaseBrief, scanDiffsForSecretsAndInfra, checkPRHygiene } from "./checks";

const commands = new Set([
  "scan_secrets_and_infra",
  "check_pr_hygiene",
  "generate_release_brief",
]);

function printUsage() {
  console.log(`
Release Readiness CLI - Check repositories for release readiness

Usage: npx tsx src/cli.ts <command> [repo-path]

Commands:
  scan_secrets_and_infra   Scan staged diffs for secrets and risky infra changes
  check_pr_hygiene         Verify commit conventions, test coverage, PR size
  generate_release_brief   Run all checks and output a markdown report

Examples:
  npx tsx src/cli.ts scan_secrets_and_infra ./my-repo
  npx tsx src/cli.ts check_pr_hygiene ./my-repo
  npx tsx src/cli.ts generate_release_brief ./my-repo

Default repo path if omitted: current directory (.)
`);
}

function main() {
  const args = process.argv.slice(2);
  const command = args[0];
  const repoPath = args[1] || ".";

  // Default to generate_release_brief if no command provided
  if (!command || !commands.has(command)) {
    printUsage();

    if (command === "") {
      console.log("\nGenerating release brief for:", path.resolve("."));
      const result = generateReleaseBrief(path.resolve("."));
      if (!result.success) {
        console.error(`Error: ${result.error}`);
        process.exit(1);
      }
      console.log(result.markdown);
    }

    process.exit(0);
  }

  const repoPathResolved = path.resolve(repoPath);

  switch (command) {
    case "scan_secrets_and_infra": {
      const result = scanDiffsForSecretsAndInfra(repoPathResolved);
      if (!result.success) {
        console.error(`Error: ${result.error}`);
        process.exit(1);
      }

      if (result.findings && result.findings.length > 0) {
        console.log("\n❌ Potential issues found:");
        for (const finding of result.findings) {
          console.log(`\n[${finding.type === "secret" ? "CRITICAL" : "WARNING"}] ${finding.path}`);
          console.log(finding.message);
        }

        if (result.warning) {
          console.log(`\n⚠️  ${result.warning}`);
        }
      } else {
        console.log("\n✅ No issues found in staged diffs.");
      }

      process.exit(result.findings?.length > 0 || result.warning ? 1 : 0);
      break;
    }

    case "check_pr_hygiene": {
      const result = checkPRHygiene(repoPathResolved);
      if (!result.success) {
        console.error(`Error: ${result.error}`);
        process.exit(1);
      }

      if (result.issues && result.issues.length > 0) {
        console.log("\n❌ Hygiene issues found:");
        for (const issue of result.issues) {
          const prefix = {
            "commit": "🔴 Commit message",
            "test-coverage": "🟡 Test coverage",
            "pr-size": "🟡 PR size",
          }[issue.type];
          console.log(`\n${prefix} ${issue.message}`);
        }
      } else {
        console.log("\n✅ All hygiene checks passed.");
      }

      process.exit(result.issues?.length > 0 ? 1 : 0);
      break;
    }

    case "generate_release_brief": {
      const result = generateReleaseBrief(repoPathResolved);
      if (!result.success) {
        console.error(`Error: ${result.error}`);
        process.exit(1);
      }

      if (result.markdown) {
        console.log(result.markdown.trim());
      }

      // Exit with non-zero if verdict is not PASS
      const exitCode = result.markdown.includes("Verdict: BLOCK") ? 2 :
                       result.markdown.includes("Verdict: WARN") ? 1 : 0;
      process.exit(exitCode);
    }
  }
}
