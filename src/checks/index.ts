/**
 * Core deterministic checks for Release Readiness
 */

import { execSync } from "child_process";
import { fileURLToPath } from "url";
import fs from "fs";
import path from "path";

// Secret patterns (common hardcoded credentials)
const SECRET_PATTERNS = [
  { name: "AWS Access Key", pattern: /AKIA[0-9A-Z]{16}/i },
  { name: "AWS Secret Key", pattern: /aws_secret_access_key=[^\s"'}=]{40}/i },
  { name: "GitHub Token", pattern: /github_pat_[A-Za-z0-9]{22}\.[A-Za-z0-9]{59}/ },
  { name: "Generic API Key", pattern: /api[_-]?key[\s=]+["'][^\s"'=]{20,}["']/i },
  { name: "Password Assignment", pattern: /password[\s=]+["'][^\s"'=]{4,}["']/i },
  { name: "Secret Assignment", pattern: /secret[\s=]+["'][^\s"'=]{4,}["']/i },
  { name: "Private Key", pattern: /-----BEGIN\s+(RSA\s+)?PRIVATE\s*KEY-----/ },
];

// Infrastructure risk patterns
const INFRA_PATTERNS = [
  { name: "Wildcard IAM Policy", pattern: /"Action":\s*"aws:[a-zA-Z]+:\*",/i },
  { name: "Full Wildcard IAM", pattern: /"Effect":\s*"?Allow"?.*"Action":\s*"?[\s\n]*"?[0-9A-Za-z:*]+:[*]+/is },
  { name: "Wildcard Effect", pattern: /"Effect":\s*"[\s\n]*Allow[\s\n]*"|/"Effect":\s*["'][\s\n]*Allow[\s\n]*["']/i },
  { name: "Unencrypted Storage", pattern: /\b(AzureStorage|S3)\b.*(?:(?!encryption).)*\b(anonymous|public\b)/is },
];

const MAX_PR_DIFF_LINES = 500;
const TEMPLATES = [
  /^feat:.*$/i,
  /^fix:.*$/i,
  /^docs:.*$/i,
  /^style:.*$/i,
  /^refactor:.*$/i,
  /^test:.*$/i,
  /^chore:.*$/i,
];

/**
 * Scan staged git diffs for secrets and high-risk infrastructure changes
 */
export function scanDiffsForSecretsAndInfra(repoPath: string): {
  success: boolean;
  findings?: { type: "secret" | "infra"; message: string; path: string }[];
  error?: string;
} {
  if (!fs.existsSync(repoPath)) {
    return {
      success: false,
      error: `Repository path does not exist: ${repoPath}`,
    };
  }

  try {
    // Change to repo root and get staged diff
    const gitCmd = `"${path.join(repoPath, "git")}" diff --cached`;
    const output = execSync(gitCmd, { encoding: "utf-8", maxBuffer: 10 * 1024 * 1024 });

    // Split into files to track which file each finding belongs to
    const filesChanged = extractFilesFromDiff(output);

    let findings: { type: "secret" | "infra"; message: string; path: string }[] = [];
    let secretsFound = false;
    let infraRiskFound = false;

    for (const filePath of filesChanged) {
      const relativePath = path.relative(repoPath, filePath);
      const fileContent = fs.readFileSync(filePath, "utf-8");
      const lines = fileContent.split("\n");

      for (const line of lines) {
        // Check secrets in staged changes (newlines preserved in diff context)
        const matchingPattern = SECRET_PATTERNS.find(p => p.pattern.test(line));
        if (matchingPattern) {
          findings.push({
            type: "secret",
            message: `${matchingPattern.name}: ${line.trim().substring(0, 50)}${line.trim().length > 50 ? "..." : ""}`,
            path: relativePath,
          });
          secretsFound = true;
        }

        // Check infrastructure patterns in Terraform/JSON
        const infraMatch = INFRA_PATTERNS.find(p => p.pattern.test(line));
        if (infraMatch) {
          findings.push({
            type: "infra",
            message: `${infraMatch.name}: ${line.trim().substring(0, 60)}${line.trim().length > 60 ? "..." : ""}`,
            path: relativePath,
          });
          infraRiskFound = true;
        }
      }
    }

    const hasIssues = findings.length > 0;

    if (hasIssues) {
      return {
        success: false,
        error: secretsFound ? "CRITICAL: Potential secrets detected" : undefined,
        findings,
      };
    }

    // If infraRiskFound but no critical issues, still warn
    if (infraRiskFound) {
      return {
        success: true,
        error: undefined,
        findings,
        warning: "WARNING: Potentially risky infrastructure patterns detected",
      };
    }

    return {
      success: true,
      error: undefined,
      findings,
    };
  } catch (err: any) {
    return {
      success: false,
      error: err.message || "Failed to read git staged diff",
    };
  }
}

function extractFilesFromDiff(diffContent: string): Set<string> {
  const files = new Set<string>();
  const fileRegex = /^diff --git a\/(.+) b\//;

  const lines = diffContent.split("\n");
  for (const line of lines) {
    const match = line.match(fileRegex);
    if (match) {
      files.add(match[1]);
    }
  }

  return files;
}

/**
 * Check PR hygiene: commit messages, test coverage for src/ changes, diff size
 */
export function checkPRHygiene(repoPath: string): {
  success: boolean;
  issues?: { type: "commit" | "test-coverage" | "pr-size"; message: string }[];
  error?: string;
} {
  if (!fs.existsSync(repoPath)) {
    return {
      success: false,
      error: `Repository path does not exist: ${repoPath}`,
    };
  }

  const issues: { type: "commit" | "test-coverage" | "pr-size"; message: string }[] = [];

  try {
    // Check commit messages (last 10 commits)
    try {
      const lastCommits = execSync(`"${path.join(repoPath, "git")}" log -10 --pretty=format:"%s"`, {
        encoding: "utf-8",
      });

      const commitIssues = [];
      for (const commit of lastCommits.split("\n")) {
        if (commit && !TEMPLATES.some(t => t.test(commit))) {
          commitIssues.push(`"${commit}" - does not follow conventional commits`);
        }
      }

      if (commitIssues.length > 0) {
        issues.push({
          type: "commit",
          message: `Last 10 commits with non-conventional messages:\n${commitIssues.join("\n")}`,
        });
      }
    } catch (_err) {
      // Ignore if not a proper git repo or no recent commits
    }

    // Check for src/ changes without corresponding test files
    try {
      const stagedDiff = execSync(`"${path.join(repoPath, "git")}" diff --cached --name-only`, {
        encoding: "utf-8",
      });

      const changedFiles = stagedDiff.trim().split("\n");

      for (const file of changedFiles) {
        if (!file.includes("/src/") && !file.startsWith("src/")) continue;

        // Check if corresponding test exists
        const testFile = file.replace(/(\.ts|\.js|\.tsx|\.jsx)?$/, ".test.ts");
        const testFileWithExtension = file.replace(/(\.ts|\.js|\.tsx|\.jsx)$/, ".spec.ts");
        const jsTestFile = file.replace(/\.(ts|js|tsx|jsx)$/, ".spec.js");

        const testExists = fs.existsSync(path.join(repoPath, testFile)) ||
                          fs.existsSync(path.join(repoPath, testFileWithExtension)) ||
                          fs.existsSync(path.join(repoPath, jsTestFile));

        if (!testExists) {
          issues.push({
            type: "test-coverage",
            message: `${file} modified but no corresponding test file found`,
          });
        }
      }
    } catch (_err) {
      // Ignore if not a proper git repo
    }

    // Check PR diff size (all staged changes)
    try {
      const allDiff = execSync(`"${path.join(repoPath, "git")}" diff --cached --stat`, {
        encoding: "utf-8",
      });

      let totalInsertions = 0;
      let totalDeletions = 0;

      for (const line of allDiff.split("\n")) {
        const match = line.match(/(\d+) insertion(?:s)?/);
        if (match) totalInsertions += parseInt(match[1], 10);
        const matchDel = line.match(/(\d+) deletion(?:s)?/);
        if (matchDel) totalDeletions += parseInt(matchDel[1], 10);
      }

      const totalChanges = totalInsertions + totalDeletions;

      if (totalChanges > MAX_PR_DIFF_LINES) {
        issues.push({
          type: "pr-size",
          message: `PR exceeds size limit (${totalChanges} changes > ${MAX_PR_DIFF_LINES})`,
        });
      }
    } catch (_err) {
      // Ignore if not a proper git repo
    }

    if (issues.length > 0) {
      return {
        success: false,
        error: undefined,
        issues,
      };
    }

    return {
      success: true,
      error: undefined,
      issues,
    };
  } catch (err: any) {
    return {
      success: false,
      error: err.message || "Failed to run git commands",
    };
  }
}

/**
 * Generate Release Readiness Report by running all checks
 */
export function generateReleaseBrief(repoPath: string): {
  success: boolean;
  markdown?: string;
  error?: string;
} {
  if (!fs.existsSync(repoPath)) {
    return {
      success: false,
      error: `Repository path does not exist: ${repoPath}`,
    };
  }

  const report = {
    verdict: "PASS",
    warnings: [] as string[],
    blockingIssues: [] as string[],
  };

  // Run scan_secrets_and_infra
  try {
    const scanResult = scanDiffsForSecretsAndInfra(repoPath);

    if (scanResult.error && scanResult.error.includes("CRITICAL")) {
      report.verdict = "BLOCK";
      report.blockingIssues.push(scanResult.error);
    } else if (scanResult.warning) {
      report.warnings.push(scanResult.warning);
    }

    if (scanResult.findings) {
      for (const finding of scanResult.findings) {
        const title = finding.type === "secret" ? "**CRITICAL** Secret Detected" : "**WARNING** Infrastructure Risk";
        report.blockingIssues.push(`${title} in \`${finding.path}\`: ${finding.message}`);

        if (finding.type === "infra" && !scanResult.error?.includes("CRITICAL")) {
          report.verdict = "WARN";
        }
      }
    }
  } catch (err: any) {
    // Silently skip non-critical errors in brief generation
    if (!report.blockingIssues.some(b => b.includes(err.message))) {
      report.warnings.push(`Scan error: ${err.message}`);
    }
  }

  // Run check_pr_hygiene
  try {
    const hygieneResult = checkPRHygiene(repoPath);

    for (const issue of (hygieneResult?.issues || [])) {
      switch (issue.type) {
        case "commit":
          report.blockingIssues.push(issue.message);
          break;
        case "pr-size":
          report.blockingIssues.push(issue.message);
          break;
        case "test-coverage":
          if (!report.warnings.some(w => w.includes("test"))) {
            report.warnings.push(issue.message);
            report.verdict = "WARN";
          }
          break;
      }

      // If commit issues, it's a hard block
      if (issue.type === "commit") {
        report.verdict = "BLOCK";
      }
    }
  } catch (err: any) {
    // Silently skip non-critical errors
    if (!report.blockingIssues.some(b => b.includes(err.message))) {
      report.warnings.push(`Hygiene check error: ${err.message}`);
    }
  }

  return {
    success: true,
    markdown: generateMarkdownReport(report),
  };
}

/**
 * Parse the staged diff to extract file changes for PR size calculation
 */
function calculateDiffSize(repoPath: string): number {
  try {
    const allDiff = execSync(`"${path.join(repoPath, "git")}" diff --cached`, {
      encoding: "utf-8",
    });

    let totalInsertions = 0;
    let totalDeletions = 0;

    for (const line of allDiff.split("\n")) {
      if (line.startsWith("+")) totalInsertions++;
      else if (line.startsWith("-") && !line.startsWith("---')) totalDeletions++;
    }

    return totalInsertions + totalDeletions;
  } catch (_err) {
    return -1;
  }
}

function generateMarkdownReport(report: typeof report): string {
  const timestamp = new Date().toISOString();

  let md = `\n# Release Readiness Report\n\n`;
  md += `**Generated:** ${timestamp}\n\n`;
  md += `## Verdict: ${report.verdict}\n\n`;

  if (report.blockingIssues.length === 0 && report.warnings.length === 0) {
    md += `> ✅ All checks passed. Ready for release.\n\n`;
  } else {
    if (report.blockingIssues.length > 0) {
      md += `\n### 🔴 Blocking Issues\n\n`;
      md += report.blockingIssues.map(i => `- ${i}`).join("\n") + "\n";
      md += `\n${Array(report.blockingIssues.length).fill("*").join("")} Release Blocked - resolve all issues above\n`;
    }
  }

  if (report.warnings.length > 0) {
    md += `\n### 🟡 Warnings\n\n`;
    md += report.warnings.map(w => `- ${w}`).join("\n") + "\n";
  }

  return md;
}
