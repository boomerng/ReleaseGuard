/**
 * Release Readiness MCP Server
 *
 * STDIO-based MCP server exposing three deterministic checks:
 * - scan_secrets_and_infra
 * - check_pr_hygiene
 * - generate_release_brief
 */

import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";

// Re-export core check functions for CLI reuse
export {
  scanDiffsForSecretsAndInfra,
  checkPRHygiene,
  generateReleaseBrief,
} from "./checks";

const server = McpServer.create({
  name: "release-readiness",
  version: "1.0.0",
});

// Schema definitions
const ScanDiffsSchema = z.object({
  repoPath: z.string().describe("Path to the repository to scan"),
});

const ReleaseBriefSchema = z.object({
  repoPath: z.string().describe("Path to the repository to analyze"),
});

// Register tools with MCP server
server.tool(
  "scan_secrets_and_infra",
  "Scans staged git diffs or recent commits for hardcoded secrets/API keys and high-risk infrastructure changes like wildcard IAM policies or unencrypted storage.",
  ScanDiffsSchema,
  async ({ repoPath }) => {
    const result = scanDiffsForSecretsAndInfra(repoPath);
    if (result.error) {
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({ error: result.error }, null, 2),
          },
        ],
      };
    }
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(result, null, 2),
        },
      ],
    };
  }
);

server.tool(
  "check_pr_hygiene",
  "Verifies commit message conventions, checks if source file changes have corresponding test updates, and flags oversized PR diffs over 500 lines.",
  ScanDiffsSchema,
  async ({ repoPath }) => {
    const result = checkPRHygiene(repoPath);
    if (result.error) {
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({ error: result.error }, null, 2),
          },
        ],
      };
    }
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(result, null, 2),
        },
      ],
    };
  }
);

server.tool(
  "generate_release_brief",
  "Runs all checks above and outputs a structured Markdown executive Release Readiness Report with PASS, WARN, or BLOCK verdict.",
  ReleaseBriefSchema,
  async ({ repoPath }) => {
    const result = generateReleaseBrief(repoPath);
    if (result.error) {
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({ error: result.error }, null, 2),
          },
        ],
      };
    }
    return {
      content: [
        {
          type: "text",
          text: result.markdown,
        },
      ],
    };
  }
);

await server.run({
  transport: process.stdin,
});
