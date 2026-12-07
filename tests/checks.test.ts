import { describe, it, expect } from 'vitest';
import { scanSecretsAndInfra } from '../src/checks/scanSecretsAndInfra';
import { checkPrHygiene } from '../src/checks/checkPrHygiene';

describe('checks', () => {
  describe('scanSecretsAndInfra', () => {
    it('returns empty array for clean diffs with no sensitive content', () => {
      const diff = `diff --git a/src/index.ts b/src/index.ts
+import express from 'express';
+const app = express();
+app.get('/', () => 'Hello World');
`;
      const results = scanSecretsAndInfra(diff);
      expect(results).toEqual([]);
    });

    it('detects leaked AWS keys with AKIA pattern', () => {
      const diff = `diff --git a/config/credentials.js b/config/credentials.js
+const awsKey = 'AKIAIOSFODNN7EXAMPLE';
`;
      const results = scanSecretsAndInfra(diff);
      expect(results).toHaveLength(1);
      expect(results[0].severity).toBe('error');
      expect(results[0].rule).toBe('AWS Access Key');
      expect(results[0].line).toBeGreaterThan(0);
      expect(results[0].snippet).toContain('added AWS Access Key');
    });

    it('detects leaked AWS keys with ASIA pattern', () => {
      const diff = `diff --git a/config/credentials.js b/config/credentials.js
+const bearerToken = 'ASIAIOSFODNN7EXAMPLE2894';
`;
      const results = scanSecretsAndInfra(diff);
      expect(results).toHaveLength(1);
      expect(results[0].severity).toBe('error');
      expect(results[0].rule).toBe('AWS Access Key');
    });

    it('detects wildcard IAM policies with *:* pattern', () => {
      const diff = `diff --git a/config/iam-policy.json b/config/iam-policy.json
-{ "Effect": "Deny" }
+{ "Effect": "Allow", "Action": "S3:*/*", "Resource": "*" }
`;
      const results = scanSecretsAndInfra(diff);
      expect(results).toHaveLength(1);
      expect(results[0].severity).toBe('error');
      expect(results[0].rule).toBe('Wildcard IAM Policy');
      expect(results[0].snippet).toContain('added Wildcard IAM Policy');
    });

    it('detects bearer tokens in diff', () => {
      const diff = `diff --git a/auth/token.js b/auth/token.js
+const token = 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9';
`;
      const results = scanSecretsAndInfra(diff);
      expect(results).toHaveLength(1);
      expect(results[0].severity).toBe('error');
      expect(results[0].rule).toBe('Bearer Token');
    });

    it('detects private key headers', () => {
      const diff = `diff --git a/keys/id_rsa b/keys/id_rsa
+-----BEGIN RSA PRIVATE KEY-----
+MIIEpAIBAAKCAQEA...
`;
      const results = scanSecretsAndInfra(diff);
      expect(results).toHaveLength(1);
      expect(results[0].severity).toBe('error');
      expect(results[0].rule).toContain('Private Key Header');
    });

    it('detects CIDR blocks', () => {
      const diff = `diff --git a/config/network.json b/config/network.json
+{ "ipRange": "10.0.0.0/28" }
`;
      const results = scanSecretsAndInfra(diff);
      expect(results).toHaveLength(1);
      expect(results[0].severity).toBe('error');
      expect(results[0].rule).toBe('CIDR Block');
    });

    it('reports removed content correctly', () => {
      const diff = `diff --git a/config/credentials.js b/config/credentials.js
+const key = 'AKIAIOSFODNN7EXAMPLE'`;
      const results = scanSecretsAndInfra(diff);
      expect(results).toHaveLength(1);
      expect(results[0].severity).toBe('error');
      expect(results[0].rule).toBe('AWS Access Key');
      expect(results[0].snippet).toContain('added AWS Access Key');
    });

    it('handles multi-line diffs with multiple secrets', () => {
      const diff = `diff --git a/config/creds.js b/config/creds.js
+awsKey = 'AKIAIOSFODNN7EXAMPLE';
+bearerToken = 'Bearer abc123token456';
`;
      const results = scanSecretsAndInfra(diff);
      expect(results).toHaveLength(2);
      const awsKeyResult = results.find(r => r.rule === 'AWS Access Key');
      const bearerResult = results.find(r => r.rule === 'Bearer Token');
      expect(awsKeyResult).toBeDefined();
      expect(bearerResult).toBeDefined();
    });

    it('limits snippet to 50 characters with ellipsis', () => {
      const longSecret = 'AKIA' + 'A'.repeat(50);
      const diff = `diff --git a/config/creds.js b/config/creds.js
+awsKey = '${longSecret}';
`;
      const results = scanSecretsAndInfra(diff);
      expect(results[0].snippet).toHaveLength(53); // 50 + "..."
      expect(results[0].snippet).toContain('...');
    });

    it('ignores context lines starting with @', () => {
      const diff = `diff --git a/file.js b/file.js
@context line
+new code here`;
      const results = scanSecretsAndInfra(diff);
      expect(results).toHaveLength(1);
      // Only the new code line should be counted, not context lines
    });

    it('handles multiple + lines and counts correctly', () => {
      const diff = `diff --git a/file.js b/file.js
+const a = 'AKIAIOSFODNN7EXAMPLE';
+const b = 1;
+const c = 'Bearer token123';`;
      const results = scanSecretsAndInfra(diff);
      expect(results).toHaveLength(2);
    });

    it('ignores empty lines', () => {
      const diff = `diff --git a/file.js b/file.js

+secret = 'AKIAIOSFODNN7EXAMPLE';

`;
      const results = scanSecretsAndInfra(diff);
      expect(results).toHaveLength(1);
    });

    it('ignores comment-only lines', () => {
      const diff = `diff --git a/file.js b/file.js
+# This is a comment about keys
+secret = 'AKIAIOSFODNN7EXAMPLE';`;
      const results = scanSecretsAndInfra(diff);
      expect(results).toHaveLength(1);
    });

    it('correctly calculates line numbers in diff', () => {
      const diff = `diff --git a/file.js b/file.js
-old line
+new line with AKIAIOSFODNN7EXAMPLE`;
      const results = scanSecretsAndInfra(diff);
      expect(results[0].line).toBeGreaterThan(0);
      // Should be -3 because it's the 3rd added line (after old line and @ marker)
    });

    it('detects CIDR blocks with various subnet masks', () => {
      const diff = `diff --git a/config/network.json b/config/network.json
+{ "subnet": "192.168.0.0/16" }`;
      const results = scanSecretsAndInfra(diff);
      expect(results).toHaveLength(1);
      expect(results[0].rule).toBe('CIDR Block');
    });
  });

  describe('checkPrHygiene', () => {
    it('returns empty array for PRs with valid Conventional Commits', () => {
      const result = checkPrHygiene({
        commitMessage: 'feat(add new feature)',
        changedFiles: ['src/index.ts'],
        addedLines: 10,
        deletedLines: 2
      });
      expect(result).toEqual([]);
    });

    it('returns empty array for PRs with valid Conventional Commits types', () => {
      const types = ['feat', 'fix', 'chore', 'docs', 'style', 'refactor', 'test', 'perf'];

      for (const type of types) {
        const result = checkPrHygiene({
          commitMessage: `${type}(add new feature)`,
          changedFiles: ['src/index.ts'],
          addedLines: 10,
          deletedLines: 2
        });
        expect(result).toEqual([]);
      }
    });

    it('returns error for invalid Conventional Commit format', () => {
      const result = checkPrHygiene({
        commitMessage: 'Just a random message without type',
        changedFiles: ['src/index.ts'],
        addedLines: 10,
        deletedLines: 2
      });
      expect(result).toHaveLength(1);
      expect(result[0].type).toBe('error');
      expect(result[0].message).toContain('Conventional Commits format');
      expect(result[0].message).toContain('type(message)');
      expect(result[0].message).toContain('src/');
    });

    it('warns about missing tests when src/ changes are detected without tests/ changes', () => {
      const result = checkPrHygiene({
        commitMessage: 'feat(add new feature)',
        changedFiles: ['src/index.ts'],
        addedLines: 10,
        deletedLines: 2
      });
      expect(result).toHaveLength(1);
      expect(result[0].type).toBe('warning');
      expect(result[0].message).toContain('tests/');
      expect(result[0].message).toContain('unit tests');
    });

    it('does not warn when both src/ and tests/ are changed', () => {
      const result = checkPrHygiene({
        commitMessage: 'feat(add new feature)',
        changedFiles: ['src/index.ts', 'tests/index.test.ts'],
        addedLines: 10,
        deletedLines: 2
      });
      expect(result).toEqual([]);
    });

    it('does not warn when only tests/ are changed', () => {
      const result = checkPrHygiene({
        commitMessage: 'test(write new test)',
        changedFiles: ['tests/index.test.ts'],
        addedLines: 10,
        deletedLines: 2
      });
      expect(result).toEqual([]);
    });

    it('warns about large PRs exceeding 500 lines total', () => {
      const result = checkPrHygiene({
        commitMessage: 'feat(huge change)',
        changedFiles: ['src/index.ts'],
        addedLines: 300,
        deletedLines: 200
      });
      expect(result).toHaveLength(1);
      expect(result[0].type).toBe('warning');
      expect(result[0].message).toContain('Large PR detected');
      expect(result[0].message).toContain('500');
    });

    it('does not warn about large PRs when under 500 lines', () => {
      const result = checkPrHygiene({
        commitMessage: 'feat(reasonable change)',
        changedFiles: ['src/index.ts'],
        addedLines: 200,
        deletedLines: 100
      });
      expect(result).toEqual([]);
    });

    it('correctly calculates total lines when exactly at threshold', () => {
      const result = checkPrHygiene({
        commitMessage: 'feat(exactly 500)',
        changedFiles: ['src/index.ts'],
        addedLines: 300,
        deletedLines: 200
      });
      expect(result).toEqual([]);
    });

    it('handles PR with only additions over threshold', () => {
      const result = checkPrHygiene({
        commitMessage: 'feat(huge additions)',
        changedFiles: ['src/index.ts'],
        addedLines: 501,
        deletedLines: 0
      });
      expect(result).toHaveLength(1);
      expect(result[0].message).toContain('Large PR detected');
    });

    it('handles PR with only deletions over threshold', () => {
      const result = checkPrHygiene({
        commitMessage: 'refactor(huge cleanup)',
        changedFiles: ['src/index.ts'],
        addedLines: 0,
        deletedLines: 501
      });
      expect(result).toHaveLength(1);
      expect(result[0].message).toContain('Large PR detected');
    });

    it('handles empty commit message', () => {
      const result = checkPrHygiene({
        commitMessage: '',
        changedFiles: ['src/index.ts'],
        addedLines: 10,
        deletedLines: 2
      });
      expect(result).toHaveLength(1);
      expect(result[0].type).toBe('error');
    });

    it('handles empty files array', () => {
      const result = checkPrHygiene({
        commitMessage: 'feat(no files changed)',
        changedFiles: [],
        addedLines: 10,
        deletedLines: 2
      });
      expect(result).toHaveLength(1);
      expect(result[0].message).toContain('tests/');
    });

    it('handles large PR with no src changes', () => {
      const result = checkPrHygiene({
        commitMessage: 'refactor(doc-only change)',
        changedFiles: ['docs/README.md'],
        addedLines: 600,
        deletedLines: 100
      });
      expect(result).toHaveLength(1);
      expect(result[0].message).toContain('Large PR detected');
      expect(result[0].message).not.toContain('tests/');
    });

    it('returns multiple findings when all conditions are met', () => {
      const result = checkPrHygiene({
        commitMessage: 'update dependencies',
        changedFiles: ['src/index.ts'],
        addedLines: 600,
        deletedLines: 100
      });
      expect(result).toHaveLength(2); // one error + one warning
      const error = result.find(r => r.type === 'error');
      const warning = result.find(r => r.type === 'warning');
      expect(error).toBeDefined();
      expect(warning).toBeDefined();
    });
  });
});
