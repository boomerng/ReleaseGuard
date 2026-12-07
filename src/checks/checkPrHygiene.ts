export function checkPrHygiene({ commitMessage, changedFiles, addedLines, deletedLines }: {
  commitMessage: string;
  changedFiles: string[];
  addedLines: number;
  deletedLines: number;
}) {
  const findings: Array<{ type: 'error' | 'warning'; message: string }> = [];

  // Validate Conventional Commits
  const conventionalCommits = ['feat', 'fix', 'chore', 'docs', 'style', 'refactor', 'test', 'perf'];
  const hasConventionalCommit = conventionalCommits.some(type => commitMessage.startsWith(`type(${type})`));

  if (!hasConventionalCommit) {
    findings.push({
      type: 'error',
      message: `Commit message must follow Conventional Commits format: type(message) where type is one of: ${conventionalCommits.join(', ')}`
    });
  }

  // Flag src/ changes missing tests/ changes
  const hasSrcChanges = changedFiles.some(file => file.startsWith('src/'));
  const hasTestsChanges = changedFiles.some(file => file.startsWith('tests/'));

  if (hasSrcChanges && !hasTestsChanges) {
    findings.push({
      type: 'warning',
      message: 'Source code changes detected in src/ but no corresponding tests/ changes. Consider adding unit tests.'
    });
  }

  // Warn when addedLines + deletedLines > 500
  const totalChanges = addedLines + deletedLines;
  if (totalChanges > 500) {
    findings.push({
      type: 'warning',
      message: `Large PR detected: ${addedLines} lines added + ${deletedLines} lines deleted = ${totalChanges} total changes (>500)`
    });
  }

  return findings;
}
