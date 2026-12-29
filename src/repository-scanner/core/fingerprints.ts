import crypto from 'crypto';
import type { SastFinding } from '../models/types';

export function findingFingerprint(input: {
  scanner: string;
  ruleId: string;
  filePath: string;
  snippet: string;
  title: string;
}): string {
  const normalizedSnippet = String(input.snippet || '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 240);
  const raw = [input.ruleId, input.filePath.replace(/\\/g, '/'), normalizedSnippet || input.title].join('|');
  return crypto.createHash('sha256').update(raw).digest('hex').slice(0, 24);
}

export function findingId(fingerprint: string, startLine: number): string {
  return `sast-${fingerprint.slice(0, 12)}-${startLine}`;
}

export function dedupeFindings(findings: SastFinding[]): SastFinding[] {
  const byKey = new Map<string, SastFinding>();
  for (const finding of findings) {
    const key = `${finding.fingerprint}|${finding.filePath}|${finding.startLine}`;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, finding);
      continue;
    }
    if (severityRank(finding.severity) < severityRank(existing.severity)) {
      byKey.set(key, { ...finding, scanner: `${existing.scanner},${finding.scanner}` });
    } else if (existing.scanner !== finding.scanner && !existing.scanner.includes(finding.scanner)) {
      existing.scanner = `${existing.scanner},${finding.scanner}`;
    }
  }
  return [...byKey.values()];
}

function severityRank(severity: SastFinding['severity']): number {
  return { Critical: 0, High: 1, Medium: 2, Low: 3, Informational: 4 }[severity];
}
