import path from 'path';
import type { FindingKind, SastConfidence, SastFinding, SastSeverity } from '../models/types';
import { findingFingerprint, findingId } from '../core/fingerprints';
import { redactSnippet } from '../core/pathSafety';
import { enrichFinding } from '../standards/mapFinding';

export function normalizeFinding(input: {
  scanner: string;
  ruleId: string;
  title: string;
  description: string;
  severity: SastSeverity;
  confidence?: SastConfidence;
  kind: FindingKind;
  filePath: string;
  startLine: number;
  endLine?: number;
  snippet?: string;
  cwe?: string[];
  owasp?: string[];
  remediation?: string;
  references?: string[];
  commitSha?: string | null;
}): SastFinding {
  const snippet = redactSnippet(input.snippet || '').slice(0, 400);
  const fingerprint = findingFingerprint({
    scanner: input.scanner,
    ruleId: input.ruleId,
    filePath: input.filePath,
    snippet,
    title: input.title,
  });
  const confirmed = input.kind === 'secret' || input.confidence === 'Confirmed';
  return enrichFinding({
    id: findingId(fingerprint, input.startLine || 1),
    fingerprint,
    scanner: input.scanner,
    ruleId: input.ruleId,
    title: input.title,
    description: input.description,
    severity: input.severity,
    confidence: input.confidence || 'Medium',
    kind: input.kind,
    confirmed,
    hotspot: input.kind === 'hotspot',
    filePath: input.filePath.replace(/\\/g, '/'),
    startLine: input.startLine || 1,
    endLine: input.endLine || input.startLine || 1,
    snippet,
    cwe: input.cwe || [],
    owasp: input.owasp || [],
    remediation: input.remediation || 'Review the finding and apply the recommended secure coding fix.',
    references: input.references || [],
    firstDetectedCommit: input.commitSha || null,
    status: 'open',
    reviewStatus: 'unreviewed',
  });
}

export function relPath(rootDir: string, filePath: string): string {
  const rel = path.relative(rootDir, filePath);
  return (rel.startsWith('..') ? filePath : rel).replace(/\\/g, '/');
}

export function mapSemgrepSeverity(value: string | undefined): SastSeverity {
  const v = String(value || '').toUpperCase();
  if (v === 'ERROR' || v === 'CRITICAL') return 'High';
  if (v === 'WARNING') return 'Medium';
  if (v === 'INFO') return 'Low';
  return 'Medium';
}

export function mapSarifLevel(value: string | undefined): SastSeverity {
  const v = String(value || '').toLowerCase();
  if (v === 'error') return 'High';
  if (v === 'warning') return 'Medium';
  return 'Low';
}
