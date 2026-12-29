import type { RepoScanRecord, ScanComparison, SastFinding } from '../models/types';

export function compareScans(current: RepoScanRecord, previous: RepoScanRecord | null): ScanComparison {
  if (!previous) {
    return {
      previousScanId: null,
      newVulnerabilities: vulnIds(current.findings),
      fixedVulnerabilities: [],
      existingVulnerabilities: [],
      newCodeSmells: smellIds(current.findings),
      fixedCodeSmells: [],
      newSecrets: secretIds(current.findings),
      duplicationDelta: null,
      complexityDelta: null,
      qualityGateChanged: false,
    };
  }

  const prevVuln = new Set(vulnIds(previous.findings));
  const currVuln = new Set(vulnIds(current.findings));
  const prevSmell = new Set(smellIds(previous.findings));
  const currSmell = new Set(smellIds(current.findings));
  const prevSecrets = new Set(secretIds(previous.findings));
  const currSecrets = new Set(secretIds(current.findings));

  return {
    previousScanId: previous.id,
    newVulnerabilities: [...currVuln].filter((id) => !prevVuln.has(id)),
    fixedVulnerabilities: [...prevVuln].filter((id) => !currVuln.has(id)),
    existingVulnerabilities: [...currVuln].filter((id) => prevVuln.has(id)),
    newCodeSmells: [...currSmell].filter((id) => !prevSmell.has(id)),
    fixedCodeSmells: [...prevSmell].filter((id) => !currSmell.has(id)),
    newSecrets: [...currSecrets].filter((id) => !prevSecrets.has(id)),
    duplicationDelta: delta(current.metrics?.duplicationPercent, previous.metrics?.duplicationPercent),
    complexityDelta: delta(current.metrics?.cyclomaticComplexity, previous.metrics?.cyclomaticComplexity),
    qualityGateChanged: (previous.qualityGate?.status || null) !== (current.qualityGate?.status || null),
  };
}

function active(findings: SastFinding[]): SastFinding[] {
  return findings.filter((f) => f.reviewStatus !== 'false-positive' && f.status !== 'false-positive');
}

function vulnIds(findings: SastFinding[]): string[] {
  return active(findings)
    .filter((f) => f.kind === 'vulnerability' || f.kind === 'hotspot' || f.kind === 'dependency' || f.kind === 'bug')
    .map((f) => f.fingerprint);
}

function smellIds(findings: SastFinding[]): string[] {
  return active(findings)
    .filter((f) => f.kind === 'code_smell')
    .map((f) => f.fingerprint);
}

function secretIds(findings: SastFinding[]): string[] {
  return active(findings)
    .filter((f) => f.kind === 'secret')
    .map((f) => f.fingerprint);
}

function delta(current?: number | null, previous?: number | null): number | null {
  if (current == null || previous == null) return null;
  return Number((current - previous).toFixed(2));
}
