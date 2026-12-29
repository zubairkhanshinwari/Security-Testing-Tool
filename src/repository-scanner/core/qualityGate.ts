import type { QualityGatePolicy, QualityGateResult, RepoScanRecord, ScanComparison, SastFinding } from '../models/types';

export const DEFAULT_QUALITY_GATE: QualityGatePolicy = {
  configured: false,
  maxCritical: 0,
  maxHigh: 0,
  maxNewBugs: 0,
  maxCodeSmells: null,
  maxDuplicationPercent: 5,
  minCoveragePercent: null,
  maxSecurityFindings: 0,
  failGithubCheck: false,
  blockDeployment: false,
  branchPolicies: {},
  pullRequestPolicy: null,
};

export function resolvePolicy(
  base: QualityGatePolicy,
  branch: string,
  pullRequestNumber: number | null,
): QualityGatePolicy {
  let policy = { ...base, branchPolicies: base.branchPolicies || {}, pullRequestPolicy: base.pullRequestPolicy || null };
  const branchOverlay = policy.branchPolicies?.[branch];
  if (branchOverlay) policy = { ...policy, ...branchOverlay, branchPolicies: policy.branchPolicies };
  if (pullRequestNumber && policy.pullRequestPolicy) {
    policy = { ...policy, ...policy.pullRequestPolicy, pullRequestPolicy: policy.pullRequestPolicy };
  }
  return policy;
}

export function evaluateQualityGate(
  policy: QualityGatePolicy,
  scan: Pick<RepoScanRecord, 'findings' | 'metrics' | 'comparison'>,
): QualityGateResult {
  if (!policy.configured) {
    return {
      status: 'NOT CONFIGURED',
      failures: [],
      warnings: ['Quality gate is not configured. Scans are informational until thresholds are saved.'],
      failGithubCheck: false,
      blockDeployment: false,
    };
  }

  const active = scan.findings.filter((f) => f.reviewStatus !== 'false-positive' && f.status !== 'false-positive');
  const failures: string[] = [];
  const warnings: string[] = [];

  const critical = count(active, (f) => f.severity === 'Critical' && isSecurity(f));
  const high = count(active, (f) => f.severity === 'High' && isSecurity(f));
  const security = count(active, isSecurity);
  const smells = count(active, (f) => f.kind === 'code_smell');
  const newBugs = scan.comparison
    ? scan.comparison.newVulnerabilities.length +
      active.filter((f) => f.kind === 'bug' && scan.comparison?.newVulnerabilities.includes(f.fingerprint)).length
    : count(active, (f) => f.kind === 'bug');

  checkMax(failures, 'Critical vulnerabilities', critical, policy.maxCritical);
  checkMax(failures, 'High vulnerabilities', high, policy.maxHigh);
  checkMax(failures, 'Security findings', security, policy.maxSecurityFindings);
  checkMax(failures, 'New bugs', newBugs, policy.maxNewBugs);
  checkMax(failures, 'Code smells', smells, policy.maxCodeSmells);

  if (policy.maxDuplicationPercent != null) {
    if (scan.metrics?.duplicationPercent == null) {
      warnings.push('Duplication threshold is set, but duplication could not be measured.');
    } else if (scan.metrics.duplicationPercent > policy.maxDuplicationPercent) {
      failures.push(
        `Code duplication ${scan.metrics.duplicationPercent}% exceeds ${policy.maxDuplicationPercent}%.`,
      );
    }
  }

  if (policy.minCoveragePercent != null) {
    if (scan.metrics?.coveragePercent == null) {
      warnings.push('Coverage threshold is set, but no coverage data was present in the repository.');
    } else if (scan.metrics.coveragePercent < policy.minCoveragePercent) {
      failures.push(`Coverage ${scan.metrics.coveragePercent}% is below ${policy.minCoveragePercent}%.`);
    }
  }

  const status = failures.length ? 'FAILED' : warnings.length ? 'WARNING' : 'PASSED';
  return {
    status,
    failures,
    warnings,
    failGithubCheck: Boolean(policy.failGithubCheck && status === 'FAILED'),
    blockDeployment: Boolean(policy.blockDeployment && status === 'FAILED'),
  };
}

function isSecurity(f: SastFinding): boolean {
  return f.kind === 'vulnerability' || f.kind === 'secret' || f.kind === 'dependency' || f.kind === 'hotspot';
}

function count(findings: SastFinding[], pred: (f: SastFinding) => boolean): number {
  return findings.filter(pred).length;
}

function checkMax(failures: string[], label: string, value: number, max: number | null): void {
  if (max == null) return;
  if (value > max) failures.push(`${label}: ${value} exceeds limit of ${max}.`);
}

export function comparisonChangedGate(
  previous: QualityGateResult | null | undefined,
  current: QualityGateResult,
): boolean {
  if (!previous) return current.status !== 'NOT CONFIGURED';
  return previous.status !== current.status;
}
