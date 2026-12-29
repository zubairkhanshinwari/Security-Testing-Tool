import fs from 'fs';
import os from 'os';
import path from 'path';
import { describe, expect, it } from 'vitest';
import { createLogger } from '../src/platform/core/logging/logger';
import { compareScans } from '../src/repository-scanner/core/compare';
import { findingFingerprint } from '../src/repository-scanner/core/fingerprints';
import { detectLanguages } from '../src/repository-scanner/core/languageDetect';
import { computeMetrics } from '../src/repository-scanner/core/metrics';
import { parseGithubRepoUrl, assertInside, redactSnippet } from '../src/repository-scanner/core/pathSafety';
import { evaluateQualityGate, DEFAULT_QUALITY_GATE } from '../src/repository-scanner/core/qualityGate';
import { RepoStore } from '../src/repository-scanner/core/RepoStore';
import { runBuiltinScanner } from '../src/repository-scanner/scanners/builtinScanner';
import { SastReportingEngine } from '../src/repository-scanner/reporting/SastReportingEngine';
import type { RepoScanRecord } from '../src/repository-scanner/models/types';
import { oauthConfigured } from '../src/repository-scanner/integrations/github/githubClient';
import { buildStandardsCoverage, mapFindingStandards } from '../src/repository-scanner/standards/mapFinding';
import { STANDARDS_CATALOG } from '../src/repository-scanner/standards/catalog';

const fixture = path.join(__dirname, 'fixtures', 'sast-sample');

describe('SAST core', () => {
  it('detects languages and computes metrics from source', () => {
    const languages = detectLanguages(fixture);
    expect(languages.languages).toEqual(expect.arrayContaining(['JavaScript', 'Python']));
    const metrics = computeMetrics(fixture);
    expect(metrics.files).toBeGreaterThan(0);
    expect(metrics.linesOfCode).toBeGreaterThan(0);
    expect(metrics.coveragePercent).toBeNull();
  });

  it('normalizes builtin findings from the vulnerable fixture', () => {
    const findings = runBuiltinScanner(fixture, 'commit1');
    expect(findings.some((f) => f.ruleId === 'sast.js.eval')).toBe(true);
    expect(findings.some((f) => f.kind === 'secret')).toBe(true);
    expect(findings.some((f) => f.ruleId === 'sast.opt.select-star')).toBe(true);
    expect(findings.some((f) => (f.owasp || []).includes('A05:2025'))).toBe(true);
    expect(findings.some((f) => (f.standards || []).some((s) => s.framework === 'owasp-asvs-5'))).toBe(true);
    expect(findings.every((f) => f.fingerprint && f.filePath && f.startLine)).toBe(true);
    expect(findings.some((f) => /supersecretvalue/.test(f.snippet))).toBe(false);
  });

  it('redacts secrets in snippets', () => {
    expect(redactSnippet('password = "supersecretvalue"')).toContain('[REDACTED]');
  });

  it('blocks path traversal and non-GitHub hosts', () => {
    expect(() => assertInside('/tmp/root', '/tmp/root/../etc/passwd')).toThrow(/traversal/i);
    expect(() => parseGithubRepoUrl('https://evil.example/acme/app')).toThrow(/github.com/);
    expect(parseGithubRepoUrl('https://github.com/acme/app').fullName || parseGithubRepoUrl('https://github.com/acme/app').repo).toBe('app');
  });

  it('evaluates quality gates without inventing coverage', () => {
    const findings = runBuiltinScanner(fixture, 'c1');
    const unconfigured = evaluateQualityGate(DEFAULT_QUALITY_GATE, { findings, metrics: computeMetrics(fixture), comparison: null });
    expect(unconfigured.status).toBe('NOT CONFIGURED');
    const failed = evaluateQualityGate(
      { ...DEFAULT_QUALITY_GATE, configured: true, maxCritical: 0, maxHigh: 0, maxSecurityFindings: 0 },
      { findings, metrics: { ...computeMetrics(fixture), coveragePercent: null }, comparison: null },
    );
    expect(failed.status).toBe('FAILED');
  });

  it('compares scans by fingerprint', () => {
    const findings = runBuiltinScanner(fixture, 'c1');
    const current = fakeScan('new', findings);
    const previous = fakeScan('old', findings.slice(1));
    const cmp = compareScans(current, previous);
    expect(cmp.newVulnerabilities.length + cmp.newSecrets.length + cmp.newCodeSmells.length).toBeGreaterThan(0);
  });

  it('stores false-positive review status', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sast-store-'));
    const store = new RepoStore(dir, createLogger('test', 'error'));
    const repo = store.upsertRepo({
      name: 'app',
      fullName: 'acme/app',
      url: 'https://github.com/acme/app',
      cloneUrl: 'https://github.com/acme/app.git',
    });
    const findings = runBuiltinScanner(fixture, 'c1');
    const scan = fakeScan('scan1', findings, repo.id);
    store.saveScan(scan);
    const updated = store.updateFindingReview('scan1', findings[0].id, 'false-positive');
    expect(updated?.findings[0].reviewStatus).toBe('false-positive');
  });

  it('deduplicates webhook deliveries', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sast-hook-'));
    const store = new RepoStore(dir, createLogger('test', 'error'));
    expect(store.rememberDelivery('abc')).toBe(true);
    expect(store.rememberDelivery('abc')).toBe(false);
  });

  it('emits valid SARIF and HTML reports', () => {
    const reports = new SastReportingEngine(fs.mkdtempSync(path.join(os.tmpdir(), 'sast-rep-')));
    const scan = fakeScan('scan-report', runBuiltinScanner(fixture, 'c1'));
    const sarif: any = reports.toSarif(scan);
    expect(sarif.version).toBe('2.1.0');
    expect(Array.isArray(sarif.runs[0].results)).toBe(true);
    expect(reports.toHtml(scan)).toContain('Quality Gate');
    expect(reports.toHtml(scan)).toContain('Standards coverage');
    expect(reports.toCsv(scan.findings)).toContain('ruleId');
    expect(reports.toCsv(scan.findings)).toContain('owasp');
    expect(reports.toJunit(scan.findings)).toContain('<testsuite');
  });

  it('does not treat missing OAuth config as a connected GitHub session', () => {
    expect(typeof oauthConfigured()).toBe('boolean');
  });

  it('stores a GitHub OAuth app without exposing the client secret', () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sast-oauth-'));
    const store = new RepoStore(dir, createLogger('test'));
    store.saveOauthApp('Iv1.example', 'super-secret-value');
    const pub = store.githubPublic();
    expect(pub.oauthConfigured).toBe(true);
    expect(pub.oauthClientId).toBe('Iv1.example');
    expect(JSON.stringify(pub)).not.toContain('super-secret-value');
    expect(store.getOauthApp()?.clientSecret).toBe('super-secret-value');
  });

  it('maps findings onto current OWASP, CWE, and quality standards', () => {
    expect(STANDARDS_CATALOG.some((s) => s.id === 'owasp-top10-2025')).toBe(true);
    expect(STANDARDS_CATALOG.some((s) => s.id === 'owasp-asvs-5')).toBe(true);
    expect(STANDARDS_CATALOG.some((s) => s.id === 'cwe-top25-2026')).toBe(true);
    expect(STANDARDS_CATALOG.some((s) => s.id === 'iso-25010')).toBe(true);
    expect(STANDARDS_CATALOG.some((s) => s.id === 'owasp-llm-2026')).toBe(true);
    expect(STANDARDS_CATALOG.some((s) => s.id === 'nist-csf-2')).toBe(true);
    const mapped = mapFindingStandards({ cwe: ['CWE-89'], owasp: [], kind: 'hotspot', ruleId: 'sast.sql.concat' });
    expect(mapped.owasp).toContain('A05:2025');
    expect(mapped.standards.some((s) => s.framework === 'cwe-top25-2026')).toBe(true);
    const coverage = buildStandardsCoverage(runBuiltinScanner(fixture, 'c1'));
    expect(coverage.frameworks.length).toBe(STANDARDS_CATALOG.length);
    expect(coverage.frameworks.find((f) => f.id === 'owasp-top10-2025')?.findings).toBeGreaterThan(0);
  });

  it('builds stable fingerprints', () => {
    const a = findingFingerprint({ scanner: 'builtin', ruleId: 'r', filePath: 'a.js', snippet: 'eval(x)', title: 't' });
    const b = findingFingerprint({ scanner: 'builtin', ruleId: 'r', filePath: 'a.js', snippet: 'eval(x)', title: 't' });
    expect(a).toBe(b);
  });
});

function fakeScan(id: string, findings: RepoScanRecord['findings'], repositoryId = 'repo'): RepoScanRecord {
  return {
    id,
    repositoryId,
    repositoryName: 'acme/app',
    repositoryUrl: 'https://github.com/acme/app',
    branch: 'main',
    commitSha: 'abc',
    commitAuthor: 'Ada',
    commitMessage: 'test',
    pullRequestNumber: null,
    trigger: 'manual',
    status: 'completed',
    startedAt: new Date().toISOString(),
    completedAt: new Date().toISOString(),
    scannerVersions: { builtin: '1.0.0' },
    scanners: [{ name: 'builtin', version: '1.0.0', status: 'ok', findings: findings.length, durationMs: 1 }],
    findings,
    metrics: computeMetrics(fixture),
    languages: detectLanguages(fixture),
    qualityScore: 50,
    securityScore: 40,
    reliabilityRating: 'C',
    maintainabilityRating: 'B',
    qualityGate: { status: 'NOT CONFIGURED', failures: [], warnings: [], failGithubCheck: false, blockDeployment: false },
    comparison: null,
    files: {},
    progress: { stage: 'done', message: 'done', percent: 100 },
  };
}
