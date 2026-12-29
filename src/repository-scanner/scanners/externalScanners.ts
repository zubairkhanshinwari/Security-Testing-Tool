import fs from 'fs';
import path from 'path';
import type { LanguageDetection, ScannerRun, SastFinding } from '../models/types';
import { commandExists, runIsolated } from '../workers/isolatedExec';
import { mapSarifLevel, mapSemgrepSeverity, normalizeFinding, relPath } from './normalizeExternal';

export interface ExternalScanResult {
  findings: SastFinding[];
  run: ScannerRun;
}

const TIMEOUT = 180_000;

export async function runSemgrep(rootDir: string, commitSha: string | null, signal?: AbortSignal): Promise<ExternalScanResult> {
  return runOptional('semgrep', async () => {
    const started = Date.now();
    const version = await toolVersion('semgrep', ['--version']);
    const result = await runIsolated(
      'semgrep',
      ['--config', 'p/owasp-top-ten', '--json', '--quiet', '--metrics', 'off', rootDir],
      { cwd: rootDir, timeoutMs: TIMEOUT, signal },
    );
    if (result.timedOut) throw new Error('Semgrep timed out');
    if (result.code !== 0 && result.code !== 1) {
      throw new Error(result.stderr || `Semgrep exited ${result.code}`);
    }
    const parsed = JSON.parse(result.stdout || '{"results":[]}');
    const findings: SastFinding[] = (parsed.results || []).map((item: any) =>
      normalizeFinding({
        scanner: 'semgrep',
        ruleId: String(item.check_id || 'semgrep.rule'),
        title: String(item.check_id || 'Semgrep finding'),
        description: String(item.extra?.message || 'Semgrep reported a security issue.'),
        severity: mapSemgrepSeverity(item.extra?.severity),
        kind: 'vulnerability',
        filePath: relPath(rootDir, item.path || ''),
        startLine: Number(item.start?.line || 1),
        endLine: Number(item.end?.line || item.start?.line || 1),
        snippet: String(item.extra?.lines || ''),
        cwe: item.extra?.metadata?.cwe ? [].concat(item.extra.metadata.cwe).map(String) : [],
        owasp: item.extra?.metadata?.owasp ? [].concat(item.extra.metadata.owasp).map(String) : [],
        commitSha,
      }),
    );
    return { findings, run: okRun('semgrep', version, findings.length, started) };
  });
}

export async function runGitleaks(rootDir: string, commitSha: string | null, signal?: AbortSignal): Promise<ExternalScanResult> {
  return runOptional('gitleaks', async () => {
    const started = Date.now();
    const version = await toolVersion('gitleaks', ['version']);
    const report = path.join(rootDir, '.secureassess-gitleaks.json');
    const result = await runIsolated(
      'gitleaks',
      ['detect', '--no-git', '--source', rootDir, '--report-format', 'json', '--report-path', report, '--exit-code', '0'],
      { cwd: rootDir, timeoutMs: TIMEOUT, signal },
    );
    if (result.timedOut) throw new Error('Gitleaks timed out');
    let items: any[] = [];
    if (fs.existsSync(report)) {
      try {
        items = JSON.parse(fs.readFileSync(report, 'utf8') || '[]');
      } finally {
        fs.rmSync(report, { force: true });
      }
    }
    const findings = items.map((item) =>
      normalizeFinding({
        scanner: 'gitleaks',
        ruleId: String(item.RuleID || 'gitleaks.secret'),
        title: String(item.Description || 'Secret detected'),
        description: 'Gitleaks detected a credential or secret in source.',
        severity: 'Critical',
        confidence: 'High',
        kind: 'secret',
        filePath: relPath(rootDir, item.File || ''),
        startLine: Number(item.StartLine || 1),
        endLine: Number(item.EndLine || item.StartLine || 1),
        snippet: String(item.Match || item.Secret || ''),
        cwe: ['CWE-798'],
        owasp: ['A07:2021'],
        remediation: 'Revoke the secret, rotate it, and remove it from git history.',
        commitSha,
      }),
    );
    return { findings, run: okRun('gitleaks', version, findings.length, started) };
  });
}

export async function runTrivy(rootDir: string, commitSha: string | null, signal?: AbortSignal): Promise<ExternalScanResult> {
  return runOptional('trivy', async () => {
    const started = Date.now();
    const version = await toolVersion('trivy', ['--version']);
    const result = await runIsolated(
      'trivy',
      ['fs', '--quiet', '--format', 'json', '--scanners', 'vuln,secret,misconfig', rootDir],
      { cwd: rootDir, timeoutMs: TIMEOUT, signal },
    );
    if (result.timedOut) throw new Error('Trivy timed out');
    if (result.code !== 0) throw new Error(result.stderr || `Trivy exited ${result.code}`);
    const parsed = JSON.parse(result.stdout || '{"Results":[]}');
    const findings: SastFinding[] = [];
    for (const block of parsed.Results || []) {
      for (const vuln of block.Vulnerabilities || []) {
        findings.push(
          normalizeFinding({
            scanner: 'trivy',
            ruleId: String(vuln.VulnerabilityID || 'trivy.vuln'),
            title: String(vuln.Title || vuln.VulnerabilityID || 'Vulnerable dependency'),
            description: String(vuln.Description || 'Trivy reported a vulnerable dependency.'),
            severity: mapTrivy(vuln.Severity),
            kind: 'dependency',
            filePath: String(block.Target || ''),
            startLine: 1,
            snippet: `${vuln.PkgName || ''}@${vuln.InstalledVersion || ''}`,
            cwe: vuln.CweIDs || [],
            remediation: vuln.FixedVersion
              ? `Upgrade ${vuln.PkgName} to ${vuln.FixedVersion} or later.`
              : 'Upgrade or replace the vulnerable dependency.',
            references: vuln.References || [],
            commitSha,
          }),
        );
      }
      for (const secret of block.Secrets || []) {
        findings.push(
          normalizeFinding({
            scanner: 'trivy',
            ruleId: String(secret.RuleID || 'trivy.secret'),
            title: String(secret.Title || 'Secret detected'),
            description: 'Trivy detected a secret in the repository.',
            severity: 'Critical',
            kind: 'secret',
            filePath: String(block.Target || ''),
            startLine: Number(secret.StartLine || 1),
            snippet: String(secret.Match || ''),
            cwe: ['CWE-798'],
            commitSha,
          }),
        );
      }
    }
    return { findings, run: okRun('trivy', version, findings.length, started) };
  });
}

export async function runEslint(
  rootDir: string,
  languages: LanguageDetection,
  commitSha: string | null,
  signal?: AbortSignal,
): Promise<ExternalScanResult> {
  const relevant = languages.languages.includes('JavaScript') || languages.languages.includes('TypeScript');
  if (!relevant) {
    return { findings: [], run: skipRun('eslint', 'No JavaScript or TypeScript sources detected') };
  }
  return runOptional('eslint', async () => {
    const started = Date.now();
    const version = await toolVersion('eslint', ['--version']);
    const configPath = path.join(__dirname, 'eslint.sast.cjs');
    const result = await runIsolated(
      'eslint',
      ['--no-eslintrc', '-c', configPath, '-f', 'json', '--no-ignore', '.'],
      { cwd: rootDir, timeoutMs: TIMEOUT, signal },
    );
    if (result.timedOut) throw new Error('ESLint timed out');
    const parsed = JSON.parse(result.stdout || '[]');
    const findings: SastFinding[] = [];
    for (const file of parsed) {
      for (const msg of file.messages || []) {
        findings.push(
          normalizeFinding({
            scanner: 'eslint',
            ruleId: String(msg.ruleId || 'eslint'),
            title: String(msg.ruleId || 'ESLint issue'),
            description: String(msg.message || 'ESLint reported a code quality issue.'),
            severity: msg.severity === 2 ? 'Medium' : 'Low',
            kind: msg.ruleId === 'no-unused-vars' ? 'code_smell' : 'bug',
            filePath: relPath(rootDir, file.filePath || ''),
            startLine: Number(msg.line || 1),
            endLine: Number(msg.endLine || msg.line || 1),
            snippet: '',
            commitSha,
          }),
        );
      }
    }
    return { findings, run: okRun('eslint', version, findings.length, started) };
  });
}

export async function runPhpstan(
  rootDir: string,
  languages: LanguageDetection,
  commitSha: string | null,
  signal?: AbortSignal,
): Promise<ExternalScanResult> {
  if (!languages.languages.includes('PHP')) {
    return { findings: [], run: skipRun('phpstan', 'No PHP sources detected') };
  }
  return runOptional('phpstan', async () => {
    const started = Date.now();
    const version = await toolVersion('phpstan', ['--version']);
    const result = await runIsolated('phpstan', ['analyse', '--error-format=json', '--no-progress', '.'], {
      cwd: rootDir,
      timeoutMs: TIMEOUT,
      signal,
    });
    if (result.timedOut) throw new Error('PHPStan timed out');
    const parsed = JSON.parse(result.stdout || '{"files":{}}');
    const findings: SastFinding[] = [];
    for (const [file, info] of Object.entries<any>(parsed.files || {})) {
      for (const msg of info.messages || []) {
        findings.push(
          normalizeFinding({
            scanner: 'phpstan',
            ruleId: 'phpstan',
            title: 'PHPStan issue',
            description: String(msg.message || msg),
            severity: 'Medium',
            kind: 'bug',
            filePath: relPath(rootDir, file),
            startLine: Number(msg.line || 1),
            commitSha,
          }),
        );
      }
    }
    return { findings, run: okRun('phpstan', version, findings.length, started) };
  });
}

export async function runNpmAudit(rootDir: string, commitSha: string | null, signal?: AbortSignal): Promise<ExternalScanResult> {
  const lock = path.join(rootDir, 'package-lock.json');
  if (!fs.existsSync(lock) && !fs.existsSync(path.join(rootDir, 'package.json'))) {
    return { findings: [], run: skipRun('npm-audit', 'No Node.js package manifest found') };
  }
  return runOptional('npm', async () => {
    const started = Date.now();
    const version = await toolVersion('npm', ['--version']);
    const args = fs.existsSync(lock)
      ? ['audit', '--package-lock-only', '--json']
      : ['audit', '--json'];
    const result = await runIsolated('npm', args, { cwd: rootDir, timeoutMs: TIMEOUT, signal });
    if (result.timedOut) throw new Error('npm audit timed out');
    let parsed: any = {};
    try {
      parsed = JSON.parse(result.stdout || '{}');
    } catch {
      throw new Error(result.stderr || 'npm audit did not return JSON');
    }
    if (parsed.error) throw new Error(parsed.error.summary || parsed.error.code || 'npm audit failed');
    const findings: SastFinding[] = [];
    const vulns = parsed.vulnerabilities || {};
    for (const [name, info] of Object.entries<any>(vulns)) {
      findings.push(
        normalizeFinding({
          scanner: 'npm-audit',
          ruleId: `npm.${name}`,
          title: `Vulnerable dependency: ${name}`,
          description: String(info.title || info.via?.[0]?.title || `npm audit reported ${name}`),
          severity: mapNpm(info.severity),
          kind: 'dependency',
          filePath: fs.existsSync(lock) ? 'package-lock.json' : 'package.json',
          startLine: 1,
          snippet: `${name} ${info.range || ''}`.trim(),
          remediation: info.fixAvailable ? 'Apply the npm audit recommended upgrade.' : 'Review and replace the vulnerable dependency.',
          commitSha,
        }),
      );
    }
    return { findings, run: okRun('npm-audit', version, findings.length, started) };
  }, 'npm-audit');
}

async function runOptional(
  binary: string,
  work: () => Promise<ExternalScanResult>,
  displayName = binary,
): Promise<ExternalScanResult> {
  const available = await commandExists(binary);
  if (!available) {
    return { findings: [], run: skipRun(displayName, `${displayName} is not installed`) };
  }
  try {
    return await work();
  } catch (err: any) {
    return {
      findings: [],
      run: {
        name: displayName,
        version: null,
        status: 'failed',
        findings: 0,
        durationMs: 0,
        message: err?.message || String(err),
      },
    };
  }
}

async function toolVersion(command: string, args: string[]): Promise<string | null> {
  try {
    const result = await runIsolated(command, args, { cwd: process.cwd(), timeoutMs: 8000 });
    return (result.stdout || result.stderr).split('\n')[0].trim() || null;
  } catch {
    return null;
  }
}

function okRun(name: string, version: string | null, findings: number, started: number): ScannerRun {
  return { name, version, status: 'ok', findings, durationMs: Date.now() - started };
}

function skipRun(name: string, message: string): ScannerRun {
  return { name, version: null, status: 'skipped', findings: 0, durationMs: 0, message };
}

function mapTrivy(value: string | undefined) {
  const v = String(value || '').toUpperCase();
  if (v === 'CRITICAL') return 'Critical' as const;
  if (v === 'HIGH') return 'High' as const;
  if (v === 'MEDIUM') return 'Medium' as const;
  if (v === 'LOW') return 'Low' as const;
  return 'Medium' as const;
}

function mapNpm(value: string | undefined) {
  return mapTrivy(value);
}

export { mapSarifLevel };
