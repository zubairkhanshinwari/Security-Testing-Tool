import fs from 'fs';
import path from 'path';
import type { Logger } from '../../platform/core/logging/logger';
import { JobController } from '../../platform/engines/jobs/JobController';
import { compareScans } from '../core/compare';
import { evaluateQualityGate, resolvePolicy } from '../core/qualityGate';
import { RepoStore } from '../core/RepoStore';
import { scoreFindings } from '../core/scores';
import { buildStandardsCoverage, enrichFindings } from '../standards/mapFinding';
import { tokenForRepo } from '../integrations/github/githubClient';
import type { RepoScanRecord, RepositoryRecord, ScannerRun } from '../models/types';
import { SastReportingEngine } from '../reporting/SastReportingEngine';
import { rmDirSafe, runIsolated } from '../workers/isolatedExec';

export interface StartScanInput {
  repository: RepositoryRecord;
  branch?: string;
  commitSha?: string;
  pullRequestNumber?: number | null;
  trigger: RepoScanRecord['trigger'];
  commitAuthor?: string;
  commitMessage?: string;
}

export class RepositoryScanEngine {
  constructor(
    private readonly store: RepoStore,
    private readonly jobs: JobController,
    private readonly reporting: SastReportingEngine,
    private readonly logger: Logger,
    private readonly rootDir: string,
  ) {}

  async runScan(scanId: string, input: StartScanInput, signal: AbortSignal, onProgress: (p: RepoScanRecord['progress']) => void): Promise<RepoScanRecord> {
    const branch = input.branch || input.repository.defaultBranch || 'main';
    const workspace = path.join(this.store.workspacesDir, scanId);
    fs.mkdirSync(workspace, { recursive: true });
    const startedAt = new Date().toISOString();

    let scan = this.baseRecord(scanId, input, branch, startedAt);
    this.store.saveScan(scan);

    try {
      onProgress({ stage: 'clone', message: 'Cloning repository in an isolated workspace…', percent: 8 });
      await this.cloneRepo(input.repository, branch, workspace, signal);
      const meta = await this.readGitMeta(workspace, signal);
      scan.commitSha = input.commitSha || meta.sha;
      scan.commitAuthor = input.commitAuthor || meta.author;
      scan.commitMessage = input.commitMessage || meta.message;
      this.store.saveScan({ ...scan, progress: { stage: 'analyze', message: 'Running scanners…', percent: 25 } });

      onProgress({ stage: 'analyze', message: 'Running isolated security and quality scanners…', percent: 30 });
      const analysis = await this.runWorker(workspace, scan.commitSha, signal, onProgress);
      if (analysis.error) throw new Error(analysis.error);

      const findings = enrichFindings(analysis.findings || []);
      const scanners: ScannerRun[] = analysis.scanners || [];
      const failed = scanners.filter((s) => s.status === 'failed');
      const skipped = scanners.filter((s) => s.status === 'skipped');
      const ranOk = scanners.filter((s) => s.status === 'ok');
      if (!ranOk.length) throw new Error('No scanner completed successfully');

      const scores = scoreFindings(findings);
      scan = {
        ...scan,
        findings,
        scanners,
        scannerVersions: Object.fromEntries(scanners.map((s) => [s.name, s.version])),
        metrics: analysis.metrics,
        languages: analysis.languages,
        ...scores,
        standards: buildStandardsCoverage(findings),
        status: failed.length || skipped.length ? 'partial' : 'completed',
        progress: { stage: 'report', message: 'Generating reports…', percent: 82 },
      };

      const previous = this.store.previousCompleted(input.repository.id, scanId);
      scan.comparison = compareScans(scan, previous);
      const policy = resolvePolicy(this.store.getQualityGate(), branch, input.pullRequestNumber || null);
      scan.qualityGate = evaluateQualityGate(policy, scan);
      if (previous && scan.comparison) {
        scan.comparison.qualityGateChanged = (previous.qualityGate?.status || null) !== scan.qualityGate.status;
      }

      onProgress({ stage: 'report', message: 'Writing HTML, PDF, SARIF, CSV, and JUnit reports…', percent: 88 });
      const files = await this.reporting.generate(scan);
      scan.files = files as Record<string, string>;
      scan.completedAt = new Date().toISOString();
      scan.progress = {
        stage: 'done',
        message: scan.status === 'partial' ? 'Partial scan complete — some scanners did not run' : 'Scan complete',
        percent: 100,
      };
      this.store.saveScan(scan);
      return scan;
    } catch (err: any) {
      const cancelled = /cancel/i.test(err?.message || '') || signal.aborted;
      scan.status = cancelled ? 'cancelled' : 'failed';
      const errorMessage = String(err?.message || err || 'Scan failed');
      scan.error = errorMessage;
      scan.completedAt = new Date().toISOString();
      scan.progress = { stage: cancelled ? 'cancelled' : 'error', message: errorMessage, percent: scan.progress.percent };
      this.store.saveScan(scan);
      throw err;
    } finally {
      rmDirSafe(workspace);
    }
  }

  async scanLocalDirectory(scanId: string, directory: string, repository: RepositoryRecord): Promise<RepoScanRecord> {
    const abort = new AbortController();
    const workspace = path.join(this.store.workspacesDir, scanId);
    fs.mkdirSync(workspace, { recursive: true });
    copyDir(directory, workspace);
    try {
      const analysis = await this.runWorker(workspace, 'local', abort.signal, () => undefined);
      if (analysis.error) throw new Error(analysis.error);
      const findings = enrichFindings(analysis.findings || []);
      const scores = scoreFindings(findings);
      const scan: RepoScanRecord = {
        ...this.baseRecord(scanId, { repository, trigger: 'manual' }, repository.defaultBranch, new Date().toISOString()),
        commitSha: 'local',
        findings,
        scanners: analysis.scanners || [],
        scannerVersions: Object.fromEntries((analysis.scanners || []).map((s: ScannerRun) => [s.name, s.version])),
        metrics: analysis.metrics,
        languages: analysis.languages,
        ...scores,
        standards: buildStandardsCoverage(findings),
        status: (analysis.scanners || []).some((s: ScannerRun) => s.status !== 'ok') ? 'partial' : 'completed',
        completedAt: new Date().toISOString(),
        progress: { stage: 'done', message: 'Scan complete', percent: 100 },
      };
      scan.qualityGate = evaluateQualityGate(this.store.getQualityGate(), scan);
      scan.comparison = compareScans(scan, null);
      scan.files = (await this.reporting.generate(scan)) as Record<string, string>;
      this.store.saveScan(scan);
      return scan;
    } finally {
      rmDirSafe(workspace);
    }
  }

  private baseRecord(scanId: string, input: StartScanInput, branch: string, startedAt: string): RepoScanRecord {
    return {
      id: scanId,
      repositoryId: input.repository.id,
      repositoryName: input.repository.fullName,
      repositoryUrl: input.repository.url,
      branch,
      commitSha: input.commitSha || '',
      commitAuthor: input.commitAuthor || '',
      commitMessage: input.commitMessage || '',
      pullRequestNumber: input.pullRequestNumber ?? null,
      trigger: input.trigger,
      status: 'running',
      startedAt,
      completedAt: null,
      scannerVersions: {},
      scanners: [],
      findings: [],
      metrics: null,
      languages: null,
      qualityScore: null,
      securityScore: null,
      optimizationScore: null,
      reliabilityRating: null,
      maintainabilityRating: null,
      optimizationRating: null,
      standards: null,
      qualityGate: null,
      comparison: null,
      files: {},
      progress: { stage: 'queued', message: 'Queued', percent: 0 },
    };
  }

  private async cloneRepo(repo: RepositoryRecord, branch: string, dest: string, signal: AbortSignal): Promise<void> {
    const token = tokenForRepo(this.store, repo.private);
    const extraEnv: Record<string, string> = {};
    if (token) {
      extraEnv.GIT_CONFIG_COUNT = '1';
      extraEnv.GIT_CONFIG_KEY_0 = 'http.extraHeader';
      extraEnv.GIT_CONFIG_VALUE_0 = `AUTHORIZATION: bearer ${token}`;
    }
    const timeoutMs = Number(process.env.SAST_CLONE_TIMEOUT_MS || 120000);
    const result = await runIsolated(
      'git',
      [
        'clone',
        '--depth',
        '1',
        '--single-branch',
        '--branch',
        branch,
        '--config',
        'core.hooksPath=/dev/null',
        repo.cloneUrl,
        dest,
      ],
      { cwd: this.store.workspacesDir, timeoutMs, signal, extraEnv },
    );
    if (result.timedOut) throw new Error('Repository clone timed out');
    if (result.code !== 0) {
      throw new Error(result.stderr.trim() || 'Failed to clone repository');
    }
    const size = dirSize(dest);
    const maxBytes = Number(process.env.SAST_MAX_REPO_BYTES || 200 * 1024 * 1024);
    if (size > maxBytes) throw new Error('Repository exceeds the maximum allowed scan size');
  }

  private async readGitMeta(workspace: string, signal: AbortSignal): Promise<{ sha: string; author: string; message: string }> {
    const result = await runIsolated('git', ['log', '-1', '--pretty=format:%H%n%an%n%s'], {
      cwd: workspace,
      timeoutMs: 15000,
      signal,
    });
    const [sha, author, message] = (result.stdout || '').split('\n');
    return { sha: sha || '', author: author || '', message: message || '' };
  }

  private async runWorker(
    workDir: string,
    commitSha: string,
    signal: AbortSignal,
    onProgress: (p: RepoScanRecord['progress']) => void,
  ): Promise<any> {
    const inputPath = path.join(workDir, '.sa-worker-input.json');
    const outputPath = path.join(workDir, '.sa-worker-output.json');
    fs.writeFileSync(inputPath, JSON.stringify({ workDir, commitSha }), 'utf8');
    const workerTs = path.join(this.rootDir, 'src', 'repository-scanner', 'workers', 'scanWorker.ts');
    const workerJs = path.join(this.rootDir, 'dist', 'src', 'repository-scanner', 'workers', 'scanWorker.js');
    const workerArgs = fs.existsSync(workerJs)
      ? [workerJs, inputPath, outputPath]
      : ['--import', 'tsx', workerTs, inputPath, outputPath];
    onProgress({ stage: 'analyze', message: 'Scanner worker started', percent: 40 });
    const timeoutMs = Number(process.env.SAST_SCAN_TIMEOUT_MS || 600000);
    const result = await runIsolated(process.execPath, workerArgs, {
      cwd: this.rootDir,
      timeoutMs,
      signal,
    });
    if (result.timedOut) throw new Error('Scanner worker timed out');
    if (!fs.existsSync(outputPath)) {
      throw new Error(result.stderr || 'Scanner worker produced no output');
    }
    const parsed = JSON.parse(fs.readFileSync(outputPath, 'utf8'));
    if (result.code !== 0 && !parsed.findings) {
      throw new Error(parsed.error || result.stderr || 'Scanner worker failed');
    }
    return parsed;
  }
}

function dirSize(dir: string): number {
  let total = 0;
  const stack = [dir];
  while (stack.length) {
    const current = stack.pop()!;
    let entries: fs.Dirent[] = [];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) stack.push(full);
      else {
        try {
          total += fs.statSync(full).size;
        } catch {
          /* ignore */
        }
      }
    }
  }
  return total;
}

function copyDir(src: string, dest: string): void {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const from = path.join(src, entry.name);
    const to = path.join(dest, entry.name);
    if (entry.isDirectory()) copyDir(from, to);
    else fs.copyFileSync(from, to);
  }
}
