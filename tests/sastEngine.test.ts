import fs from 'fs';
import os from 'os';
import path from 'path';
import { describe, expect, it } from 'vitest';
import { createLogger } from '../src/platform/core/logging/logger';
import { JobController } from '../src/platform/engines/jobs/JobController';
import { RepoStore } from '../src/repository-scanner/core/RepoStore';
import { RepositoryScanEngine } from '../src/repository-scanner/engines/RepositoryScanEngine';
import { SastReportingEngine } from '../src/repository-scanner/reporting/SastReportingEngine';

describe('RepositoryScanEngine', () => {
  it('scans a local fixture in a worker and writes reports', async () => {
    const root = process.cwd();
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sast-engine-'));
    const reportsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sast-engine-reports-'));
    const logger = createLogger('test', 'error');
    const store = new RepoStore(dataDir, logger);
    const repo = store.upsertRepo({
      name: 'sample',
      fullName: 'local/sample',
      url: 'https://github.com/local/sample',
      cloneUrl: 'https://github.com/local/sample.git',
    });
    const engine = new RepositoryScanEngine(
      store,
      new JobController(1),
      new SastReportingEngine(reportsDir),
      logger,
      root,
    );
    const scan = await engine.scanLocalDirectory(
      'local-scan-1',
      path.join(root, 'tests', 'fixtures', 'sast-sample'),
      repo,
    );
    expect(['completed', 'partial']).toContain(scan.status);
    expect(scan.findings.length).toBeGreaterThan(0);
    expect(scan.metrics?.files).toBeGreaterThan(0);
    expect(scan.files.html).toBeTruthy();
    expect(scan.files.sarif).toBeTruthy();
    expect(scan.scanners.some((s) => s.name === 'builtin' && s.status === 'ok')).toBe(true);
    expect(scan.qualityGate?.status).toBe('NOT CONFIGURED');
  }, 120000);

  it('cancels a SAST job through JobController', () => {
    const jobs = new JobController(1);
    jobs.create({ id: 'sast-cancel' });
    expect(jobs.requestCancel('sast-cancel')).toBe(true);
    expect(jobs.get('sast-cancel')?.cancelRequested).toBe(true);
  });
});
