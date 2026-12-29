import type { Express, Request, Response } from 'express';
import crypto from 'crypto';
import type { Logger } from '../../platform/core/logging/logger';
import { JobController } from '../../platform/engines/jobs/JobController';
import { RepoStore } from '../core/RepoStore';
import { parseGithubRepoUrl } from '../core/pathSafety';
import { RepositoryScanEngine } from '../engines/RepositoryScanEngine';
import {
  buildAuthorizeUrl,
  createOauthState,
  exchangeCode,
  fetchGithubUser,
  fetchRepo,
  listAccessibleRepos,
  listBranches,
  oauthConfigured,
  setOauthCredentialProvider,
} from '../integrations/github/githubClient';
import { parseGithubEvent, shouldScanPullRequest, verifyGithubSignature } from '../integrations/github/webhook';
import type { QualityGatePolicy, RepositoryRecord } from '../models/types';
import { STANDARDS_CATALOG } from '../standards/catalog';
import { buildStandardsCoverage, enrichFindings } from '../standards/mapFinding';

const oauthStates = new Map<string, number>();

export function registerSastRoutes(
  app: Express,
  deps: {
    store: RepoStore;
    jobs: JobController;
    engine: RepositoryScanEngine;
    logger: Logger;
    port: number;
  },
): void {
  const { store, jobs, engine, logger, port } = deps;

  setOauthCredentialProvider(() => {
    if (process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET) {
      return { clientId: process.env.GITHUB_CLIENT_ID, clientSecret: process.env.GITHUB_CLIENT_SECRET };
    }
    return store.getOauthApp();
  });

  app.get('/api/sast/health', (_req, res) => {
    res.json({
      ok: true,
      module: 'Repository Security & Code Quality Scanner',
      github: store.githubPublic(),
      repos: store.listRepos().length,
      jobs: { running: jobs.runningJobs().length },
    });
  });

  app.get('/api/sast/github/status', (_req, res) => {
    res.json(store.githubPublic());
  });

  app.post('/api/sast/github/oauth-app', (req, res) => {
    const clientId = String(req.body?.clientId || '').trim();
    const clientSecret = String(req.body?.clientSecret || '').trim();
    if (!clientId || !clientSecret) {
      return res.status(400).json({ error: 'GitHub Client ID and Client Secret are required.' });
    }
    store.saveOauthApp(clientId, clientSecret);
    res.json({ ok: true, ...store.githubPublic() });
  });

  app.get('/api/sast/github/connect', (req, res) => {
    if (!oauthConfigured()) {
      return res.status(400).json({
        error: 'GitHub OAuth is not configured. Save a GitHub OAuth App Client ID and Client Secret first.',
      });
    }
    const state = createOauthState();
    oauthStates.set(state, Date.now() + 10 * 60 * 1000);
    const redirectUri = redirectUriFor(req, port);
    res.json({ url: buildAuthorizeUrl(redirectUri, state) });
  });

  app.get('/api/sast/github/callback', async (req, res) => {
    try {
      const code = String(req.query.code || '');
      const state = String(req.query.state || '');
      const expires = oauthStates.get(state);
      oauthStates.delete(state);
      if (!code || !expires || expires < Date.now()) {
        return res.status(400).send('Invalid or expired GitHub OAuth state');
      }
      const redirectUri = redirectUriFor(req, port);
      const exchanged = await exchangeCode(code, redirectUri);
      const user = await fetchGithubUser(exchanged.token);
      store.saveGithubToken(exchanged.token, user.login, exchanged.scopes);
      res.redirect('/sast.html#/connect?connected=1');
    } catch (err: any) {
      res.status(400).send(err?.message || 'GitHub OAuth failed');
    }
  });

  app.post('/api/sast/github/disconnect', (_req, res) => {
    store.clearGithub();
    res.json({ ok: true });
  });

  app.get('/api/sast/github/repos', async (_req, res) => {
    try {
      const token = store.getGithubToken();
      if (!token) return res.status(401).json({ error: 'Connect GitHub first' });
      const repos = await listAccessibleRepos(token);
      res.json({
        repos: repos.map((r) => ({
          githubId: r.id,
          name: r.name,
          fullName: r.full_name,
          url: r.html_url,
          private: Boolean(r.private),
          defaultBranch: r.default_branch,
        })),
      });
    } catch (err: any) {
      res.status(400).json({ error: err?.message || 'Failed to list GitHub repositories' });
    }
  });

  app.get('/api/sast/repos', (_req, res) => {
    res.json({ repos: store.listRepos() });
  });

  app.post('/api/sast/repos', async (req, res) => {
    try {
      if (!req.body?.authorized) {
        return res.status(400).json({ error: 'Confirm you are authorized to scan this repository.' });
      }
      const parsed = parseGithubRepoUrl(String(req.body.url || req.body.cloneUrl || ''));
      const token = store.getGithubToken();
      let meta: any = null;
      try {
        meta = await fetchRepo(parsed.owner, parsed.repo, token);
      } catch (err: any) {
        if (!token) {
          return res.status(400).json({
            error: 'Repository is private or GitHub API is unavailable. Connect GitHub or use a public repository.',
          });
        }
        throw err;
      }
      let branches = [meta.default_branch || 'main'];
      try {
        branches = await listBranches(parsed.owner, parsed.repo, token);
      } catch {
        /* keep default */
      }
      const repo = store.upsertRepo({
        githubId: meta.id || null,
        name: meta.name || parsed.repo,
        fullName: meta.full_name || `${parsed.owner}/${parsed.repo}`,
        url: parsed.url,
        cloneUrl: parsed.cloneUrl,
        private: Boolean(meta.private),
        defaultBranch: meta.default_branch || 'main',
        branches,
        monitoredBranches: req.body.monitoredBranches || [meta.default_branch || 'main'],
        autoScan: Boolean(req.body.autoScan),
        pullRequestScan: Boolean(req.body.pullRequestScan),
        scheduledScan: Boolean(req.body.scheduledScan),
        source: token ? 'github-oauth' : 'public-url',
      });
      res.status(201).json(repo);
    } catch (err: any) {
      res.status(400).json({ error: err?.message || 'Failed to add repository' });
    }
  });

  app.get('/api/sast/repos/:id', (req, res) => {
    const repo = store.getRepo(req.params.id);
    if (!repo) return res.status(404).json({ error: 'Repository not found' });
    res.json({ repo, scans: store.listScans(repo.id) });
  });

  app.patch('/api/sast/repos/:id', (req, res) => {
    const allowed = ['monitoredBranches', 'autoScan', 'pullRequestScan', 'scheduledScan', 'scheduleCron', 'defaultBranch'];
    const patch: Record<string, unknown> = {};
    for (const key of allowed) {
      if (key in (req.body || {})) patch[key] = req.body[key];
    }
    const repo = store.updateRepo(req.params.id, patch);
    if (!repo) return res.status(404).json({ error: 'Repository not found' });
    res.json(repo);
  });

  app.delete('/api/sast/repos/:id', (req, res) => {
    const ok = store.deleteRepo(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Repository not found' });
    res.json({ ok: true });
  });

  app.post('/api/sast/repos/:id/scan', (req, res) => {
    const repo = store.getRepo(req.params.id);
    if (!repo) return res.status(404).json({ error: 'Repository not found' });
    if (!req.body?.authorized) {
      return res.status(400).json({ error: 'Confirm you are authorized to scan this repository.' });
    }
    const branch = String(req.body.branch || repo.defaultBranch || 'main');
    const job = enqueueScan({
      store,
      jobs,
      engine,
      logger,
      repo,
      branch,
      trigger: 'manual',
      pullRequestNumber: null,
    });
    res.status(202).json(job);
  });

  app.get('/api/sast/scans', (req, res) => {
    const repositoryId = req.query.repositoryId ? String(req.query.repositoryId) : undefined;
    res.json({ scans: store.listScans(repositoryId).map(publicScan) });
  });

  app.get('/api/sast/scans/:id', (req, res) => {
    const scan = store.getScan(req.params.id);
    if (!scan) return res.status(404).json({ error: 'Scan not found' });
    res.json(publicScan(scan));
  });

  app.get('/api/sast/jobs/:id', (req, res) => {
    const job = jobs.get(req.params.id);
    if (!job) return res.status(404).json({ error: 'Job not found' });
    const scan = store.getScan(req.params.id);
    res.json({ ...jobs.toPublic(job), scan: scan ? publicScan(scan) : null });
  });

  app.post('/api/sast/jobs/:id/cancel', (req, res) => {
    const ok = jobs.requestCancel(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Job not found or already finished' });
    res.json({ ok: true, jobId: req.params.id, status: 'cancel_requested' });
  });

  app.patch('/api/sast/scans/:scanId/findings/:findingId', (req, res) => {
    const reviewStatus = req.body?.reviewStatus;
    if (!['unreviewed', 'confirmed', 'false-positive', 'accepted-risk'].includes(reviewStatus)) {
      return res.status(400).json({ error: 'Invalid review status' });
    }
    const scan = store.updateFindingReview(req.params.scanId, req.params.findingId, reviewStatus);
    if (!scan) return res.status(404).json({ error: 'Finding not found' });
    res.json(publicScan(scan));
  });

  app.get('/api/sast/standards', (_req, res) => {
    res.json({
      frameworks: STANDARDS_CATALOG,
      disclaimer:
        'SecureAssess maps static-analysis findings to these standards. This is not a certification or a complete audit of every control.',
    });
  });

  app.get('/api/sast/quality-gate', (_req, res) => {
    res.json(store.getQualityGate());
  });

  app.put('/api/sast/quality-gate', (req, res) => {
    const policy = store.saveQualityGate(req.body as QualityGatePolicy);
    res.json(policy);
  });

  app.get('/api/sast/overview', (_req, res) => {
    const repos = store.listRepos();
    const scans = store.listScans();
    const latest = scans[0] || null;
    res.json({
      repositories: repos.length,
      scans: scans.length,
      running: jobs.runningJobs().length,
      latest,
      github: store.githubPublic(),
      qualityGate: store.getQualityGate(),
    });
  });

  app.post('/api/sast/github/webhook', async (req: Request, res: Response) => {
    const secret = process.env.GITHUB_WEBHOOK_SECRET || '';
    const raw = Buffer.isBuffer(req.body) ? req.body : Buffer.from(JSON.stringify(req.body || {}));
    const signature = req.header('x-hub-signature-256') || undefined;
    if (!verifyGithubSignature(raw, signature, secret)) {
      return res.status(401).json({ error: 'Invalid webhook signature' });
    }
    const delivery = req.header('x-github-delivery') || crypto.randomUUID();
    if (!store.rememberDelivery(delivery)) {
      return res.json({ ok: true, duplicate: true });
    }
    const event = String(req.header('x-github-event') || '');
    if (event === 'ping') return res.json({ ok: true, pong: true });

    let payload: any = {};
    try {
      payload = JSON.parse(raw.toString('utf8'));
    } catch {
      return res.status(400).json({ error: 'Invalid JSON payload' });
    }
    const parsed = parseGithubEvent(event, payload);
    if (!parsed) return res.json({ ok: true, ignored: true });
    if (parsed.commitSha === '0000000000000000000000000000000000000000') {
      return res.json({ ok: true, ignored: true, reason: 'deleted branch' });
    }

    const repo = store.listRepos().find((r) => r.fullName === parsed.repoFullName);
    if (!repo) return res.json({ ok: true, ignored: true, reason: 'repository not connected' });

    if (event === 'push') {
      if (!repo.autoScan) return res.json({ ok: true, ignored: true, reason: 'auto scan disabled' });
      if (repo.monitoredBranches.length && !repo.monitoredBranches.includes(parsed.branch)) {
        return res.json({ ok: true, ignored: true, reason: 'branch not monitored' });
      }
    }
    if (event === 'pull_request') {
      if (!repo.pullRequestScan || !shouldScanPullRequest(parsed.action)) {
        return res.json({ ok: true, ignored: true });
      }
    }

    const duplicate = store.findDuplicate(repo.id, parsed.commitSha, parsed.pullRequestNumber);
    if (duplicate) {
      return res.json({ ok: true, duplicate: true, scanId: duplicate.id });
    }

    const job = enqueueScan({
      store,
      jobs,
      engine,
      logger,
      repo,
      branch: parsed.branch || repo.defaultBranch,
      trigger: event === 'pull_request' ? 'pull_request' : 'push',
      pullRequestNumber: parsed.pullRequestNumber,
      commitSha: parsed.commitSha,
      commitAuthor: parsed.commitAuthor,
      commitMessage: parsed.commitMessage,
    });
    res.status(202).json({ ok: true, jobId: job.jobId });
  });

  const scheduleMs = Number(process.env.SAST_SCHEDULE_INTERVAL_MS || 0);
  if (scheduleMs > 0) {
    setInterval(() => {
      for (const repo of store.listRepos().filter((r) => r.scheduledScan)) {
        const branch = repo.monitoredBranches[0] || repo.defaultBranch;
        enqueueScan({
          store,
          jobs,
          engine,
          logger,
          repo,
          branch,
          trigger: 'schedule',
          pullRequestNumber: null,
        });
      }
    }, scheduleMs).unref();
  }
}

function enqueueScan(opts: {
  store: RepoStore;
  jobs: JobController;
  engine: RepositoryScanEngine;
  logger: Logger;
  repo: RepositoryRecord;
  branch: string;
  trigger: 'manual' | 'push' | 'pull_request' | 'schedule';
  pullRequestNumber: number | null;
  commitSha?: string;
  commitAuthor?: string;
  commitMessage?: string;
}) {
  const jobId = `sast-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const job = opts.jobs.create({
    id: jobId,
    projectId: opts.repo.id,
    targetUrl: opts.repo.url,
    projectName: opts.repo.fullName,
  });

  (async () => {
    try {
      await opts.jobs.runLimited(jobId, async (signal) =>
        opts.engine.runScan(
          jobId,
          {
            repository: opts.repo,
            branch: opts.branch,
            commitSha: opts.commitSha,
            pullRequestNumber: opts.pullRequestNumber,
            trigger: opts.trigger,
            commitAuthor: opts.commitAuthor,
            commitMessage: opts.commitMessage,
          },
          signal,
          (progress) => opts.jobs.update(jobId, { progress }),
        ),
      );
      const scan = opts.store.getScan(jobId);
      opts.jobs.update(jobId, {
        status: scan?.status === 'cancelled' ? 'cancelled' : scan?.status === 'failed' ? 'failed' : 'completed',
        progress: scan?.progress || { stage: 'done', message: 'Scan complete' },
        finishedAt: new Date().toISOString(),
        files: scan?.files,
        meta: { scanStatus: scan?.status, qualityGate: scan?.qualityGate?.status },
      });
    } catch (err: any) {
      const cancelled = /cancel/i.test(err?.message || '');
      opts.logger.error('SAST scan failed', { jobId, error: err?.message, cancelled });
      opts.jobs.update(jobId, {
        status: cancelled ? 'cancelled' : 'failed',
        error: err?.message,
        progress: { stage: cancelled ? 'cancelled' : 'error', message: err?.message || 'failed' },
        finishedAt: new Date().toISOString(),
      });
    }
  })();

  return { jobId, status: job.status, repositoryId: opts.repo.id, branch: opts.branch };
}

function publicScan(scan: ReturnType<RepoStore['getScan']>) {
  if (!scan) return scan;
  const findings = enrichFindings(scan.findings || []);
  return {
    ...scan,
    findings,
    standards: scan.standards || (findings.length ? buildStandardsCoverage(findings) : null),
  };
}

function redirectUriFor(req: Request, port: number): string {
  const proto = String(req.header('x-forwarded-proto') || req.protocol || 'http');
  const host = String(req.header('x-forwarded-host') || req.header('host') || `localhost:${port}`);
  return `${proto}://${host}/api/sast/github/callback`;
}
