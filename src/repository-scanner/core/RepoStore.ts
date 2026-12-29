import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import type { Logger } from '../../platform/core/logging/logger';
import { TokenVault } from './cryptoStore';
import { DEFAULT_QUALITY_GATE } from './qualityGate';
import type {
  GithubConnectionPublic,
  QualityGatePolicy,
  RepoScanRecord,
  RepositoryRecord,
  ReviewStatus,
} from '../models/types';

interface GithubSecretState {
  login: string | null;
  scopes: string[];
  tokenEnc: string | null;
}

interface OauthAppState {
  clientId: string;
  clientSecretEnc: string;
}

export class RepoStore {
  readonly dataDir: string;
  readonly scansDir: string;
  readonly workspacesDir: string;
  private readonly vault: TokenVault;

  constructor(
    dataDir: string,
    private readonly logger: Logger,
  ) {
    this.dataDir = dataDir;
    this.scansDir = path.join(dataDir, 'scans');
    this.workspacesDir = path.join(dataDir, 'workspaces');
    fs.mkdirSync(this.scansDir, { recursive: true });
    fs.mkdirSync(this.workspacesDir, { recursive: true });
    this.vault = new TokenVault(dataDir);
    this.ensure('repos.json', []);
    this.ensure('github.json', { login: null, scopes: [], tokenEnc: null });
    this.ensure('oauth-app.json', { clientId: '', clientSecretEnc: '' });
    this.ensure('quality-gate.json', DEFAULT_QUALITY_GATE);
    this.ensure('webhook-deliveries.json', []);
  }

  listRepos(): RepositoryRecord[] {
    return this.read<RepositoryRecord[]>('repos.json', []);
  }

  getRepo(id: string): RepositoryRecord | undefined {
    return this.listRepos().find((r) => r.id === id);
  }

  upsertRepo(input: Partial<RepositoryRecord> & { url: string; name: string; fullName: string; cloneUrl: string }): RepositoryRecord {
    const repos = this.listRepos();
    const existing = repos.find((r) => r.fullName === input.fullName || r.url === input.url);
    if (existing) {
      Object.assign(existing, input, { id: existing.id });
      this.write('repos.json', repos);
      return existing;
    }
    const repo: RepositoryRecord = {
      id: crypto.randomUUID(),
      githubId: input.githubId ?? null,
      name: input.name,
      fullName: input.fullName,
      url: input.url,
      cloneUrl: input.cloneUrl,
      private: Boolean(input.private),
      defaultBranch: input.defaultBranch || 'main',
      branches: input.branches || [input.defaultBranch || 'main'],
      monitoredBranches: input.monitoredBranches || [input.defaultBranch || 'main'],
      autoScan: Boolean(input.autoScan),
      pullRequestScan: Boolean(input.pullRequestScan),
      scheduledScan: Boolean(input.scheduledScan),
      scheduleCron: input.scheduleCron ?? null,
      connectedAt: new Date().toISOString(),
      lastScanId: null,
      source: input.source || 'public-url',
    };
    repos.unshift(repo);
    this.write('repos.json', repos);
    this.logger.info('Repository connected', { id: repo.id, fullName: repo.fullName });
    return repo;
  }

  updateRepo(id: string, patch: Partial<RepositoryRecord>): RepositoryRecord | null {
    const repos = this.listRepos();
    const repo = repos.find((r) => r.id === id);
    if (!repo) return null;
    Object.assign(repo, patch, { id: repo.id, url: repo.url, cloneUrl: repo.cloneUrl });
    this.write('repos.json', repos);
    return repo;
  }

  deleteRepo(id: string): boolean {
    const repos = this.listRepos();
    const next = repos.filter((r) => r.id !== id);
    if (next.length === repos.length) return false;
    this.write('repos.json', next);
    for (const scan of this.listScans(id)) {
      fs.rmSync(path.join(this.scansDir, `${scan.id}.json`), { force: true });
    }
    return true;
  }

  saveScan(scan: RepoScanRecord): void {
    this.write(path.join('scans', `${scan.id}.json`), scan);
    this.updateRepo(scan.repositoryId, { lastScanId: scan.id });
  }

  getScan(id: string): RepoScanRecord | null {
    const file = path.join(this.scansDir, `${id}.json`);
    if (!fs.existsSync(file)) return null;
    return JSON.parse(fs.readFileSync(file, 'utf8')) as RepoScanRecord;
  }

  listScans(repositoryId?: string): RepoScanRecord[] {
    const files = fs.readdirSync(this.scansDir).filter((f) => f.endsWith('.json'));
    const scans = files
      .map((f) => JSON.parse(fs.readFileSync(path.join(this.scansDir, f), 'utf8')) as RepoScanRecord)
      .sort((a, b) => String(b.startedAt || '').localeCompare(String(a.startedAt || '')));
    return repositoryId ? scans.filter((s) => s.repositoryId === repositoryId) : scans;
  }

  findDuplicate(repositoryId: string, commitSha: string, pullRequestNumber: number | null): RepoScanRecord | undefined {
    return this.listScans(repositoryId).find(
      (s) =>
        s.commitSha === commitSha &&
        (s.pullRequestNumber || null) === (pullRequestNumber || null) &&
        (s.status === 'queued' || s.status === 'running' || s.status === 'completed' || s.status === 'partial'),
    );
  }

  previousCompleted(repositoryId: string, currentId: string): RepoScanRecord | null {
    return (
      this.listScans(repositoryId).find(
        (s) => s.id !== currentId && (s.status === 'completed' || s.status === 'partial'),
      ) || null
    );
  }

  updateFindingReview(scanId: string, findingId: string, reviewStatus: ReviewStatus): RepoScanRecord | null {
    const scan = this.getScan(scanId);
    if (!scan) return null;
    const finding = scan.findings.find((f) => f.id === findingId);
    if (!finding) return null;
    finding.reviewStatus = reviewStatus;
    finding.status = reviewStatus === 'false-positive' ? 'false-positive' : 'open';
    this.saveScan(scan);
    return scan;
  }

  getQualityGate(): QualityGatePolicy {
    return { ...DEFAULT_QUALITY_GATE, ...this.read<QualityGatePolicy>('quality-gate.json', DEFAULT_QUALITY_GATE) };
  }

  saveQualityGate(policy: QualityGatePolicy): QualityGatePolicy {
    const next = { ...DEFAULT_QUALITY_GATE, ...policy, configured: true };
    this.write('quality-gate.json', next);
    return next;
  }

  rememberDelivery(id: string): boolean {
    const list = this.read<string[]>('webhook-deliveries.json', []);
    if (list.includes(id)) return false;
    list.unshift(id);
    this.write('webhook-deliveries.json', list.slice(0, 2000));
    return true;
  }

  saveGithubToken(token: string, login: string | null, scopes: string[]): void {
    const state: GithubSecretState = {
      login,
      scopes,
      tokenEnc: this.vault.encrypt(token),
    };
    this.write('github.json', state);
  }

  clearGithub(): void {
    this.write('github.json', { login: null, scopes: [], tokenEnc: null });
  }

  getGithubToken(): string | null {
    const state = this.read<GithubSecretState>('github.json', { login: null, scopes: [], tokenEnc: null });
    if (!state.tokenEnc) return null;
    try {
      return this.vault.decrypt(state.tokenEnc);
    } catch {
      return null;
    }
  }

  saveOauthApp(clientId: string, clientSecret: string): void {
    this.write('oauth-app.json', {
      clientId: clientId.trim(),
      clientSecretEnc: this.vault.encrypt(clientSecret.trim()),
    });
  }

  getOauthApp(): { clientId: string; clientSecret: string } | null {
    const state = this.read<OauthAppState>('oauth-app.json', { clientId: '', clientSecretEnc: '' });
    if (!state.clientId || !state.clientSecretEnc) return null;
    try {
      return { clientId: state.clientId, clientSecret: this.vault.decrypt(state.clientSecretEnc) };
    } catch {
      return null;
    }
  }

  githubPublic(): GithubConnectionPublic {
    const state = this.read<GithubSecretState>('github.json', { login: null, scopes: [], tokenEnc: null });
    const envConfigured = Boolean(process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET);
    const saved = this.getOauthApp();
    return {
      connected: Boolean(state.tokenEnc),
      login: state.login,
      scopes: state.scopes || [],
      oauthConfigured: envConfigured || Boolean(saved),
      oauthClientId: envConfigured ? process.env.GITHUB_CLIENT_ID || null : saved?.clientId || null,
      oauthSource: envConfigured ? 'environment' : saved ? 'saved' : null,
    };
  }

  private ensure(name: string, value: unknown): void {
    const file = path.join(this.dataDir, name);
    if (!fs.existsSync(file)) this.write(name, value);
  }

  private read<T>(name: string, fallback: T): T {
    const file = path.join(this.dataDir, name);
    if (!fs.existsSync(file)) return fallback;
    try {
      return JSON.parse(fs.readFileSync(file, 'utf8')) as T;
    } catch {
      return fallback;
    }
  }

  private write(name: string, value: unknown): void {
    const file = path.join(this.dataDir, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify(value, null, 2), 'utf8');
  }
}
