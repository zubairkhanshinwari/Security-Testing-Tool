import crypto from 'crypto';

export function verifyGithubSignature(rawBody: Buffer, signatureHeader: string | undefined, secret: string): boolean {
  if (!secret) return false;
  if (!signatureHeader || !signatureHeader.startsWith('sha256=')) return false;
  const expected = 'sha256=' + crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  const a = Buffer.from(signatureHeader);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export interface ParsedGithubEvent {
  event: string;
  action: string | null;
  repoFullName: string;
  repoUrl: string;
  cloneUrl: string;
  defaultBranch: string;
  branch: string;
  commitSha: string;
  commitAuthor: string;
  commitMessage: string;
  pullRequestNumber: number | null;
  private: boolean;
}

export function parseGithubEvent(event: string, payload: any): ParsedGithubEvent | null {
  const repo = payload?.repository;
  if (!repo?.full_name) return null;
  const base = {
    event,
    action: payload.action || null,
    repoFullName: String(repo.full_name),
    repoUrl: String(repo.html_url || `https://github.com/${repo.full_name}`),
    cloneUrl: String(repo.clone_url || `https://github.com/${repo.full_name}.git`),
    defaultBranch: String(repo.default_branch || 'main'),
    private: Boolean(repo.private),
  };

  if (event === 'push') {
    const ref = String(payload.ref || '');
    const branch = ref.replace(/^refs\/heads\//, '');
    const head = payload.head_commit || {};
    return {
      ...base,
      branch,
      commitSha: String(payload.after || head.id || ''),
      commitAuthor: String(head.author?.name || head.author?.username || ''),
      commitMessage: String(head.message || ''),
      pullRequestNumber: null,
    };
  }

  if (event === 'pull_request') {
    const pr = payload.pull_request || {};
    return {
      ...base,
      branch: String(pr.head?.ref || ''),
      commitSha: String(pr.head?.sha || ''),
      commitAuthor: String(pr.user?.login || ''),
      commitMessage: String(pr.title || ''),
      pullRequestNumber: Number(pr.number || payload.number || 0) || null,
    };
  }

  return null;
}

export function shouldScanPullRequest(action: string | null): boolean {
  return action === 'opened' || action === 'synchronize' || action === 'reopened';
}
