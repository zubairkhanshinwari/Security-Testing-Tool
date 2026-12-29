import crypto from 'crypto';
import { describe, expect, it } from 'vitest';
import { parseGithubEvent, shouldScanPullRequest, verifyGithubSignature } from '../src/repository-scanner/integrations/github/webhook';

describe('GitHub webhook security', () => {
  const secret = 'webhook-secret';
  const body = Buffer.from(JSON.stringify({ zen: 'ok' }));

  it('accepts a valid HMAC signature', () => {
    const sig = 'sha256=' + crypto.createHmac('sha256', secret).update(body).digest('hex');
    expect(verifyGithubSignature(body, sig, secret)).toBe(true);
  });

  it('rejects an invalid signature', () => {
    expect(verifyGithubSignature(body, 'sha256=deadbeef', secret)).toBe(false);
    expect(verifyGithubSignature(body, undefined, secret)).toBe(false);
  });

  it('parses push and pull request events', () => {
    const push = parseGithubEvent('push', {
      ref: 'refs/heads/main',
      after: 'abc123',
      repository: { full_name: 'acme/app', html_url: 'https://github.com/acme/app', clone_url: 'https://github.com/acme/app.git', default_branch: 'main', private: false },
      head_commit: { id: 'abc123', message: 'fix', author: { name: 'Ada' } },
    });
    expect(push?.branch).toBe('main');
    expect(push?.commitSha).toBe('abc123');

    const pr = parseGithubEvent('pull_request', {
      action: 'synchronize',
      number: 12,
      repository: { full_name: 'acme/app', html_url: 'https://github.com/acme/app', default_branch: 'main', private: true },
      pull_request: { number: 12, title: 'Change', user: { login: 'ada' }, head: { ref: 'feat', sha: 'def456' } },
    });
    expect(pr?.pullRequestNumber).toBe(12);
    expect(pr?.commitSha).toBe('def456');
    expect(shouldScanPullRequest('opened')).toBe(true);
    expect(shouldScanPullRequest('closed')).toBe(false);
  });
});
