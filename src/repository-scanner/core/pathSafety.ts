import path from 'path';

const BLOCKED_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  '0.0.0.0',
  '::1',
  'metadata.google.internal',
  '169.254.169.254',
]);

export function assertInside(rootDir: string, candidate: string): string {
  const root = path.resolve(rootDir);
  const resolved = path.resolve(candidate);
  const rel = path.relative(root, resolved);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error('Path traversal blocked');
  }
  return resolved;
}

export function safeJoin(rootDir: string, ...parts: string[]): string {
  return assertInside(rootDir, path.join(rootDir, ...parts));
}

export function isBlockedHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  if (BLOCKED_HOSTS.has(host)) return true;
  if (host.endsWith('.internal') || host.endsWith('.local')) return true;
  if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|169\.254\.)/.test(host)) return true;
  return false;
}

export function parseGithubRepoUrl(input: string): { owner: string; repo: string; url: string; cloneUrl: string } {
  let parsed: URL;
  try {
    parsed = new URL(String(input || '').trim());
  } catch {
    throw new Error('Repository URL must be a valid https GitHub URL');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('Only https GitHub repository URLs are allowed');
  }
  if (isBlockedHost(parsed.hostname)) {
    throw new Error('Repository host is not allowed');
  }
  if (parsed.hostname !== 'github.com' && parsed.hostname !== 'www.github.com') {
    throw new Error('Only github.com repositories are supported');
  }
  const parts = parsed.pathname.replace(/\.git$/, '').split('/').filter(Boolean);
  if (parts.length < 2) throw new Error('GitHub URL must include owner and repository');
  const owner = parts[0];
  const repo = parts[1];
  if (!/^[A-Za-z0-9_.-]+$/.test(owner) || !/^[A-Za-z0-9_.-]+$/.test(repo)) {
    throw new Error('Invalid GitHub owner or repository name');
  }
  return {
    owner,
    repo,
    url: `https://github.com/${owner}/${repo}`,
    cloneUrl: `https://github.com/${owner}/${repo}.git`,
  };
}

export function redactSnippet(text: string): string {
  return String(text || '')
    .replace(/(AKIA[0-9A-Z]{16})/g, 'AKIA****************')
    .replace(/(gh[pousr]_[A-Za-z0-9]{20,})/g, 'gh*_********************************')
    .replace(/(xox[baprs]-[A-Za-z0-9-]{10,})/g, 'xox*-****************')
    .replace(/(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----)/g, '$1\n[REDACTED]\n$2')
    .replace(/((?:api[_-]?key|secret|password|token)\s*[:=]\s*['"]?)([^'"\s]{6,})/gi, '$1[REDACTED]');
}
