import crypto from 'crypto';
import type { RepoStore } from '../../core/RepoStore';

const GITHUB_API = 'https://api.github.com';

export interface OauthCredentials {
  clientId: string;
  clientSecret: string;
}

let credentialProvider: () => OauthCredentials | null = () => {
  const clientId = process.env.GITHUB_CLIENT_ID || '';
  const clientSecret = process.env.GITHUB_CLIENT_SECRET || '';
  return clientId && clientSecret ? { clientId, clientSecret } : null;
};

export function setOauthCredentialProvider(provider: () => OauthCredentials | null): void {
  credentialProvider = provider;
}

export function getOauthCredentials(): OauthCredentials | null {
  return credentialProvider();
}

export function oauthConfigured(): boolean {
  return Boolean(getOauthCredentials());
}

export function buildAuthorizeUrl(redirectUri: string, state: string): string {
  const creds = getOauthCredentials();
  const params = new URLSearchParams({
    client_id: creds?.clientId || '',
    redirect_uri: redirectUri,
    scope: 'read:user repo',
    state,
    allow_signup: 'false',
  });
  return `https://github.com/login/oauth/authorize?${params.toString()}`;
}

export async function exchangeCode(code: string, redirectUri: string): Promise<{ token: string; scopes: string[] }> {
  const res = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_id: getOauthCredentials()?.clientId,
      client_secret: getOauthCredentials()?.clientSecret,
      code,
      redirect_uri: redirectUri,
    }),
  });
  const data: any = await res.json();
  if (!data.access_token) {
    throw new Error(data.error_description || data.error || 'GitHub OAuth token exchange failed');
  }
  return {
    token: String(data.access_token),
    scopes: String(data.scope || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  };
}

export async function githubFetch(pathname: string, token: string | null, init: RequestInit = {}): Promise<any> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'SecureAssess-SAST',
    'X-GitHub-Api-Version': '2022-11-28',
    ...(init.headers as Record<string, string> | undefined),
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${GITHUB_API}${pathname}`, { ...init, headers });
  if (res.status === 204) return null;
  const data: any = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.message || `GitHub API ${res.status}`);
  }
  return data;
}

export async function fetchGithubUser(token: string): Promise<{ login: string }> {
  const user = await githubFetch('/user', token);
  return { login: String(user.login || '') };
}

export async function listAccessibleRepos(token: string): Promise<any[]> {
  const repos: any[] = [];
  for (let page = 1; page <= 5; page += 1) {
    const batch = await githubFetch(`/user/repos?per_page=100&page=${page}&sort=updated`, token);
    if (!Array.isArray(batch) || !batch.length) break;
    repos.push(...batch);
    if (batch.length < 100) break;
  }
  return repos;
}

export async function fetchRepo(owner: string, repo: string, token: string | null): Promise<any> {
  return githubFetch(`/repos/${owner}/${repo}`, token);
}

export async function listBranches(owner: string, repo: string, token: string | null): Promise<string[]> {
  const branches = await githubFetch(`/repos/${owner}/${repo}/branches?per_page=100`, token);
  return Array.isArray(branches) ? branches.map((b: any) => String(b.name)) : [];
}

export function createOauthState(): string {
  return crypto.randomBytes(16).toString('hex');
}

export function tokenForRepo(store: RepoStore, isPrivate: boolean): string | null {
  const token = store.getGithubToken();
  if (isPrivate && !token) {
    throw new Error('Private repositories require a connected GitHub account');
  }
  return token;
}
