import { spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

export interface IsolatedResult {
  code: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  signal: NodeJS.Signals | null;
}

const ENV_ALLOW = new Set(['PATH', 'HOME', 'LANG', 'LC_ALL', 'TMPDIR', 'TMP', 'TEMP', 'SystemRoot', 'ComSpec']);

export function isolatedEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const key of ENV_ALLOW) {
    if (process.env[key]) env[key] = process.env[key];
  }
  env.CI = '1';
  env.NO_COLOR = '1';
  env.GIT_TERMINAL_PROMPT = '0';
  env.GIT_CONFIG_NOSYSTEM = '1';
  env.GIT_ALLOW_PROTOCOL = 'https';
  env.npm_config_ignore_scripts = 'true';
  env.npm_config_audit = 'true';
  Object.assign(env, extra);
  return env;
}

export function runIsolated(
  command: string,
  args: string[],
  options: {
    cwd: string;
    timeoutMs: number;
    signal?: AbortSignal;
    extraEnv?: Record<string, string>;
    maxBuffer?: number;
  },
): Promise<IsolatedResult> {
  return new Promise((resolve, reject) => {
    if (options.signal?.aborted) {
      reject(new Error('Scan cancelled'));
      return;
    }
    const child = spawn(command, args, {
      cwd: options.cwd,
      env: isolatedEnv(options.extraEnv),
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: false,
    });

    const maxBuffer = options.maxBuffer || 8_000_000;
    let stdout = '';
    let stderr = '';
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, options.timeoutMs);

    const onAbort = () => {
      child.kill('SIGKILL');
    };
    options.signal?.addEventListener('abort', onAbort, { once: true });

    child.stdout?.on('data', (chunk) => {
      stdout += String(chunk);
      if (stdout.length > maxBuffer) stdout = stdout.slice(0, maxBuffer);
    });
    child.stderr?.on('data', (chunk) => {
      stderr += String(chunk);
      if (stderr.length > maxBuffer) stderr = stderr.slice(0, maxBuffer);
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      options.signal?.removeEventListener('abort', onAbort);
      reject(err);
    });
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      options.signal?.removeEventListener('abort', onAbort);
      if (options.signal?.aborted) {
        reject(new Error('Scan cancelled'));
        return;
      }
      resolve({ code, stdout, stderr, timedOut, signal });
    });
  });
}

export async function commandExists(command: string): Promise<boolean> {
  const checker = process.platform === 'win32' ? 'where' : 'which';
  try {
    const result = await runIsolated(checker, [command], { cwd: os.tmpdir(), timeoutMs: 4000 });
    return result.code === 0 && Boolean(result.stdout.trim());
  } catch {
    return false;
  }
}

export function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export function rmDirSafe(dir: string): void {
  fs.rmSync(dir, { recursive: true, force: true });
}
