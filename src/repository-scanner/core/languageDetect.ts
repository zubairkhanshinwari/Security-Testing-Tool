import fs from 'fs';
import path from 'path';
import type { LanguageDetection } from '../models/types';
import { assertInside } from './pathSafety';

const EXT_LANG: Record<string, string> = {
  '.js': 'JavaScript',
  '.jsx': 'JavaScript',
  '.mjs': 'JavaScript',
  '.cjs': 'JavaScript',
  '.ts': 'TypeScript',
  '.tsx': 'TypeScript',
  '.php': 'PHP',
  '.py': 'Python',
  '.java': 'Java',
  '.cs': 'C#',
  '.go': 'Go',
  '.c': 'C',
  '.h': 'C',
  '.cpp': 'C++',
  '.cc': 'C++',
  '.cxx': 'C++',
  '.hpp': 'C++',
};

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'vendor',
  'dist',
  'build',
  'coverage',
  '.venv',
  'venv',
  '__pycache__',
  'target',
  'bin',
  'obj',
]);

export function walkSourceFiles(rootDir: string, maxFiles = 20000): string[] {
  const out: string[] = [];
  const stack = [rootDir];
  while (stack.length && out.length < maxFiles) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[] = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      try {
        assertInside(rootDir, full);
      } catch {
        continue;
      }
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) stack.push(full);
      } else if (entry.isFile()) {
        out.push(full);
        if (out.length >= maxFiles) break;
      }
    }
  }
  return out;
}

export function detectLanguages(rootDir: string): LanguageDetection {
  const files = walkSourceFiles(rootDir);
  const languages = new Set<string>();
  const frameworks = new Set<string>();
  const manifests: string[] = [];

  for (const file of files) {
    const ext = path.extname(file).toLowerCase();
    if (EXT_LANG[ext]) languages.add(EXT_LANG[ext]);
    const base = path.basename(file);
    if (
      [
        'package.json',
        'package-lock.json',
        'composer.json',
        'composer.lock',
        'requirements.txt',
        'pyproject.toml',
        'Pipfile.lock',
        'pom.xml',
        'build.gradle',
        'go.mod',
        'go.sum',
        '*.csproj',
      ].includes(base) ||
      base.endsWith('.csproj')
    ) {
      manifests.push(path.relative(rootDir, file));
    }
  }

  const pkgPath = path.join(rootDir, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
      if (deps.react) frameworks.add('React');
      if (deps.next) frameworks.add('Next.js');
      if (deps.express) frameworks.add('Express');
      if (deps.vue) frameworks.add('Vue');
      if (deps['@angular/core']) frameworks.add('Angular');
    } catch {
      /* ignore invalid package.json */
    }
  }
  if (fs.existsSync(path.join(rootDir, 'composer.json'))) frameworks.add('Composer');
  if (fs.existsSync(path.join(rootDir, 'manage.py'))) frameworks.add('Django');
  if (files.some((f) => f.endsWith('go.mod'))) frameworks.add('Go modules');

  return {
    languages: [...languages].sort(),
    frameworks: [...frameworks].sort(),
    manifests: manifests.sort(),
  };
}

export function languageForFile(filePath: string): string | null {
  return EXT_LANG[path.extname(filePath).toLowerCase()] || null;
}
