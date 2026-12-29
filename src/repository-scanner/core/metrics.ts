import fs from 'fs';
import path from 'path';
import type { CodeMetrics } from '../models/types';
import { languageForFile, walkSourceFiles } from './languageDetect';

const FUNC_RE =
  /\b(function\b|def\s+\w+|func\s+\w+|public\s+\w+\s+\w+\s*\(|private\s+\w+\s+\w+\s*\(|=>\s*\{)/g;
const COMPLEXITY_RE = /\b(if|else if|for|while|case|catch|&&|\|\||\?)\b/g;

export function computeMetrics(rootDir: string): CodeMetrics {
  const files = walkSourceFiles(rootDir).filter((f) => languageForFile(f));
  let linesOfCode = 0;
  let functions = 0;
  let cyclomaticComplexity = 0;
  const windows: string[] = [];

  for (const file of files) {
    let stat: fs.Stats;
    try {
      stat = fs.statSync(file);
    } catch {
      continue;
    }
    if (stat.size > 1_500_000) continue;
    let text = '';
    try {
      text = fs.readFileSync(file, 'utf8');
    } catch {
      continue;
    }
    const lines = text.split(/\r?\n/);
    const codeLines = lines.filter((l) => l.trim() && !l.trim().startsWith('//') && !l.trim().startsWith('#'));
    linesOfCode += codeLines.length;
    functions += (text.match(FUNC_RE) || []).length;
    cyclomaticComplexity += 1 + (text.match(COMPLEXITY_RE) || []).length;
    for (let i = 0; i + 7 < codeLines.length; i += 1) {
      windows.push(codeLines.slice(i, i + 8).join('\n'));
    }
  }

  let duplicationPercent: number | null = null;
  if (windows.length) {
    const counts = new Map<string, number>();
    for (const w of windows) counts.set(w, (counts.get(w) || 0) + 1);
    const duplicated = [...counts.values()].filter((n) => n > 1).reduce((s, n) => s + n, 0);
    duplicationPercent = Number(((duplicated / windows.length) * 100).toFixed(2));
  }

  const coverage = readCoverage(rootDir);
  return {
    files: files.length,
    linesOfCode,
    functions,
    cyclomaticComplexity,
    duplicationPercent,
    coveragePercent: coverage.percent,
    coverageSource: coverage.source,
  };
}

function readCoverage(rootDir: string): { percent: number | null; source: string | null } {
  const summary = path.join(rootDir, 'coverage', 'coverage-summary.json');
  if (fs.existsSync(summary)) {
    try {
      const data = JSON.parse(fs.readFileSync(summary, 'utf8'));
      const pct = data?.total?.lines?.pct;
      if (typeof pct === 'number') return { percent: pct, source: 'coverage/coverage-summary.json' };
    } catch {
      /* ignore */
    }
  }
  const lcov = path.join(rootDir, 'coverage', 'lcov.info');
  if (fs.existsSync(lcov)) {
    const text = fs.readFileSync(lcov, 'utf8');
    const found = [...text.matchAll(/^LF:(\d+)/gm)].reduce((s, m) => s + Number(m[1]), 0);
    const hit = [...text.matchAll(/^LH:(\d+)/gm)].reduce((s, m) => s + Number(m[1]), 0);
    if (found > 0) return { percent: Number(((hit / found) * 100).toFixed(2)), source: 'coverage/lcov.info' };
  }
  return { percent: null, source: null };
}
