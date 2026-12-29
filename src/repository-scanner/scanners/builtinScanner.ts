import fs from 'fs';
import path from 'path';
import type { SastFinding } from '../models/types';
import { findingFingerprint, findingId } from '../core/fingerprints';
import { languageForFile, walkSourceFiles } from '../core/languageDetect';
import { redactSnippet } from '../core/pathSafety';
import { enrichFinding } from '../standards/mapFinding';
import { BUILTIN_RULES, type BuiltinRule } from './builtinRules';

const UNUSED_VAR = /(?:const|let|var)\s+([A-Za-z_][\w]*)\s*=/;
const CONFIG_FILE = /\.(json|ya?ml|env|ini|xml|properties|tf|conf)$/i;
const NAMED_CONFIG = /^(Dockerfile|docker-compose\.ya?ml|\.env(\..+)?)$/i;

export function runBuiltinScanner(rootDir: string, commitSha: string | null): SastFinding[] {
  const findings: SastFinding[] = [];
  const files = walkSourceFiles(rootDir);
  for (const file of files) {
    const lang = languageForFile(file);
    const rel = path.relative(rootDir, file).replace(/\\/g, '/');
    const base = path.basename(file);
    if (!lang && !CONFIG_FILE.test(file) && !NAMED_CONFIG.test(base)) continue;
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
    for (const rule of BUILTIN_RULES) {
      if (rule.languages && lang && !rule.languages.includes(lang)) continue;
      if (rule.languages && !lang) continue;
      lines.forEach((line, idx) => {
        if (!rule.pattern.test(line) && !(rule.pattern.multiline && rule.pattern.test(text) && idx === 0)) {
          rule.pattern.lastIndex = 0;
          return;
        }
        rule.pattern.lastIndex = 0;
        if (rule.id === 'sast.smell.long-line' && line.length <= 180) return;
        if (rule.id !== 'sast.smell.long-line' && !rule.pattern.test(line)) return;
        rule.pattern.lastIndex = 0;
        if (rule.id === 'sast.path.traversal' && !/(\.\.\/|\.\.\\)/.test(line) && !/(readFile|writeFile|createReadStream|sendFile|path\.join)/.test(line)) {
          return;
        }
        if (rule.id === 'sast.cookie.insecure' && /(HttpOnly|Secure|SameSite)/i.test(line)) return;
        findings.push(toFinding(rule, rel, idx + 1, line, commitSha));
      });
    }
    findings.push(...qualitySmells(rel, lines, lang, commitSha));
  }
  return findings;
}

function qualitySmells(
  rel: string,
  lines: string[],
  lang: string | null,
  commitSha: string | null,
): SastFinding[] {
  if (!lang) return [];
  const findings: SastFinding[] = [];
  const text = lines.join('\n');
  const declared = new Map<string, number>();
  lines.forEach((line, idx) => {
    const m = line.match(UNUSED_VAR);
    if (m) declared.set(m[1], idx + 1);
  });
  for (const [name, line] of declared) {
    const uses = text.split(name).length - 1;
    if (uses <= 1 && !name.startsWith('_')) {
      findings.push(
        toFinding(
          {
            id: 'sast.smell.unused-var',
            title: 'Possibly unused variable',
            description: `Variable "${name}" is assigned and may never be used.`,
            severity: 'Low',
            confidence: 'Low',
            kind: 'code_smell',
            pattern: /.*/,
            cwe: ['CWE-563'],
            owasp: [],
            remediation: 'Remove unused variables or prefix intentionally unused names with an underscore.',
            references: ['https://cwe.mitre.org/data/definitions/563.html'],
          },
          rel,
          line,
          lines[line - 1] || name,
          commitSha,
        ),
      );
    }
  }

  let fnStart = 0;
  let fnLines = 0;
  lines.forEach((line, idx) => {
    if (/\b(function\b|def\s+\w+|func\s+\w+)/.test(line)) {
      fnStart = idx + 1;
      fnLines = 0;
    }
    if (fnStart) fnLines += 1;
    if (fnStart && fnLines > 80 && /[}]/.test(line)) {
      findings.push(
        toFinding(
          {
            id: 'sast.smell.long-function',
            title: 'Function is excessively long',
            description: 'A function spans more than 80 lines, which hurts maintainability.',
            severity: 'Low',
            confidence: 'Medium',
            kind: 'code_smell',
            pattern: /.*/,
            cwe: ['CWE-1121'],
            owasp: [],
            remediation: 'Split the function into smaller units with a single responsibility.',
            references: [],
          },
          rel,
          fnStart,
          lines[fnStart - 1] || '',
          commitSha,
        ),
      );
      fnStart = 0;
    }
  });
  return findings;
}

function toFinding(rule: BuiltinRule, filePath: string, startLine: number, line: string, commitSha: string | null): SastFinding {
  const snippet = redactSnippet(line.trim()).slice(0, 400);
  const fingerprint = findingFingerprint({
    scanner: 'builtin',
    ruleId: rule.id,
    filePath,
    snippet,
    title: rule.title,
  });
  const confirmed = rule.confidence === 'Confirmed' || (rule.kind === 'secret' && rule.confidence === 'High');
  return enrichFinding({
    id: findingId(fingerprint, startLine),
    fingerprint,
    scanner: 'builtin',
    ruleId: rule.id,
    title: rule.title,
    description: rule.description,
    severity: rule.severity,
    confidence: rule.confidence,
    kind: rule.kind,
    confirmed,
    hotspot: rule.kind === 'hotspot',
    filePath,
    startLine,
    endLine: startLine,
    snippet,
    cwe: rule.cwe,
    owasp: rule.owasp,
    remediation: rule.remediation,
    references: rule.references,
    firstDetectedCommit: commitSha,
    status: 'open',
    reviewStatus: 'unreviewed',
  });
}
