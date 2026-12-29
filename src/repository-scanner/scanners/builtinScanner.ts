import fs from 'fs';
import path from 'path';
import type { FindingKind, SastConfidence, SastFinding, SastSeverity } from '../models/types';
import { findingFingerprint, findingId } from '../core/fingerprints';
import { languageForFile, walkSourceFiles } from '../core/languageDetect';
import { redactSnippet } from '../core/pathSafety';

interface Rule {
  id: string;
  title: string;
  description: string;
  severity: SastSeverity;
  confidence: SastConfidence;
  kind: FindingKind;
  languages?: string[];
  pattern: RegExp;
  cwe: string[];
  owasp: string[];
  remediation: string;
  references: string[];
}

const RULES: Rule[] = [
  {
    id: 'sast.secret.aws-access-key',
    title: 'Possible AWS access key in source',
    description: 'A string matching an AWS access key ID pattern was found in source.',
    severity: 'Critical',
    confidence: 'High',
    kind: 'secret',
    pattern: /AKIA[0-9A-Z]{16}/,
    cwe: ['CWE-798'],
    owasp: ['A07:2021'],
    remediation: 'Remove the credential from source, rotate it, and load secrets from a vault or environment.',
    references: ['https://cwe.mitre.org/data/definitions/798.html'],
  },
  {
    id: 'sast.secret.generic-assignment',
    title: 'Hardcoded secret assignment',
    description: 'A password, token, or API key appears to be hardcoded.',
    severity: 'High',
    confidence: 'Medium',
    kind: 'secret',
    pattern: /(api[_-]?key|secret|password|token)\s*[:=]\s*['"][^'"]{8,}['"]/i,
    cwe: ['CWE-798'],
    owasp: ['A07:2021'],
    remediation: 'Move secrets out of source control and rotate any exposed values.',
    references: ['https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/'],
  },
  {
    id: 'sast.secret.private-key',
    title: 'Private key material in repository',
    description: 'A PEM private key block was found in a tracked file.',
    severity: 'Critical',
    confidence: 'Confirmed',
    kind: 'secret',
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
    cwe: ['CWE-321'],
    owasp: ['A02:2021'],
    remediation: 'Remove the key, rotate it, and store private keys outside the repository.',
    references: ['https://cwe.mitre.org/data/definitions/321.html'],
  },
  {
    id: 'sast.js.eval',
    title: 'Dynamic code evaluation',
    description: 'eval or Function constructor can execute untrusted input.',
    severity: 'High',
    confidence: 'High',
    kind: 'vulnerability',
    languages: ['JavaScript', 'TypeScript'],
    pattern: /\b(eval\s*\(|new\s+Function\s*\()/,
    cwe: ['CWE-95'],
    owasp: ['A03:2021'],
    remediation: 'Avoid dynamic evaluation. Parse data with JSON or a safe interpreter.',
    references: ['https://cwe.mitre.org/data/definitions/95.html'],
  },
  {
    id: 'sast.js.xss-sink',
    title: 'Potential XSS sink',
    description: 'HTML is written through innerHTML, document.write, or dangerouslySetInnerHTML.',
    severity: 'High',
    confidence: 'Medium',
    kind: 'hotspot',
    languages: ['JavaScript', 'TypeScript'],
    pattern: /\b(innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML)/,
    cwe: ['CWE-79'],
    owasp: ['A03:2021'],
    remediation: 'Use textContent or a sanitizer, and encode untrusted data before HTML insertion.',
    references: ['https://owasp.org/www-community/attacks/xss/'],
  },
  {
    id: 'sast.sql.concat',
    title: 'SQL query built with string concatenation',
    description: 'A SQL statement appears to concatenate untrusted values instead of using bound parameters.',
    severity: 'High',
    confidence: 'Medium',
    kind: 'hotspot',
    pattern: /(SELECT|INSERT|UPDATE|DELETE)\b[\s\S]{0,80}(\+|\$\{|%s|format\()/i,
    cwe: ['CWE-89'],
    owasp: ['A03:2021'],
    remediation: 'Use parameterized queries or an ORM with bound parameters.',
    references: ['https://cwe.mitre.org/data/definitions/89.html'],
  },
  {
    id: 'sast.py.shell',
    title: 'OS command execution from Python',
    description: 'subprocess or os.system is used; command injection is possible if input is unsanitized.',
    severity: 'High',
    confidence: 'Medium',
    kind: 'hotspot',
    languages: ['Python'],
    pattern: /\b(os\.system\s*\(|subprocess\.(Popen|call|run|check_output)\s*\()/,
    cwe: ['CWE-78'],
    owasp: ['A03:2021'],
    remediation: 'Avoid shell invocation. Pass argument arrays and never interpolate untrusted input.',
    references: ['https://cwe.mitre.org/data/definitions/78.html'],
  },
  {
    id: 'sast.py.pickle',
    title: 'Unsafe deserialization with pickle',
    description: 'pickle can execute code when loading untrusted data.',
    severity: 'Critical',
    confidence: 'High',
    kind: 'vulnerability',
    languages: ['Python'],
    pattern: /\bpickle\.loads?\s*\(/,
    cwe: ['CWE-502'],
    owasp: ['A08:2021'],
    remediation: 'Use a safe format such as JSON for untrusted data.',
    references: ['https://cwe.mitre.org/data/definitions/502.html'],
  },
  {
    id: 'sast.php.include',
    title: 'Dynamic PHP include',
    description: 'include/require with a variable path can lead to local or remote file inclusion.',
    severity: 'High',
    confidence: 'Medium',
    kind: 'hotspot',
    languages: ['PHP'],
    pattern: /\b(include|require)(_once)?\s*\(\s*\$/,
    cwe: ['CWE-98'],
    owasp: ['A03:2021'],
    remediation: 'Map allowed templates explicitly instead of including user-controlled paths.',
    references: ['https://cwe.mitre.org/data/definitions/98.html'],
  },
  {
    id: 'sast.crypto.weak-hash',
    title: 'Weak cryptographic hash',
    description: 'MD5 or SHA-1 is used where a modern password hash or SHA-256+ digest is expected.',
    severity: 'Medium',
    confidence: 'Medium',
    kind: 'vulnerability',
    pattern: /\b(md5|sha1)\s*\(/i,
    cwe: ['CWE-328'],
    owasp: ['A02:2021'],
    remediation: 'Use bcrypt/scrypt/argon2 for passwords and SHA-256 or stronger for integrity.',
    references: ['https://cwe.mitre.org/data/definitions/328.html'],
  },
  {
    id: 'sast.auth.jwt-none',
    title: 'JWT algorithm none accepted',
    description: 'Code references the JWT "none" algorithm, which can disable signature checks.',
    severity: 'Critical',
    confidence: 'Medium',
    kind: 'vulnerability',
    pattern: /algorithms?\s*[:=]\s*\[?\s*['"]none['"]/i,
    cwe: ['CWE-347'],
    owasp: ['A02:2021'],
    remediation: 'Reject unsigned tokens and pin an explicit allow-list of strong algorithms.',
    references: ['https://cwe.mitre.org/data/definitions/347.html'],
  },
  {
    id: 'sast.bug.empty-catch',
    title: 'Empty catch block',
    description: 'Errors are swallowed, which can hide failures and leave the program in a bad state.',
    severity: 'Medium',
    confidence: 'High',
    kind: 'bug',
    languages: ['JavaScript', 'TypeScript', 'Java', 'C#'],
    pattern: /catch\s*\([^)]*\)\s*\{\s*\}/,
    cwe: ['CWE-390'],
    owasp: [],
    remediation: 'Log or handle the error, and avoid empty catch blocks.',
    references: ['https://cwe.mitre.org/data/definitions/390.html'],
  },
  {
    id: 'sast.smell.long-line',
    title: 'Excessively long line',
    description: 'A source line exceeds 180 characters, which reduces readability.',
    severity: 'Informational',
    confidence: 'High',
    kind: 'code_smell',
    pattern: /^.{181,}$/m,
    cwe: [],
    owasp: [],
    remediation: 'Wrap long lines and extract complex expressions.',
    references: [],
  },
  {
    id: 'sast.go.tls-insecure',
    title: 'TLS verification disabled',
    description: 'InsecureSkipVerify disables certificate checks.',
    severity: 'High',
    confidence: 'High',
    kind: 'vulnerability',
    languages: ['Go'],
    pattern: /InsecureSkipVerify\s*:\s*true/,
    cwe: ['CWE-295'],
    owasp: ['A02:2021'],
    remediation: 'Keep TLS verification enabled and pin trusted CAs when required.',
    references: ['https://cwe.mitre.org/data/definitions/295.html'],
  },
];

const UNUSED_VAR = /(?:const|let|var)\s+([A-Za-z_][\w]*)\s*=/;

export function runBuiltinScanner(rootDir: string, commitSha: string | null): SastFinding[] {
  const findings: SastFinding[] = [];
  const files = walkSourceFiles(rootDir);
  for (const file of files) {
    const lang = languageForFile(file);
    const rel = path.relative(rootDir, file).replace(/\\/g, '/');
    if (!lang && !/\.(json|ya?ml|env|ini|xml|properties)$/i.test(file)) continue;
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
    for (const rule of RULES) {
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
            cwe: [],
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

function toFinding(rule: Rule, filePath: string, startLine: number, line: string, commitSha: string | null): SastFinding {
  const snippet = redactSnippet(line.trim()).slice(0, 400);
  const fingerprint = findingFingerprint({
    scanner: 'builtin',
    ruleId: rule.id,
    filePath,
    snippet,
    title: rule.title,
  });
  const confirmed = rule.confidence === 'Confirmed' || (rule.kind === 'secret' && rule.confidence === 'High');
  return {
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
  };
}
