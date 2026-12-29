import fs from 'fs';
import path from 'path';
import { chromium } from 'playwright';
import type { RepoScanRecord, SastFinding } from '../models/types';

export interface SastReportArtifacts {
  html?: string;
  pdf?: string;
  json?: string;
  sarif?: string;
  csv?: string;
  junit?: string;
}

export class SastReportingEngine {
  constructor(private readonly reportsDir: string) {
    fs.mkdirSync(reportsDir, { recursive: true });
  }

  async generate(scan: RepoScanRecord): Promise<SastReportArtifacts> {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const base = `sast-${scan.repositoryName.replace(/[^\w.-]+/g, '_')}-${stamp}`;
    const artifacts: SastReportArtifacts = {};

    const jsonPath = path.join(this.reportsDir, `${base}.json`);
    fs.writeFileSync(jsonPath, JSON.stringify(scan, null, 2), 'utf8');
    artifacts.json = `/reports/${path.basename(jsonPath)}`;

    const html = this.toHtml(scan);
    const htmlPath = path.join(this.reportsDir, `${base}.html`);
    fs.writeFileSync(htmlPath, html, 'utf8');
    artifacts.html = `/reports/${path.basename(htmlPath)}`;

    try {
      const pdfPath = path.join(this.reportsDir, `${base}.pdf`);
      const browser = await chromium.launch({ headless: true });
      const page = await browser.newPage();
      await page.setContent(html, { waitUntil: 'load' });
      await page.pdf({ path: pdfPath, format: 'A4', printBackground: true });
      await browser.close();
      artifacts.pdf = `/reports/${path.basename(pdfPath)}`;
    } catch {
      /* PDF is best-effort if Chromium is unavailable */
    }

    const sarifPath = path.join(this.reportsDir, `${base}.sarif.json`);
    fs.writeFileSync(sarifPath, JSON.stringify(this.toSarif(scan), null, 2), 'utf8');
    artifacts.sarif = `/reports/${path.basename(sarifPath)}`;

    const csvPath = path.join(this.reportsDir, `${base}.csv`);
    fs.writeFileSync(csvPath, this.toCsv(scan.findings), 'utf8');
    artifacts.csv = `/reports/${path.basename(csvPath)}`;

    const junitPath = path.join(this.reportsDir, `${base}.junit.xml`);
    fs.writeFileSync(junitPath, this.toJunit(scan.findings), 'utf8');
    artifacts.junit = `/reports/${path.basename(junitPath)}`;

    return artifacts;
  }

  toSarif(scan: RepoScanRecord): object {
    const issues = scan.findings.filter((f) => f.reviewStatus !== 'false-positive');
    return {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'SecureAssess SAST',
              version: '1.0.0',
              rules: issues.map((f) => ({
                id: f.ruleId,
                name: f.title,
                shortDescription: { text: f.title },
                fullDescription: { text: f.description },
              })),
            },
          },
          results: issues.map((f) => ({
            ruleId: f.ruleId,
            level: f.severity === 'Critical' || f.severity === 'High' ? 'error' : 'warning',
            message: { text: f.title },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.filePath },
                  region: { startLine: f.startLine, endLine: f.endLine },
                },
              },
            ],
          })),
        },
      ],
    };
  }

  toCsv(findings: SastFinding[]): string {
    const header = ['id', 'scanner', 'ruleId', 'severity', 'kind', 'file', 'line', 'title', 'cwe', 'owasp', 'standards', 'reviewStatus'];
    const rows = findings.map((f) =>
      [
        f.id,
        f.scanner,
        f.ruleId,
        f.severity,
        f.kind,
        csv(f.filePath),
        f.startLine,
        csv(f.title),
        csv((f.cwe || []).join(' ')),
        csv((f.owasp || []).join(' ')),
        csv((f.standards || []).map((s) => `${s.framework}:${s.control}`).join(' ')),
        f.reviewStatus,
      ].join(','),
    );
    return [header.join(','), ...rows].join('\n');
  }

  toJunit(findings: SastFinding[]): string {
    const issues = findings.filter((f) => f.reviewStatus !== 'false-positive');
    const cases = findings
      .map((f) => {
        if (f.reviewStatus === 'false-positive') {
          return `<testcase classname="${xml(f.scanner)}" name="${xml(f.title)}" />`;
        }
        return `<testcase classname="${xml(f.scanner)}" name="${xml(f.title)}"><failure message="${xml(f.severity)}">${xml(f.filePath)}:${f.startLine}</failure></testcase>`;
      })
      .join('\n');
    return `<?xml version="1.0" encoding="UTF-8"?>\n<testsuite name="SecureAssess SAST" tests="${findings.length}" failures="${issues.length}">\n${cases}\n</testsuite>`;
  }

  toHtml(scan: RepoScanRecord): string {
    const findings = scan.findings.filter((f) => f.reviewStatus !== 'false-positive');
    const rows = findings
      .slice(0, 400)
      .map(
        (f) => `<tr>
          <td><span class="sev ${esc(f.severity).toLowerCase()}">${esc(f.severity)}</span></td>
          <td>${esc(f.kind)}</td>
          <td>${esc(f.scanner)}</td>
          <td class="mono">${esc(f.filePath)}:${f.startLine}</td>
          <td>${esc(f.title)}<div class="muted">${esc((f.cwe || []).join(', '))} ${esc((f.owasp || []).join(', '))}</div><div class="muted">${esc(f.snippet || '')}</div></td>
          <td>${f.confirmed ? 'Confirmed' : f.hotspot ? 'Hotspot' : 'Potential'}</td>
        </tr>`,
      )
      .join('');
    const cmp = scan.comparison;
    const counts = severityCounts(findings);
    return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/><title>SAST Report ${esc(scan.repositoryName)}</title>
<style>
  :root{--ink:#10233f;--teal:#0f766e;--line:#d9e0ea;--muted:#5b6b7c}
  *{box-sizing:border-box}
  body{margin:0;font-family:"Segoe UI",Arial,sans-serif;color:var(--ink);background:#eef3f7;line-height:1.5}
  .cover{background:linear-gradient(145deg,#0d1b2e,#14324f 48%,#0f4c47);color:#fff;padding:48px 40px 36px}
  .brand{letter-spacing:.16em;text-transform:uppercase;font-size:12px;opacity:.8}
  h1{margin:10px 0 8px;font-size:34px;letter-spacing:-.03em;overflow-wrap:anywhere}
  .cover p{margin:0;opacity:.88}
  .wrap{max-width:1040px;margin:-28px auto 40px;padding:0 20px}
  .card{background:#fff;border:1px solid var(--line);border-radius:20px;padding:22px;margin:0 0 16px;box-shadow:0 16px 40px rgba(16,35,63,.08)}
  h2{margin:0 0 12px;font-size:20px}
  h2:after{content:"";display:block;width:48px;height:3px;background:var(--teal);border-radius:99px;margin-top:8px}
  .kpis{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}
  .kpi{border:1px solid var(--line);border-radius:14px;padding:14px;background:#f8fafc}
  .kpi b{display:block;font-size:26px}
  .kpi span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
  .sevrow{display:grid;grid-template-columns:repeat(5,1fr);gap:8px;margin-top:12px}
  .sevbox{border:1px solid var(--line);border-radius:12px;padding:10px;text-align:center;background:#fff}
  .sevbox b{display:block;font-size:20px}
  table{border-collapse:collapse;width:100%;min-width:760px;font-size:13px}
  th{background:#10233f;color:#fff;text-align:left;padding:9px;white-space:nowrap}
  td{border-bottom:1px solid #e2e8f0;padding:9px;vertical-align:top}
  td:nth-child(1),td:nth-child(2),td:nth-child(3),td:nth-child(6){white-space:nowrap}
  tr:nth-child(even) td{background:#f8fafc}
  .muted{color:var(--muted);font-size:12px;overflow-wrap:anywhere;white-space:normal}
  .mono{font-family:Consolas,monospace;font-size:12px;word-break:break-all;white-space:normal}
  .table-wrap{overflow-x:auto;max-width:100%}
  .card{overflow:hidden}
  .pill{display:inline-block;padding:4px 10px;border-radius:999px;background:#ccfbf1;color:#0f4c47;font-weight:700;font-size:12px;margin-right:6px}
  .pill.warn{background:#ffedd5;color:#9a3412}
  .sev{display:inline-block;min-width:78px;text-align:center;padding:2px 8px;border-radius:999px;color:#fff;font-size:11px;font-weight:700;white-space:nowrap}
  .sev.critical{background:#7f1d1d}.sev.high{background:#dc2626}.sev.medium{background:#ea580c}.sev.low{background:#ca8a04;color:#1f2937}.sev.informational{background:#2563eb}
  ul{margin:8px 0 0;padding-left:18px}
  @media print { body{background:#fff} .wrap{margin:0;max-width:none} .card{box-shadow:none} }
  @media (max-width:800px){ .kpis,.sevrow{grid-template-columns:1fr 1fr} }
</style></head>
<body>
  <section class="cover">
    <div class="brand">SecureAssess · Repository Security &amp; Code Quality</div>
    <h1>${esc(scan.repositoryName)}</h1>
    <p>${esc(scan.repositoryUrl)} · ${esc(scan.branch)} · ${esc(scan.commitSha)}</p>
    <p style="margin-top:14px">
      <span class="pill">${esc(scan.status)}</span>
      <span class="pill ${scan.qualityGate?.status === 'FAILED' ? 'warn' : ''}">Gate ${esc(scan.qualityGate?.status || 'NOT CONFIGURED')}</span>
    </p>
  </section>
  <div class="wrap">
    <section class="card">
      <h2>1. Executive summary</h2>
      <div class="kpis">
        <div class="kpi"><b>${scan.qualityScore ?? '—'}</b><span>Quality score</span></div>
        <div class="kpi"><b>${scan.securityScore ?? '—'}</b><span>Security score</span></div>
        <div class="kpi"><b>${scan.optimizationScore ?? '—'}</b><span>Optimization</span></div>
        <div class="kpi"><b>${esc(scan.reliabilityRating || '—')}</b><span>Reliability</span></div>
        <div class="kpi"><b>${esc(scan.maintainabilityRating || '—')}</b><span>Maintainability</span></div>
      </div>
    </section>
    <section class="card">
      <h2>2–3. Repository, branch, and commit</h2>
      <p>${esc(scan.repositoryName)} · ${esc(scan.repositoryUrl)}</p>
      <p>Branch ${esc(scan.branch)} · Commit ${esc(scan.commitSha)}</p>
      <p>${esc(scan.commitAuthor)} · ${esc(scan.commitMessage)}</p>
      <p class="muted">Started ${esc(scan.startedAt || '—')} · Completed ${esc(scan.completedAt || '—')}</p>
    </section>
    <section class="card">
      <h2>4–8. Scores, ratings, and severity</h2>
      <div class="sevrow">
        ${['Critical','High','Medium','Low','Informational'].map((name) => `<div class="sevbox"><span class="sev ${name.toLowerCase()}">${name}</span><b>${counts[name] || 0}</b></div>`).join('')}
      </div>
    </section>
    <section class="card">
      <h2>Metrics</h2>
      <p>Files ${scan.metrics?.files ?? '—'} · LOC ${scan.metrics?.linesOfCode ?? '—'} · Functions ${scan.metrics?.functions ?? '—'} · Complexity ${scan.metrics?.cyclomaticComplexity ?? '—'} · Duplication ${scan.metrics?.duplicationPercent ?? 'unavailable'} · Coverage ${scan.metrics?.coveragePercent ?? 'unavailable'}</p>
    </section>
    <section class="card">
      <h2>Standards coverage</h2>
      <p class="muted">${esc(scan.standards?.disclaimer || 'Rescan to map findings to OWASP, CWE, ASVS, ISO, NIST, PCI DSS, and related standards.')}</p>
      <div class="table-wrap"><table><thead><tr><th>Standard</th><th>Version</th><th>Domain</th><th>Mapped findings</th><th>Controls</th></tr></thead><tbody>${
        (scan.standards?.frameworks || [])
          .map(
            (f) => `<tr><td>${esc(f.name)}</td><td>${esc(f.version)}</td><td>${esc(f.domain)}</td><td>${f.findings}</td><td>${esc((f.controls || []).slice(0, 8).join(', ') || '—')}</td></tr>`,
          )
          .join('') || '<tr><td colspan="5">No standards mapping on this scan.</td></tr>'
      }</tbody></table></div>
    </section>
    <section class="card">
      <h2>9–14. Finding details</h2>
      <div class="table-wrap"><table><thead><tr><th>Severity</th><th>Kind</th><th>Scanner</th><th>Location</th><th>Title</th><th>Class</th></tr></thead><tbody>${rows || '<tr><td colspan="6">No findings.</td></tr>'}</tbody></table></div>
    </section>
    <section class="card">
      <h2>15. Quality Gate</h2>
      <p><span class="pill">${esc(scan.qualityGate?.status || 'NOT CONFIGURED')}</span></p>
      <ul>${(scan.qualityGate?.failures || []).map((f) => `<li>${esc(f)}</li>`).join('')}${(scan.qualityGate?.warnings || []).map((f) => `<li>${esc(f)}</li>`).join('')}</ul>
    </section>
    <section class="card">
      <h2>16. Comparison with previous scan</h2>
      <p>${
        cmp
          ? `New vulns ${cmp.newVulnerabilities.length}, fixed ${cmp.fixedVulnerabilities.length}, existing ${cmp.existingVulnerabilities.length}, new smells ${cmp.newCodeSmells.length}, new secrets ${cmp.newSecrets.length}`
          : 'No previous scan.'
      }</p>
    </section>
    <section class="card">
      <h2>Scanners</h2>
      <ul>${scan.scanners.map((s) => `<li>${esc(s.name)} — ${esc(s.status)}${s.message ? ` (${esc(s.message)})` : ''}</li>`).join('')}</ul>
    </section>
  </div>
</body></html>`;
  }
}

function severityCounts(findings: SastFinding[]): Record<string, number> {
  const counts: Record<string, number> = { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  return counts;
}

function esc(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function csv(value: string): string {
  return `"${String(value ?? '').replace(/"/g, '""')}"`;
}

function xml(value: string): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
