const path = require('path');
const { mappingsFor, cvssFor } = require(path.join(
  process.cwd(),
  'src/platform/core/standards/mappings.js',
));

const PATHS = [
  '.env',
  '.env.local',
  '.env.production',
  '.env.backup',
  'package.json',
  'composer.json',
  'composer.lock',
  '.git/HEAD',
  '.git/config',
  '.svn/entries',
  'server.map',
  'main.js.map',
  'app.js.map',
  'phpinfo.php',
  'info.php',
  'server-status',
  'server-info',
  'actuator',
  'actuator/health',
  'actuator/env',
  'config.json',
  'web.config',
  'crossdomain.xml',
  'clientaccesspolicy.xml',
  'robots.txt',
  'sitemap.xml',
  'backup.zip',
  'backup.sql',
  'db.sql',
  'dump.sql',
  '.DS_Store',
  'Thumbs.db',
  'README.md',
  'wp-config.php.bak',
  'config.php.bak',
  '.htaccess',
  'storage/logs/laravel.log',
  'debug.log',
  'error_log',
];

function createPlugin(manifest) {
  return {
    manifest,
    async discover(ctx) {
      const origin = new URL(ctx.request.targetUrl).origin;
      return { targets: PATHS.map((p) => ({ endpoint: `${origin}/${p}` })) };
    },
    async scan(ctx, discovery) {
      const request = ctx.page.context().request;
      const out = [];
      for (const t of discovery.targets) {
        try {
          const res = await request.fetch(t.endpoint, { failOnStatusCode: false, timeout: 8000 });
          const text = await res.text();
          out.push({
            endpoint: t.endpoint,
            status: res.status(),
            body: text.slice(0, 200),
          });
        } catch (e) {
          out.push({ endpoint: t.endpoint, status: 0, body: String(e.message || e) });
        }
      }
      return out;
    },
    async verify(_ctx, candidates) {
      const findings = [];
      const interestingPaths = [];
      for (const c of candidates) {
        const looksEnv =
          c.status === 200 &&
          (/^[A-Z0-9_]+=.+/m.test(c.body) ||
            /DB_PASSWORD|API_KEY|SECRET|MONGO/i.test(c.body));
        const looksGit = c.status === 200 && (/ref: refs\//.test(c.body) || /\[core\]/.test(c.body));
        const looksMap = c.status === 200 && /"sources"|"version":\s*3/.test(c.body);
        const looksBackup =
          c.status === 200 &&
          /(\.sql|\.zip|CREATE TABLE|INSERT INTO|APP_KEY)/i.test(c.body) &&
          !/<!doctype html|<html/i.test(c.body.slice(0, 120));
        const looksDebug =
          c.status === 200 &&
          /(phpinfo\(\)|Laravel|stack trace|Whoops\\\\|DEBUG_MODE)/i.test(c.body);
        const looksDirListing =
          c.status === 200 && /Index of \/|Directory listing for/i.test(c.body);
        const looksRobots =
          c.status === 200 &&
          /robots\.txt/i.test(c.endpoint) &&
          /^User-agent:/im.test(c.body) &&
          /^Disallow:/im.test(c.body);
        const issueFound =
          looksEnv || looksGit || looksMap || looksBackup || looksDebug || looksDirListing;
        if (c.status === 200 && c.body && c.body.length > 20) {
          // Track non-HTML discoveries for path enumeration context
          if (
            !/<!doctype html|<html[\s>]/i.test(c.body.slice(0, 200)) ||
            looksRobots ||
            looksDirListing
          ) {
            interestingPaths.push({
              endpoint: c.endpoint,
              status: c.status,
              bytes: c.body.length,
              robots: looksRobots,
            });
          }
        }
        if (!issueFound && c.status !== 200) {
          continue;
        }
        if (!issueFound) continue;
        const severity = looksEnv || looksGit || looksBackup || looksDebug ? 'High' : 'Medium';
        findings.push({
          pluginId: manifest.id,
          title: `Sensitive file accessible: ${c.endpoint}`,
          description: `HTTP ${c.status} returned content that appears sensitive.`,
          severity,
          confidence: 'Likely',
          cvss: cvssFor('info-disclosure', severity),
          mappings: mappingsFor('info-disclosure'),
          affectedUrl: c.endpoint,
          affectedEndpoint: c.endpoint,
          method: 'GET',
          evidence: [{ status: c.status, snippet: c.body }],
          http: [
            {
              request: { method: 'GET', url: c.endpoint },
              response: { status: c.status, bodySnippet: c.body },
            },
          ],
          impact: 'Exposed secrets, backups, VCS metadata, or source maps aid further attacks.',
          remediation:
            'Block public access to env files, VCS metadata, backups, debug endpoints, and production source maps.',
          references: ['https://owasp.org/www-project-top-ten/'],
          status: 'Confirmed',
          issueFound: true,
          testMode: 'passive',
          module: 'Information Disclosure',
          techniques: ['Sensitive path probe', 'Discovered paths'],
        });
      }
      if (interestingPaths.length >= 3 && !findings.some((f) => f.issueFound)) {
        findings.push({
          pluginId: manifest.id,
          title: `Discovered accessible paths (${interestingPaths.length})`,
          description: `Several non-HTML or policy files responded with HTTP 200 during path enumeration: ${interestingPaths
            .slice(0, 8)
            .map((p) => p.endpoint)
            .join(', ')}. Review whether these should be public.`,
          severity: 'Low',
          confidence: 'Possible',
          cvss: cvssFor('info-disclosure', 'Low'),
          mappings: mappingsFor('info-disclosure'),
          affectedUrl: interestingPaths[0]?.endpoint || '',
          affectedEndpoint: interestingPaths[0]?.endpoint || '',
          method: 'GET',
          evidence: [{ technique: 'Path enumeration', paths: interestingPaths.slice(0, 15) }],
          impact: 'Extra attack surface and reconnaissance data for attackers.',
          remediation: 'Restrict or remove publicly reachable admin, backup, and tooling paths.',
          references: ['https://owasp.org/www-project-web-security-testing-guide/'],
          status: 'Possible',
          issueFound: true,
          testMode: 'passive',
          module: 'Information Disclosure',
          techniques: ['Discovered paths', 'Passive Content Disclosure Scan'],
        });
      }
      if (!findings.length) {
        findings.push({
          pluginId: manifest.id,
          title: 'No common sensitive files exposed',
          description: 'Checked common sensitive paths; none returned clearly sensitive content.',
          severity: 'Informational',
          confidence: 'Informational',
          cvss: null,
          mappings: mappingsFor('info-disclosure'),
          affectedUrl: candidates[0]?.endpoint || '',
          affectedEndpoint: candidates[0]?.endpoint || '',
          method: 'GET',
          evidence: candidates.slice(0, 5),
          impact: 'None',
          remediation: 'Continue denying access to env/VCS/source-map artifacts.',
          references: [],
          status: 'Pass',
          issueFound: false,
          testMode: 'passive',
          module: 'Information Disclosure',
          techniques: ['Sensitive path probe'],
        });
      }
      return findings;
    },
    async report(findings) {
      return { plugin: manifest.id, issues: findings.filter((f) => f.issueFound).length };
    },
    async score(findings) {
      let delta = 0;
      for (const f of findings.filter((x) => x.issueFound)) {
        delta += f.severity === 'High' ? 18 : 4;
      }
      return { delta, notes: [] };
    },
  };
}

module.exports = { createPlugin };
