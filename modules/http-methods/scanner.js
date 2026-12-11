const path = require('path');
const { mappingsFor, cvssFor } = require(path.join(
  process.cwd(),
  'src/platform/core/standards/mappings.js',
));

const DANGEROUS = new Set(['TRACE', 'TRACK', 'CONNECT', 'DEBUG']);

function createPlugin(manifest) {
  return {
    manifest,
    lane: 'http',

    async discover(ctx) {
      return { targets: [{ endpoint: ctx.request.targetUrl }] };
    },

    async scan(ctx) {
      const request = ctx.page.context().request;
      const endpoint = ctx.request.targetUrl;
      const result = { endpoint, allow: null, optionsStatus: 0, methodProbes: [] };

      try {
        const opt = await request.fetch(endpoint, {
          method: 'OPTIONS',
          failOnStatusCode: false,
          timeout: 12000,
        });
        result.optionsStatus = opt.status();
        const headers = opt.headers();
        result.allow = headers['allow'] || headers['Allow'] || headers['access-control-allow-methods'] || null;
      } catch (e) {
        result.optionsError = String(e.message || e);
      }

      for (const method of ['TRACE', 'TRACK']) {
        try {
          const res = await request.fetch(endpoint, {
            method,
            failOnStatusCode: false,
            timeout: 10000,
          });
          const body = (await res.text().catch(() => '')).slice(0, 200);
          result.methodProbes.push({
            method,
            status: res.status(),
            bodySnippet: body,
            echoed: /TRACE|TRACK/i.test(body) || res.status() === 200,
          });
        } catch (e) {
          result.methodProbes.push({ method, status: 0, error: String(e.message || e) });
        }
      }

      return [result];
    },

    async verify(_ctx, candidates) {
      const c = candidates[0] || {};
      const issues = [];
      const allowList = String(c.allow || '')
        .split(',')
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean);

      for (const m of allowList) {
        if (DANGEROUS.has(m)) issues.push({ issue: `Allow lists dangerous method ${m}`, method: m });
      }
      for (const p of c.methodProbes || []) {
        if (p.echoed && p.status > 0 && p.status < 400) {
          issues.push({
            issue: `${p.method} appears enabled (HTTP ${p.status})`,
            method: p.method,
            status: p.status,
          });
        }
      }

      const issueFound = issues.length > 0;
      const severity = issueFound ? 'Medium' : 'Informational';

      return [
        {
          pluginId: manifest.id,
          title: issueFound
            ? `Dangerous HTTP methods enabled (${issues.length})`
            : 'No dangerous HTTP methods observed',
          description: issueFound
            ? `Observed: ${issues.map((i) => i.issue).join('; ')}. Allow=${c.allow || 'n/a'}.`
            : `OPTIONS/TRACE review did not show TRACE/TRACK enabled. Allow=${c.allow || 'n/a'}.`,
          severity,
          confidence: issueFound ? 'Likely' : 'Informational',
          cvss: issueFound ? cvssFor('http-methods', severity) : null,
          mappings: mappingsFor('http-methods'),
          affectedUrl: c.endpoint,
          affectedEndpoint: c.endpoint,
          parameter: 'HTTP-Method',
          method: 'OPTIONS',
          evidence: [
            {
              technique: 'HTTP Method Scan',
              allow: c.allow,
              optionsStatus: c.optionsStatus,
              probes: c.methodProbes,
              issues,
            },
          ],
          impact: issueFound
            ? 'TRACE/TRACK can enable cross-site tracing and aid credential/header theft in some browsers or proxies.'
            : 'None',
          remediation:
            'Disable TRACE/TRACK/DEBUG at the web server and reverse proxy. Restrict Allow to the methods your API actually needs.',
          references: [
            'https://owasp.org/www-community/vulnerabilities/Cross_Site_Tracing',
            'https://cwe.mitre.org/data/definitions/749.html',
          ],
          status: issueFound ? 'Likely' : 'Pass',
          issueFound,
          testMode: 'active-safe',
          module: 'HTTP Method Security',
          techniques: ['HTTP Method Scan'],
        },
      ];
    },

    async report(findings) {
      return { plugin: manifest.id, issues: findings.filter((f) => f.issueFound).length };
    },

    async score(findings) {
      return { delta: findings.some((f) => f.issueFound) ? 5 : 0, notes: [] };
    },
  };
}

module.exports = { createPlugin };
