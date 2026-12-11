const path = require('path');
const { mappingsFor, cvssFor } = require(path.join(
  process.cwd(),
  'src/platform/core/standards/mappings.js',
));

const EVIL_HOST = 'evil-secureassess.example';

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
      const probes = [];

      const variants = [
        { label: 'Host', headers: { Host: EVIL_HOST } },
        { label: 'X-Forwarded-Host', headers: { 'X-Forwarded-Host': EVIL_HOST } },
        {
          label: 'Forwarded',
          headers: { Forwarded: `host=${EVIL_HOST}` },
        },
      ];

      for (const v of variants) {
        try {
          const res = await request.fetch(endpoint, {
            failOnStatusCode: false,
            timeout: 12000,
            maxRedirects: 0,
            headers: v.headers,
          });
          const location = res.headers()['location'] || res.headers()['Location'] || '';
          const body = (await res.text().catch(() => '')).slice(0, 4000);
          probes.push({
            label: v.label,
            status: res.status(),
            location,
            reflectedInLocation: location.toLowerCase().includes(EVIL_HOST),
            reflectedInBody: body.toLowerCase().includes(EVIL_HOST),
            bodySnippet: body.slice(0, 200),
          });
        } catch (e) {
          probes.push({ label: v.label, error: String(e.message || e) });
        }
      }

      return [{ endpoint, probes }];
    },

    async verify(_ctx, candidates) {
      const c = candidates[0] || { probes: [] };
      const hits = (c.probes || []).filter((p) => p.reflectedInLocation || p.reflectedInBody);
      const issueFound = hits.length > 0;
      const severity = hits.some((h) => h.reflectedInLocation) ? 'High' : issueFound ? 'Medium' : 'Informational';

      return [
        {
          pluginId: manifest.id,
          title: issueFound
            ? `Host header injection signals (${hits.length})`
            : 'No Host header reflection observed',
          description: issueFound
            ? `Poisoned host value (${EVIL_HOST}) was reflected via: ${hits
                .map((h) => `${h.label}${h.reflectedInLocation ? '→Location' : '→body'}`)
                .join(', ')}. This can enable cache poisoning or password-reset poisoning.`
            : `Injected Host / X-Forwarded-Host values were not reflected in Location or body on ${c.endpoint}.`,
          severity,
          confidence: issueFound ? 'Likely' : 'Informational',
          cvss: issueFound ? cvssFor('host-header', severity) : null,
          mappings: mappingsFor('host-header'),
          affectedUrl: c.endpoint,
          affectedEndpoint: c.endpoint,
          parameter: 'Host',
          method: 'GET',
          evidence: [{ technique: 'Host Header Injection Scan', probes: c.probes, hits }],
          impact: issueFound
            ? 'Attackers may poison absolute URLs in redirects, emails, or caches using a crafted Host header.'
            : 'None',
          remediation:
            'Ignore untrusted Host / X-Forwarded-* headers. Use a fixed application URL from configuration for redirects and password-reset links.',
          references: [
            'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection',
            'https://cwe.mitre.org/data/definitions/644.html',
          ],
          status: issueFound ? 'Likely' : 'Pass',
          issueFound,
          testMode: 'active-safe',
          module: 'Host Header Injection',
          techniques: ['Host Header Injection Scan'],
        },
      ];
    },

    async report(findings) {
      return { plugin: manifest.id, issues: findings.filter((f) => f.issueFound).length };
    },

    async score(findings) {
      const f = findings.find((x) => x.issueFound);
      return { delta: f ? (f.severity === 'High' ? 10 : 6) : 0, notes: [] };
    },
  };
}

module.exports = { createPlugin, EVIL_HOST };
