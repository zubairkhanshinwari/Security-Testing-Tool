const path = require('path');
const { mappingsFor, cvssFor } = require(path.join(
  process.cwd(),
  'src/platform/core/standards/mappings.js',
));

/** Response headers that commonly leak stack / edge identity. */
const DISCLOSURE_HEADERS = [
  'server',
  'x-powered-by',
  'x-aspnet-version',
  'x-aspnetmvc-version',
  'x-generator',
  'x-drupal-cache',
  'x-drupal-dynamic-cache',
  'x-varnish',
  'x-runtime',
  'x-version',
  'x-backend-server',
  'x-served-by',
  'x-cdn',
  'via',
  'x-redirect-by',
  'x-litespeed-cache',
];

const WAF_HINTS = [
  { re: /cloudflare/i, name: 'Cloudflare' },
  { re: /akamai/i, name: 'Akamai' },
  { re: /sucuri/i, name: 'Sucuri' },
  { re: /incapsula|imperva/i, name: 'Imperva' },
  { re: /aws|amazona/i, name: 'AWS' },
  { re: /fastly/i, name: 'Fastly' },
];

function createPlugin(manifest) {
  return {
    manifest,
    lane: 'http',

    async discover(ctx) {
      const urls = new Set([ctx.request.targetUrl]);
      for (const p of (ctx.attackSurface?.pages || []).slice(0, 12)) urls.add(p);
      return { targets: [...urls].map((endpoint) => ({ endpoint })) };
    },

    async scan(ctx, discovery) {
      const request = ctx.page.context().request;
      const out = [];
      for (const t of discovery.targets || [{ endpoint: ctx.request.targetUrl }]) {
        try {
          const res = await request.fetch(t.endpoint, { failOnStatusCode: false, timeout: 15000 });
          const headers = {};
          for (const [k, v] of Object.entries(res.headers())) headers[k.toLowerCase()] = v;
          out.push({ endpoint: t.endpoint, status: res.status(), headers });
        } catch (e) {
          out.push({ endpoint: t.endpoint, status: 0, headers: {}, error: String(e.message || e) });
        }
      }
      return out;
    },

    async verify(_ctx, candidates) {
      const findings = [];
      const disclosed = [];
      const wafHits = new Set();
      const endpoints = [];

      for (const c of candidates || []) {
        if (!c?.headers) continue;
        endpoints.push(c.endpoint);
        for (const name of DISCLOSURE_HEADERS) {
          const val = c.headers[name];
          if (!val) continue;
          disclosed.push({ header: name, value: String(val).slice(0, 120), endpoint: c.endpoint });
          for (const w of WAF_HINTS) {
            if (w.re.test(String(val))) wafHits.add(w.name);
          }
        }
        // cf-ray / similar CDN markers
        if (c.headers['cf-ray'] || c.headers['cf-cache-status']) wafHits.add('Cloudflare');
      }

      // Dedupe by header+value
      const seen = new Set();
      const unique = disclosed.filter((d) => {
        const k = `${d.header}|${d.value}`;
        if (seen.has(k)) return false;
        seen.add(k);
        return true;
      });

      const issueFound = unique.length > 0;
      const severity = issueFound ? 'Medium' : 'Informational';
      const sample = unique.slice(0, 10);

      findings.push({
        pluginId: manifest.id,
        title: issueFound
          ? `Unnecessary HTTP response headers disclosing server/framework info (${unique.length})`
          : 'No obvious technology banner headers observed',
        description: issueFound
          ? `Response headers advertise stack or edge identity: ${sample
              .map((d) => `${d.header}=${d.value}`)
              .join('; ')}. Attackers use this for targeted exploits; remove or genericize banners where possible.`
          : 'Common technology disclosure headers were not present on sampled responses.',
        severity,
        confidence: issueFound ? 'Confirmed' : 'Informational',
        cvss: issueFound ? cvssFor('tech-disclosure', severity) : null,
        mappings: mappingsFor('tech-disclosure'),
        affectedUrl: endpoints[0] || '',
        affectedEndpoint: endpoints[0] || '',
        parameter: 'response-headers',
        method: 'GET',
        evidence: [
          {
            technique: 'Version / banner disclosure review',
            headers: sample,
            endpointsSampled: endpoints.slice(0, 8),
            wafOrCdnHints: [...wafHits],
          },
        ],
        http: (candidates || []).slice(0, 3).map((c) => ({
          request: { method: 'GET', url: c.endpoint },
          response: { status: c.status || 0, headers: c.headers },
        })),
        impact: issueFound
          ? 'Stack fingerprinting helps attackers choose known exploits and bypasses against the advertised platform or CDN.'
          : 'None',
        remediation:
          'Remove or obfuscate Server, X-Powered-By, X-AspNet-Version, Via, and similar headers at the origin and CDN. Prefer generic values; avoid version strings.',
        references: [
          'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server',
          'https://cwe.mitre.org/data/definitions/200.html',
        ],
        status: issueFound ? 'Confirmed' : 'Pass',
        issueFound,
        testMode: 'passive',
        module: 'Technology & Banner Disclosure',
        techniques: ['Version Disclosure Scan', 'Web fingerprint'],
      });

      if (wafHits.size) {
        findings.push({
          pluginId: manifest.id,
          title: `WAF/CDN fingerprint: ${[...wafHits].join(', ')}`,
          description:
            'Edge/WAF identity was inferred from response headers. This is informational reconnaissance context — verify origin hardening separately from CDN configuration.',
          severity: 'Informational',
          confidence: 'Likely',
          cvss: null,
          mappings: mappingsFor('tech-disclosure'),
          affectedUrl: endpoints[0] || '',
          affectedEndpoint: endpoints[0] || '',
          parameter: 'response-headers',
          method: 'GET',
          evidence: [{ technique: 'WAF detection', vendors: [...wafHits] }],
          impact: 'Reconnaissance aids targeting; not a vulnerability by itself.',
          remediation:
            'Informational — records advertised edge technologies. Reduce unnecessary version disclosure where the stack allows it.',
          references: ['https://cwe.mitre.org/data/definitions/200.html'],
          status: 'Informational',
          issueFound: true,
          testMode: 'passive',
          module: 'Technology & Banner Disclosure',
          techniques: ['WAF detection', 'Web fingerprint'],
        });
      }

      return findings;
    },

    async report(findings) {
      return { plugin: manifest.id, issues: findings.filter((f) => f.issueFound).length };
    },

    async score(findings) {
      const f = findings.find((x) => x.issueFound && x.severity === 'Medium');
      return { delta: f ? 6 : 0, notes: [] };
    },
  };
}

module.exports = { createPlugin, DISCLOSURE_HEADERS };
