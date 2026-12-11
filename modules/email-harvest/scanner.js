const path = require('path');
const { mappingsFor, cvssFor } = require(path.join(
  process.cwd(),
  'src/platform/core/standards/mappings.js',
));

const EMAIL_RE = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
const IGNORE_EMAIL_RE =
  /@(example\.(com|org|net)|test\.|localhost|sentry\.|w3\.org|schema\.org|googleapis\.|gstatic\.|github\.com|gravatar\.com)/i;

function createPlugin(manifest) {
  return {
    manifest,
    lane: 'browser',

    async discover(ctx) {
      const urls = new Set([ctx.request.targetUrl]);
      for (const p of (ctx.attackSurface?.pages || []).slice(0, 8)) urls.add(p);
      return { targets: [...urls].map((endpoint) => ({ endpoint })) };
    },

    async scan(ctx, discovery) {
      const request = ctx.page.context().request;
      const out = [];

      // DOM content from the already-loaded page
      let domText = '';
      try {
        domText = await ctx.page.evaluate(() => document.documentElement?.innerText || '');
      } catch {
        domText = '';
      }
      out.push({
        endpoint: ctx.request.targetUrl,
        source: 'dom',
        body: String(domText).slice(0, 50000),
      });

      for (const t of (discovery.targets || []).slice(0, 6)) {
        if (t.endpoint === ctx.request.targetUrl) continue;
        try {
          const res = await request.fetch(t.endpoint, { failOnStatusCode: false, timeout: 12000 });
          const body = await res.text();
          out.push({ endpoint: t.endpoint, source: 'http', status: res.status(), body: body.slice(0, 40000) });
        } catch (e) {
          out.push({ endpoint: t.endpoint, source: 'http', error: String(e.message || e), body: '' });
        }
      }
      return out;
    },

    async verify(_ctx, candidates) {
      const emails = new Map();
      for (const c of candidates || []) {
        const matches = String(c.body || '').match(EMAIL_RE) || [];
        for (const raw of matches) {
          const email = raw.toLowerCase();
          if (IGNORE_EMAIL_RE.test(email)) continue;
          if (!emails.has(email)) emails.set(email, c.endpoint);
          if (emails.size >= 25) break;
        }
      }

      const list = [...emails.entries()].slice(0, 15);
      const issueFound = list.length > 0;
      const severity = list.length >= 5 ? 'Medium' : issueFound ? 'Low' : 'Informational';

      return [
        {
          pluginId: manifest.id,
          title: issueFound
            ? `Email address pattern(s) found (${list.length})`
            : 'No email addresses harvested from sampled content',
          description: issueFound
            ? `Public responses expose email addresses that can be used for phishing or social engineering: ${list
                .map(([e]) => e)
                .slice(0, 8)
                .join(', ')}.`
            : 'Sampled page/HTTP bodies did not contain obvious email address patterns.',
          severity,
          confidence: issueFound ? 'Confirmed' : 'Informational',
          cvss: issueFound ? cvssFor('email-harvest', severity) : null,
          mappings: mappingsFor('email-harvest'),
          affectedUrl: list[0]?.[1] || candidates?.[0]?.endpoint || '',
          affectedEndpoint: list[0]?.[1] || candidates?.[0]?.endpoint || '',
          parameter: 'response-body',
          method: 'GET',
          evidence: [
            {
              technique: 'Email Harvesting Scan',
              emails: list.map(([email, endpoint]) => ({ email, endpoint })),
            },
          ],
          impact: issueFound
            ? 'Exposed addresses increase phishing, spam, and OSINT risk against staff and users.'
            : 'None',
          remediation:
            'Avoid publishing personal or role mailboxes in HTML/JS when not required. Mask contact forms behind authenticated or CAPTCHA-protected endpoints.',
          references: ['https://cwe.mitre.org/data/definitions/200.html'],
          status: issueFound ? 'Confirmed' : 'Pass',
          issueFound,
          testMode: 'passive',
          module: 'Email / PII Harvesting',
          techniques: ['Email Harvesting Scan', 'Passive Content Disclosure Scan'],
        },
      ];
    },

    async report(findings) {
      return { plugin: manifest.id, issues: findings.filter((f) => f.issueFound).length };
    },

    async score(findings) {
      const f = findings.find((x) => x.issueFound);
      return { delta: f ? (f.severity === 'Medium' ? 5 : 2) : 0, notes: [] };
    },
  };
}

module.exports = { createPlugin };
