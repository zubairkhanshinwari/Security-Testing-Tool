const path = require('path');
const { mappingsFor, cvssFor } = require(path.join(
  process.cwd(),
  'src/platform/core/standards/mappings.js',
));

function createPlugin(manifest) {
  return {
    manifest,
    lane: 'browser',

    async discover(ctx) {
      return { targets: [{ url: ctx.request.targetUrl }] };
    },

    async scan(ctx) {
      let jsRefs = { documentCookieCalls: 0, inlineSnippetCount: 0, samples: [] };
      try {
        jsRefs = await ctx.page.evaluate(() => {
          const scripts = [...document.scripts].map((s) => s.textContent || '').filter(Boolean);
          const samples = [];
          let documentCookieCalls = 0;
          for (const src of scripts.slice(0, 40)) {
            const matches = src.match(/document\.cookie/gi) || [];
            documentCookieCalls += matches.length;
            if (matches.length && samples.length < 5) {
              const idx = src.toLowerCase().indexOf('document.cookie');
              samples.push(src.slice(Math.max(0, idx - 40), idx + 80).replace(/\s+/g, ' '));
            }
          }
          return {
            documentCookieCalls,
            inlineSnippetCount: scripts.length,
            samples,
          };
        });
      } catch {
        /* ignore */
      }

      const cookies = await ctx.page.context().cookies(ctx.request.targetUrl);
      const jsReadable = cookies
        .filter((c) => !c.httpOnly)
        .filter((c) => /sess|auth|token|jwt|sid|login|session|xsrf|csrf/i.test(c.name || ''))
        .map((c) => ({ name: c.name, httpOnly: c.httpOnly, secure: c.secure, sameSite: c.sameSite || null }));

      return [
        {
          url: ctx.request.targetUrl,
          jsRefs,
          jsReadable,
          cookieCount: cookies.length,
        },
      ];
    },

    async verify(ctx, candidates) {
      const c = candidates[0] || { jsRefs: {}, jsReadable: [] };
      const issues = [];
      if ((c.jsRefs?.documentCookieCalls || 0) > 0) {
        issues.push({
          issue: `document.cookie referenced ${c.jsRefs.documentCookieCalls} time(s) in inline scripts`,
        });
      }
      for (const cookie of c.jsReadable || []) {
        issues.push({
          issue: `session-like cookie '${cookie.name}' is readable from JavaScript (missing HttpOnly)`,
          cookie: cookie.name,
        });
      }

      const issueFound = issues.length > 0;
      const severity = (c.jsReadable || []).length ? 'Medium' : issueFound ? 'Low' : 'Informational';

      return [
        {
          pluginId: manifest.id,
          title: issueFound
            ? `Client-side cookie reference issues (${issues.length})`
            : 'No client-side session cookie exposure observed',
          description: issueFound
            ? `Observed: ${issues
                .slice(0, 8)
                .map((i) => i.issue)
                .join('; ')}.`
            : 'No document.cookie usage or JS-readable session-like cookies were observed on the loaded page.',
          severity,
          confidence: issueFound ? 'Likely' : 'Informational',
          cvss: issueFound ? cvssFor('client-cookie-refs', severity) : null,
          mappings: mappingsFor('client-cookie-refs'),
          affectedUrl: ctx.request.targetUrl,
          affectedEndpoint: ctx.request.targetUrl,
          parameter: 'cookie',
          method: 'GET',
          evidence: [
            {
              technique: 'Client-Side Cookie Reference Scan',
              jsRefs: c.jsRefs,
              jsReadable: c.jsReadable,
              issues,
            },
          ],
          impact: issueFound
            ? 'JavaScript-accessible session/CSRF cookies can be stolen via XSS and enlarge account takeover impact.'
            : 'None',
          remediation:
            'Mark session and CSRF cookies HttpOnly (CSRF tokens may use separate double-submit designs). Minimize document.cookie usage; prefer secure storage APIs only when necessary.',
          references: [
            'https://owasp.org/www-community/HttpOnly',
            'https://cwe.mitre.org/data/definitions/1004.html',
          ],
          status: issueFound ? 'Likely' : 'Pass',
          issueFound,
          testMode: 'passive',
          module: 'Client-Side Cookie References',
          techniques: ['Client-Side (JavaScript) Cookie Reference'],
        },
      ];
    },

    async report(findings) {
      return { plugin: manifest.id, issues: findings.filter((f) => f.issueFound).length };
    },

    async score(findings) {
      return { delta: findings.some((f) => f.issueFound) ? 6 : 0, notes: [] };
    },
  };
}

module.exports = { createPlugin };
