const path = require('path');
const { mappingsFor, cvssFor } = require(path.join(
  process.cwd(),
  'src/platform/core/standards/mappings.js',
));

const MARKER = 'sa_qbody_probe_9f3a';

function createPlugin(manifest) {
  return {
    manifest,
    lane: 'http',

    async discover(ctx) {
      const targets = [];
      const forms = ctx.attackSurface?.forms || [];
      for (const form of forms.slice(0, 15)) {
        const method = String(form.method || 'GET').toUpperCase();
        if (method === 'GET') continue;
        const fields = (form.fields || [])
          .map((f) => f.name)
          .filter((n) => n && !/pass|csrf|token|_method/i.test(n))
          .slice(0, 4);
        if (!fields.length) continue;
        const action = form.action || ctx.request.targetUrl;
        targets.push({ endpoint: action, fields, method });
      }
      if (!targets.length) {
        targets.push({
          endpoint: ctx.request.targetUrl,
          fields: ['id', 'email', 'name', 'q'],
          method: 'POST',
          synthetic: true,
        });
      }
      return { targets: targets.slice(0, 8) };
    },

    async scan(ctx, discovery) {
      const request = ctx.page.context().request;
      const out = [];
      for (const t of discovery.targets || []) {
        const u = new URL(t.endpoint, ctx.request.targetUrl);
        for (const field of t.fields.slice(0, 3)) {
          u.searchParams.set(field, MARKER);
        }
        try {
          const res = await request.fetch(u.toString(), {
            method: 'GET',
            failOnStatusCode: false,
            timeout: 12000,
          });
          const body = await res.text();
          const reflected = body.includes(MARKER);
          out.push({
            endpoint: u.toString(),
            base: t.endpoint,
            fields: t.fields,
            status: res.status(),
            reflected,
            synthetic: Boolean(t.synthetic),
            bodySnippet: body.slice(0, 180),
          });
        } catch (e) {
          out.push({
            endpoint: u.toString(),
            base: t.endpoint,
            fields: t.fields,
            error: String(e.message || e),
            reflected: false,
          });
        }
      }
      return out;
    },

    async verify(_ctx, candidates) {
      // Only treat reflection of our marker from non-404 as a signal
      const hits = (candidates || []).filter(
        (c) => c.reflected && c.status && c.status < 500 && c.status !== 404,
      );
      const issueFound = hits.length > 0;
      const severity = issueFound ? 'Medium' : 'Informational';

      return [
        {
          pluginId: manifest.id,
          title: issueFound
            ? `Body parameters accepted in query (${hits.length})`
            : 'No body-to-query parameter acceptance signal',
          description: issueFound
            ? `Probe values placed in the query string for body/form field names were reflected or accepted: ${hits
                .slice(0, 4)
                .map((h) => h.base)
                .join(', ')}. This can enable parameter pollution or unexpected mass-assignment.`
            : 'GET probes with POST/body field names did not clearly accept/reflect the probe marker.',
          severity,
          confidence: issueFound ? 'Possible' : 'Informational',
          cvss: issueFound ? cvssFor('query-body-confusion', severity) : null,
          mappings: mappingsFor('query-body-confusion'),
          affectedUrl: hits[0]?.base || candidates?.[0]?.base || '',
          affectedEndpoint: hits[0]?.base || candidates?.[0]?.base || '',
          parameter: (hits[0]?.fields || []).join(',') || 'query',
          method: 'GET',
          evidence: [{ technique: 'Body Parameters in Query Scan', probes: (candidates || []).slice(0, 8), hits }],
          impact: issueFound
            ? 'Attackers may supply server-side body fields via URL query, bypassing UI assumptions and enabling pollution attacks.'
            : 'None',
          remediation:
            'Bind parameters from a single trusted source (body XOR query). Reject unexpected query fields for state-changing endpoints.',
          references: [
            'https://owasp.org/www-community/attacks/HTTP_Parameter_Pollution',
            'https://cwe.mitre.org/data/definitions/235.html',
          ],
          status: issueFound ? 'Possible' : 'Pass',
          issueFound,
          testMode: 'active-safe',
          module: 'Body Parameters in Query',
          techniques: ['Body Parameters Accepted in Query'],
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

module.exports = { createPlugin, MARKER };
