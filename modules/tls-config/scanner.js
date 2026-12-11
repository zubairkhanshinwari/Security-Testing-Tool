const path = require('path');
const tls = require('tls');
const { mappingsFor, cvssFor } = require(path.join(
  process.cwd(),
  'src/platform/core/standards/mappings.js',
));

function probeTls(hostname, port = 443, timeoutMs = 12000) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        servername: hostname,
        port,
        rejectUnauthorized: false,
        minVersion: 'TLSv1',
      },
      () => {
        const cert = socket.getPeerCertificate();
        const protocol = socket.getProtocol();
        const cipher = socket.getCipher();
        const authorized = socket.authorized;
        const authError = socket.authorizationError || null;
        socket.end();
        resolve({
          ok: true,
          protocol,
          cipher: cipher
            ? { name: cipher.name, standardName: cipher.standardName, version: cipher.version }
            : null,
          authorized,
          authError: authError ? String(authError) : null,
          cert: cert
            ? {
                subject: cert.subject,
                issuer: cert.issuer,
                valid_from: cert.valid_from,
                valid_to: cert.valid_to,
                fingerprint256: cert.fingerprint256,
                serialNumber: cert.serialNumber,
              }
            : null,
        });
      },
    );
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      resolve({ ok: false, error: 'tls_timeout' });
    });
    socket.on('error', (e) => resolve({ ok: false, error: String(e.message || e) }));
  });
}

function createPlugin(manifest) {
  return {
    manifest,
    lane: 'http',

    async discover(ctx) {
      return { targets: [{ url: ctx.request.targetUrl }] };
    },

    async scan(ctx) {
      const url = new URL(ctx.request.targetUrl);
      if (url.protocol !== 'https:') {
        return [{ skipped: true, reason: 'not_https', url: ctx.request.targetUrl }];
      }
      const port = url.port ? Number(url.port) : 443;
      const probe = await probeTls(url.hostname, port);
      return [{ url: ctx.request.targetUrl, hostname: url.hostname, port, ...probe }];
    },

    async verify(ctx, candidates) {
      const c = candidates[0] || {};
      if (c.skipped) {
        return [
          {
            pluginId: manifest.id,
            title: 'TLS checks skipped (target is not HTTPS)',
            description: 'TLS/SSL configuration review applies only to https:// targets.',
            severity: 'Informational',
            confidence: 'Informational',
            cvss: null,
            mappings: mappingsFor('tls-config'),
            affectedUrl: ctx.request.targetUrl,
            affectedEndpoint: ctx.request.targetUrl,
            evidence: [c],
            impact: 'None',
            remediation: 'Serve the application exclusively over HTTPS with modern TLS.',
            references: [],
            status: 'Pass',
            issueFound: false,
            testMode: 'passive',
            module: 'TLS / SSL Configuration',
            techniques: ['SSL/TLS Configuration Scan'],
          },
        ];
      }

      if (!c.ok) {
        return [
          {
            pluginId: manifest.id,
            title: 'TLS probe failed',
            description: `Could not complete TLS handshake: ${c.error || 'unknown'}.`,
            severity: 'Informational',
            confidence: 'Informational',
            cvss: null,
            mappings: mappingsFor('tls-config'),
            affectedUrl: ctx.request.targetUrl,
            affectedEndpoint: ctx.request.targetUrl,
            evidence: [c],
            impact: 'None',
            remediation: 'Ensure the host accepts TLS connections from assessment networks.',
            references: [],
            status: 'Pass',
            issueFound: false,
            testMode: 'passive',
            module: 'TLS / SSL Configuration',
            techniques: ['SSL/TLS Configuration Scan'],
          },
        ];
      }

      const issues = [];
      const protocol = String(c.protocol || '');
      if (/TLSv1(\.0|\.1)?$/i.test(protocol) && !/TLSv1\.[23]/i.test(protocol)) {
        issues.push({ issue: `legacy protocol negotiated: ${protocol}`, severity: 'High' });
      }
      const cipherName = `${c.cipher?.name || ''} ${c.cipher?.standardName || ''}`;
      if (/SHA1|SHA-1|_SHA\b/i.test(cipherName) && !/SHA256|SHA384|SHA512|SHA-256|SHA-384/i.test(cipherName)) {
        issues.push({ issue: `SHA-1 cipher suite detected: ${c.cipher?.name || cipherName}`, severity: 'Medium' });
      }
      if (/RC4|DES|3DES|NULL|EXPORT|MD5/i.test(cipherName)) {
        issues.push({ issue: `weak cipher suite: ${c.cipher?.name || cipherName}`, severity: 'High' });
      }
      if (c.cert?.valid_to) {
        const exp = new Date(c.cert.valid_to);
        if (!Number.isNaN(exp.getTime()) && exp.getTime() < Date.now()) {
          issues.push({ issue: `certificate expired on ${c.cert.valid_to}`, severity: 'High' });
        } else if (!Number.isNaN(exp.getTime()) && exp.getTime() - Date.now() < 30 * 86400000) {
          issues.push({ issue: `certificate expires soon (${c.cert.valid_to})`, severity: 'Low' });
        }
      }
      if (c.authorized === false && c.authError) {
        issues.push({ issue: `certificate trust problem: ${c.authError}`, severity: 'Medium' });
      }

      const issueFound = issues.length > 0;
      const worst = issueFound
        ? issues.some((i) => i.severity === 'High')
          ? 'High'
          : issues.some((i) => i.severity === 'Medium')
            ? 'Medium'
            : 'Low'
        : 'Informational';

      return [
        {
          pluginId: manifest.id,
          title: issueFound
            ? `TLS configuration issues (${issues.length})`
            : 'TLS configuration looks reasonable',
          description: issueFound
            ? `Observed: ${issues.map((i) => i.issue).join('; ')}. Protocol=${protocol}; cipher=${c.cipher?.name || 'n/a'}.`
            : `Negotiated ${protocol} with cipher ${c.cipher?.name || 'n/a'}; certificate appears currently valid.`,
          severity: worst,
          confidence: issueFound ? 'Likely' : 'Informational',
          cvss: issueFound ? cvssFor('tls-config', worst) : null,
          mappings: mappingsFor('tls-config'),
          affectedUrl: ctx.request.targetUrl,
          affectedEndpoint: ctx.request.targetUrl,
          parameter: 'tls',
          method: 'CONNECT',
          evidence: [
            {
              technique: 'SSL/TLS Configuration Scan',
              protocol,
              cipher: c.cipher,
              authorized: c.authorized,
              authError: c.authError,
              cert: c.cert,
              issues,
            },
          ],
          impact: issueFound
            ? 'Weak TLS enables interception, downgrade, or trust failures for credentials and session cookies in transit.'
            : 'None',
          remediation:
            'Disable TLS 1.0/1.1, remove SHA-1 and legacy ciphers, prefer TLS 1.2+ with modern AEAD suites, and keep certificates valid with automated renewal.',
          references: [
            'https://ssl-config.mozilla.org/',
            'https://cwe.mitre.org/data/definitions/326.html',
          ],
          status: issueFound ? 'Likely' : 'Pass',
          issueFound,
          testMode: 'passive',
          module: 'TLS / SSL Configuration',
          techniques: ['SSL/TLS Configuration Scan'],
        },
      ];
    },

    async report(findings) {
      return { plugin: manifest.id, issues: findings.filter((f) => f.issueFound).length };
    },

    async score(findings) {
      const f = findings.find((x) => x.issueFound);
      if (!f) return { delta: 0, notes: [] };
      return { delta: f.severity === 'High' ? 12 : f.severity === 'Medium' ? 8 : 3, notes: [] };
    },
  };
}

module.exports = { createPlugin, probeTls };
