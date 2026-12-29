import type { FindingKind, SastConfidence, SastFinding, SastSeverity } from '../models/types';

export interface BuiltinRule {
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

export const BUILTIN_RULES: BuiltinRule[] = [
  rule('sast.secret.aws-access-key', 'Possible AWS access key in source', 'A string matching an AWS access key ID pattern was found in source.', 'Critical', 'High', 'secret', /AKIA[0-9A-Z]{16}/, ['CWE-798'], ['A07:2021', 'A07:2025'], 'Remove the credential from source, rotate it, and load secrets from a vault or environment.', 'https://cwe.mitre.org/data/definitions/798.html'),
  rule('sast.secret.generic-assignment', 'Hardcoded secret assignment', 'A password, token, or API key appears to be hardcoded.', 'High', 'Medium', 'secret', /(api[_-]?key|secret|password|token)\s*[:=]\s*['"][^'"]{8,}['"]/i, ['CWE-798'], ['A07:2021', 'A07:2025'], 'Move secrets out of source control and rotate any exposed values.', 'https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/'),
  rule('sast.secret.private-key', 'Private key material in repository', 'A PEM private key block was found in a tracked file.', 'Critical', 'Confirmed', 'secret', /-----BEGIN [A-Z ]*PRIVATE KEY-----/, ['CWE-321'], ['A02:2021', 'A04:2025'], 'Remove the key, rotate it, and store private keys outside the repository.', 'https://cwe.mitre.org/data/definitions/321.html'),
  rule('sast.secret.github-token', 'Possible GitHub token in source', 'A GitHub personal access token or fine-grained token pattern was found.', 'Critical', 'High', 'secret', /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/, ['CWE-798'], ['A07:2025'], 'Revoke the token, remove it from history if needed, and use a secret store.', 'https://cwe.mitre.org/data/definitions/798.html'),
  rule('sast.secret.slack-token', 'Possible Slack token in source', 'A Slack token pattern was found in source.', 'High', 'High', 'secret', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, ['CWE-798'], ['A07:2025'], 'Revoke the token and load chat credentials from a secret store.', 'https://cwe.mitre.org/data/definitions/798.html'),
  rule('sast.js.eval', 'Dynamic code evaluation', 'eval or Function constructor can execute untrusted input.', 'High', 'High', 'vulnerability', /\b(eval\s*\(|new\s+Function\s*\()/, ['CWE-95', 'CWE-94'], ['A03:2021', 'A05:2025'], 'Avoid dynamic evaluation. Parse data with JSON or a safe interpreter.', 'https://cwe.mitre.org/data/definitions/95.html', ['JavaScript', 'TypeScript']),
  rule('sast.js.xss-sink', 'Potential XSS sink', 'HTML is written through innerHTML, document.write, or dangerouslySetInnerHTML.', 'High', 'Medium', 'hotspot', /\b(innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML)/, ['CWE-79'], ['A03:2021', 'A05:2025'], 'Use textContent or a sanitizer, and encode untrusted data before HTML insertion.', 'https://owasp.org/www-community/attacks/xss/', ['JavaScript', 'TypeScript']),
  rule('sast.sql.concat', 'SQL query built with string concatenation', 'A SQL statement appears to concatenate untrusted values instead of using bound parameters.', 'High', 'Medium', 'hotspot', /(SELECT|INSERT|UPDATE|DELETE)\b[\s\S]{0,80}(\+|\$\{|%s|format\()/i, ['CWE-89'], ['A03:2021', 'A05:2025'], 'Use parameterized queries or an ORM with bound parameters.', 'https://cwe.mitre.org/data/definitions/89.html'),
  rule('sast.nosql.where', 'NoSQL query uses $where or unsanitized operators', 'Mongo-style $where or operator injection can execute attacker-controlled logic.', 'High', 'Medium', 'hotspot', /\$where\s*:|\$where\s*\(/, ['CWE-943', 'CWE-94'], ['A03:2021', 'A05:2025'], 'Avoid $where. Validate input and use parameterized query APIs.', 'https://cwe.mitre.org/data/definitions/943.html'),
  rule('sast.cmd.js', 'OS command execution in JavaScript', 'child_process exec or execSync can run attacker-controlled commands.', 'High', 'Medium', 'hotspot', /\b(exec|execSync|spawnSync)\s*\(/, ['CWE-78'], ['A03:2021', 'A05:2025'], 'Avoid shell execution. Pass argument arrays to spawn and never interpolate untrusted input.', 'https://cwe.mitre.org/data/definitions/78.html', ['JavaScript', 'TypeScript']),
  rule('sast.py.shell', 'OS command execution from Python', 'subprocess or os.system is used; command injection is possible if input is unsanitized.', 'High', 'Medium', 'hotspot', /\b(os\.system\s*\(|subprocess\.(Popen|call|run|check_output)\s*\()/, ['CWE-78'], ['A03:2021', 'A05:2025'], 'Avoid shell invocation. Pass argument arrays and never interpolate untrusted input.', 'https://cwe.mitre.org/data/definitions/78.html', ['Python']),
  rule('sast.py.pickle', 'Unsafe deserialization with pickle', 'pickle can execute code when loading untrusted data.', 'Critical', 'High', 'vulnerability', /\bpickle\.loads?\s*\(/, ['CWE-502'], ['A08:2021', 'A08:2025'], 'Use a safe format such as JSON for untrusted data.', 'https://cwe.mitre.org/data/definitions/502.html', ['Python']),
  rule('sast.yaml.load', 'Unsafe YAML load', 'yaml.load without a safe loader can instantiate arbitrary objects.', 'High', 'Medium', 'vulnerability', /\byaml\.load\s*\(/, ['CWE-502'], ['A08:2025'], 'Use yaml.safe_load or an equivalent safe loader.', 'https://cwe.mitre.org/data/definitions/502.html', ['Python']),
  rule('sast.php.include', 'Dynamic PHP include', 'include/require with a variable path can lead to local or remote file inclusion.', 'High', 'Medium', 'hotspot', /\b(include|require)(_once)?\s*\(\s*\$/, ['CWE-98'], ['A03:2021', 'A05:2025'], 'Map allowed templates explicitly instead of including user-controlled paths.', 'https://cwe.mitre.org/data/definitions/98.html', ['PHP']),
  rule('sast.php.unserialize', 'PHP unserialization of untrusted data', 'unserialize can lead to object injection when input is attacker-controlled.', 'Critical', 'Medium', 'vulnerability', /\bunserialize\s*\(/, ['CWE-502'], ['A08:2025'], 'Avoid unserialize on untrusted input. Use JSON with a strict schema.', 'https://cwe.mitre.org/data/definitions/502.html', ['PHP']),
  rule('sast.path.traversal', 'Possible path traversal', 'A file path is built with parent-directory segments or request-controlled input.', 'High', 'Medium', 'hotspot', /(\.\.\/|\.\.\\|req\.(query|params|body)\.[A-Za-z0-9_]+)/, ['CWE-22'], ['A01:2021', 'A01:2025'], 'Resolve paths against a fixed base directory and reject parent-directory segments.', 'https://cwe.mitre.org/data/definitions/22.html'),
  rule('sast.ssrf.fetch', 'Potential server-side request sink', 'An HTTP client call may request a URL influenced by external input.', 'High', 'Medium', 'hotspot', /\b(fetch|axios\.(get|post)|got\(|request\(|urllib\.request|http\.Get)\s*\(/, ['CWE-918'], ['A10:2021', 'A01:2025'], 'Allow-list destination hosts and block link-local, metadata, and private addresses.', 'https://cwe.mitre.org/data/definitions/918.html'),
  rule('sast.xxe.parser', 'XML parser may allow external entities', 'An XML parser is constructed without an explicit secure configuration.', 'High', 'Low', 'hotspot', /\b(DocumentBuilderFactory|SAXParserFactory|XMLParser|etree\.parse|simplexml_load_)/, ['CWE-611'], ['A05:2021', 'A02:2025'], 'Disable DTDs and external entities in the XML parser configuration.', 'https://cwe.mitre.org/data/definitions/611.html'),
  rule('sast.crypto.weak-hash', 'Weak cryptographic hash', 'MD5 or SHA-1 is used where a modern password hash or SHA-256+ digest is expected.', 'Medium', 'Medium', 'vulnerability', /\b(md5|sha1)\s*\(/i, ['CWE-328'], ['A02:2021', 'A04:2025'], 'Use bcrypt/scrypt/argon2 for passwords and SHA-256 or stronger for integrity.', 'https://cwe.mitre.org/data/definitions/328.html'),
  rule('sast.crypto.weak-cipher', 'Weak or obsolete cipher', 'DES, RC4, or ECB mode is referenced.', 'High', 'Medium', 'vulnerability', /\b(DES|RC4|AES\/ECB|createCipher\s*\()/, ['CWE-327'], ['A02:2021', 'A04:2025'], 'Use authenticated encryption such as AES-GCM with a unique nonce.', 'https://cwe.mitre.org/data/definitions/327.html'),
  rule('sast.crypto.weak-random', 'Weak random source for a security value', 'Math.random or rand is used where a cryptographic random source is expected.', 'Medium', 'Medium', 'vulnerability', /(Math\.random\s*\(|\brand\s*\(|mt_rand\s*\()/, ['CWE-330'], ['A02:2021', 'A04:2025'], 'Use a CSPRNG such as crypto.randomBytes or secrets.token_bytes.', 'https://cwe.mitre.org/data/definitions/330.html'),
  rule('sast.tls.insecure', 'TLS verification disabled', 'Certificate verification is turned off.', 'High', 'High', 'vulnerability', /(InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|verify\s*=\s*False)/, ['CWE-295'], ['A02:2021', 'A04:2025'], 'Keep TLS verification enabled and pin trusted CAs when required.', 'https://cwe.mitre.org/data/definitions/295.html'),
  rule('sast.auth.jwt-none', 'JWT algorithm none accepted', 'Code references the JWT "none" algorithm, which can disable signature checks.', 'Critical', 'Medium', 'vulnerability', /algorithms?\s*[:=]\s*\[?\s*['"]none['"]/i, ['CWE-347'], ['A02:2021', 'A08:2025'], 'Reject unsigned tokens and pin an explicit allow-list of strong algorithms.', 'https://cwe.mitre.org/data/definitions/347.html'),
  rule('sast.auth.jwt-decode', 'JWT decoded without verification', 'jwt.decode is used without a verify step on the same line.', 'High', 'Medium', 'hotspot', /\bjwt\.decode\s*\(|\bdecodeURIComponent\s*\(\s*token/, ['CWE-347'], ['A07:2025'], 'Verify the signature, issuer, audience, and expiry before trusting token claims.', 'https://cwe.mitre.org/data/definitions/347.html'),
  rule('sast.cors.wildcard', 'Permissive CORS origin', 'Access-Control-Allow-Origin is set to *.', 'Medium', 'High', 'vulnerability', /Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]/, ['CWE-942'], ['A05:2021', 'A02:2025'], 'Allow only trusted origins and do not combine credentialed requests with a wildcard.', 'https://cwe.mitre.org/data/definitions/942.html'),
  rule('sast.cookie.insecure', 'Cookie missing security attributes', 'A cookie is set without HttpOnly, Secure, or SameSite nearby.', 'Medium', 'Low', 'hotspot', /(document\.cookie\s*=|res\.cookie\s*\(|Set-Cookie)/i, ['CWE-614', 'CWE-1004'], ['A05:2021', 'A02:2025'], 'Set Secure, HttpOnly, and SameSite on session cookies.', 'https://cwe.mitre.org/data/definitions/614.html'),
  rule('sast.debug.enabled', 'Debug mode enabled', 'A debug flag is enabled, which can expose internals.', 'Medium', 'Medium', 'vulnerability', /\b(DEBUG|debug)\s*[:=]\s*(true|True|1)\b/, ['CWE-489'], ['A05:2021', 'A02:2025'], 'Disable debug mode outside local development.', 'https://cwe.mitre.org/data/definitions/489.html'),
  rule('sast.redirect.open', 'Open redirect sink', 'A redirect target is taken from request input.', 'Medium', 'Medium', 'hotspot', /(res\.redirect\s*\(\s*req\.|redirect\s*\(\s*\$_(GET|POST|REQUEST)|window\.location\s*=\s*.*req\.)/, ['CWE-601'], ['A01:2021', 'A01:2025'], 'Redirect only to relative paths or an allow-listed set of destinations.', 'https://cwe.mitre.org/data/definitions/601.html'),
  rule('sast.upload.unrestricted', 'File upload without an obvious type check', 'An upload handler accepts files and may not restrict dangerous types.', 'High', 'Low', 'hotspot', /\b(multer\s*\(|move_uploaded_file\s*\(|request\.files)/, ['CWE-434'], ['A04:2021', 'A01:2025'], 'Allow-list extensions and content types, store files outside the web root, and scan uploads.', 'https://cwe.mitre.org/data/definitions/434.html'),
  rule('sast.proto.pollution', 'Possible prototype pollution sink', 'A recursive merge or assignment copies object keys without blocking __proto__.', 'High', 'Low', 'hotspot', /\b(merge|extend|defaultsDeep|Object\.assign)\s*\(/, ['CWE-1321'], ['A08:2025'], 'Block __proto__, constructor, and prototype keys, or use a safe merge helper.', 'https://cwe.mitre.org/data/definitions/1321.html', ['JavaScript', 'TypeScript']),
  rule('sast.log.sensitive', 'Sensitive value written to logs', 'A password, token, or authorization header appears in a log statement.', 'Medium', 'Medium', 'vulnerability', /(console\.(log|info|debug)|logger\.(info|debug)|print)\s*\([^)]*(password|token|secret|authorization)/i, ['CWE-532'], ['A09:2021', 'A09:2025'], 'Never log secrets. Redact credentials and tokens before writing logs.', 'https://cwe.mitre.org/data/definitions/532.html'),
  rule('sast.error.stack', 'Stack trace or internal error exposed', 'Error details or stack traces may be returned to clients.', 'Medium', 'Low', 'hotspot', /(err\.stack|error\.stack|traceback\.print_exc|display_errors\s*=\s*On)/i, ['CWE-209'], ['A05:2021', 'A10:2025'], 'Return a generic error to clients and log details privately.', 'https://cwe.mitre.org/data/definitions/209.html'),
  rule('sast.bug.empty-catch', 'Empty catch block', 'Errors are swallowed, which can hide failures and leave the program in a bad state.', 'Medium', 'High', 'bug', /catch\s*\([^)]*\)\s*\{\s*\}/, ['CWE-390'], ['A10:2025'], 'Log or handle the error, and avoid empty catch blocks.', 'https://cwe.mitre.org/data/definitions/390.html', ['JavaScript', 'TypeScript', 'Java', 'C#']),
  rule('sast.bug.except-pass', 'Python exception swallowed', 'An except block only contains pass.', 'Medium', 'High', 'bug', /except(\s+\w+)?:\s*pass\b/, ['CWE-390'], ['A10:2025'], 'Handle or log the exception instead of ignoring it.', 'https://cwe.mitre.org/data/definitions/390.html', ['Python']),
  rule('sast.smell.long-line', 'Excessively long line', 'A source line exceeds 180 characters, which reduces readability.', 'Informational', 'High', 'code_smell', /^.{181,}$/m, [], [], 'Wrap long lines and extract complex expressions.', ''),
  rule('sast.smell.todo', 'Unresolved TODO or FIXME', 'A TODO, FIXME, or HACK marker remains in source.', 'Informational', 'High', 'code_smell', /\b(TODO|FIXME|HACK)\b/, ['CWE-546'], [], 'Resolve or ticket the leftover work before release.', 'https://cwe.mitre.org/data/definitions/546.html'),
  rule('sast.smell.debug-print', 'Debug output left in source', 'console.log, print, or var_dump can leak data and add noise.', 'Low', 'Medium', 'code_smell', /\b(console\.log\s*\(|print\s*\(|var_dump\s*\()/, ['CWE-489'], [], 'Remove debug output or route it through a leveled logger.', 'https://cwe.mitre.org/data/definitions/489.html'),
  rule('sast.opt.select-star', 'SELECT * query', 'Selecting every column increases payload size and couples callers to schema changes.', 'Low', 'Medium', 'optimization', /SELECT\s+\*\s+FROM/i, ['CWE-1049'], [], 'Select only the columns the caller needs.', 'https://cwe.mitre.org/data/definitions/1049.html'),
  rule('sast.opt.sync-io', 'Synchronous I/O in application code', 'Synchronous filesystem or process calls can block the event loop.', 'Medium', 'Medium', 'optimization', /\b(readFileSync|writeFileSync|existsSync|execSync|readdirSync)\s*\(/, ['CWE-1048'], [], 'Use asynchronous I/O on request paths.', 'https://cwe.mitre.org/data/definitions/1048.html', ['JavaScript', 'TypeScript']),
  rule('sast.opt.nested-loop', 'Nested loop', 'Nested iteration can become expensive as data grows.', 'Low', 'Low', 'optimization', /\b(for|while)\b.*\b(for|while)\b/, [], [], 'Check whether the inner scan can be replaced with a map, index, or single pass.', ''),
  rule('sast.ldap.concat', 'LDAP filter built from untrusted input', 'An LDAP filter appears to concatenate values instead of using a parameterized or escaped filter.', 'High', 'Medium', 'hotspot', /(ldap|searchFilter).{0,40}(\+|\$\{|format\()|uid=\*?.{0,20}(\+|\$\{)/i, ['CWE-90'], ['A03:2021', 'A05:2025'], 'Escape LDAP special characters and avoid concatenating untrusted values into filters.', 'https://cwe.mitre.org/data/definitions/90.html'),
  rule('sast.c.unsafe-string', 'Unbounded C string copy', 'strcpy, strcat, sprintf, or gets can overflow a buffer.', 'Critical', 'High', 'vulnerability', /\b(strcpy|strcat|sprintf|gets)\s*\(/, ['CWE-121', 'CWE-787'], ['A06:2025'], 'Use bounded APIs such as snprintf or strlcpy and validate lengths.', 'https://cwe.mitre.org/data/definitions/121.html', ['C', 'C++']),
  rule('sast.c.format-string', 'Format string may be attacker-controlled', 'printf-family calls with a non-literal format string can leak or overwrite memory.', 'High', 'Medium', 'hotspot', /\b(printf|fprintf|sprintf|syslog)\s*\(\s*[^"'\s]/, ['CWE-134'], ['A05:2025'], 'Pass a literal format string and treat external data as an argument.', 'https://cwe.mitre.org/data/definitions/134.html', ['C', 'C++']),
  rule('sast.http.cleartext', 'Cleartext HTTP URL', 'An http:// URL is used in a network call where TLS is expected.', 'Medium', 'Medium', 'vulnerability', /(fetch|axios|got|request|http\.get|urllib)\s*\(\s*['"]http:\/\/(?!localhost|127\.0\.0\.1)/i, ['CWE-319'], ['A02:2021', 'A04:2025'], 'Use HTTPS and reject cleartext transport for sensitive traffic.', 'https://cwe.mitre.org/data/definitions/319.html'),
  rule('sast.mass.assignment', 'Request body assigned without an allow-list', 'Request input is copied onto an object, which can overwrite privileged fields.', 'High', 'Medium', 'hotspot', /(\.\.\.\s*req\.body|Object\.assign\s*\([^,]+,\s*req\.body|update\s*\(\s*req\.body)/, ['CWE-915', 'CWE-269'], ['A01:2025'], 'Copy only an allow-listed set of fields from request input.', 'https://cwe.mitre.org/data/definitions/915.html', ['JavaScript', 'TypeScript']),
  rule('sast.priv.world-writable', 'World-writable permission', 'chmod 777 or equivalent grants write access to every user.', 'Medium', 'High', 'vulnerability', /(chmod\s*\(?\s*['"]?0?777|os\.chmod\([^,]+,\s*0o777)/, ['CWE-732', 'CWE-269'], ['A01:2025'], 'Grant the least privilege required and avoid world-writable files.', 'https://cwe.mitre.org/data/definitions/732.html'),
  rule('sast.llm.prompt-concat', 'LLM prompt built from concatenated input', 'User or retrieved text is concatenated into a model prompt or message list.', 'High', 'Medium', 'hotspot', /(prompt|messages|systemPrompt|system_prompt)\s*[:=].{0,40}(\+|\$\{)/i, ['CWE-1427'], ['A05:2025'], 'Treat prompt input as untrusted, isolate instructions from data, and constrain tool use.', 'https://genai.owasp.org/llm-top-10/', ['JavaScript', 'TypeScript', 'Python']),
  rule('sast.llm.output-sink', 'Model output used in a dangerous sink', 'LLM or completion output is passed to eval, innerHTML, or a shell.', 'High', 'Medium', 'hotspot', /(eval\s*\(|innerHTML\s*=|exec\s*\().{0,40}(completion|llm|modelOutput|choices\[)/i, ['CWE-79', 'CWE-94'], ['A05:2025'], 'Sanitize and constrain model output before using it in HTML, code, or commands.', 'https://genai.owasp.org/llm-top-10/'),
  rule('sast.opt.await-loop', 'Await inside a loop', 'Sequential awaits inside a loop can serialize independent I/O.', 'Low', 'Medium', 'optimization', /\bfor\b.*\bawait\b|\bwhile\b.*\bawait\b/, [], [], 'Batch independent work with Promise.all when ordering is not required.', '', ['JavaScript', 'TypeScript']),
];

function rule(
  id: string,
  title: string,
  description: string,
  severity: SastSeverity,
  confidence: SastConfidence,
  kind: FindingKind,
  pattern: RegExp,
  cwe: string[],
  owasp: string[],
  remediation: string,
  reference: string,
  languages?: string[],
): BuiltinRule {
  return {
    id,
    title,
    description,
    severity,
    confidence,
    kind,
    languages,
    pattern,
    cwe,
    owasp,
    remediation,
    references: reference ? [reference] : [],
  };
}

export type { SastFinding };
