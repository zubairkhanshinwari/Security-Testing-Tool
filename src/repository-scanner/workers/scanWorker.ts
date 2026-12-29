import fs from 'fs';
import { detectLanguages } from '../core/languageDetect';
import { computeMetrics } from '../core/metrics';
import { dedupeFindings } from '../core/fingerprints';
import { runBuiltinScanner } from '../scanners/builtinScanner';
import {
  runEslint,
  runGitleaks,
  runNpmAudit,
  runPhpstan,
  runSemgrep,
  runTrivy,
} from '../scanners/externalScanners';
import type { ScannerRun, SastFinding } from '../models/types';
import { enrichFindings } from '../standards/mapFinding';

async function main() {
  const inputPath = process.argv[2];
  const outputPath = process.argv[3];
  if (!inputPath || !outputPath) {
    throw new Error('Usage: scanWorker <input.json> <output.json>');
  }
  const input = JSON.parse(fs.readFileSync(inputPath, 'utf8')) as {
    workDir: string;
    commitSha: string | null;
  };

  const started = Date.now();
  const languages = detectLanguages(input.workDir);
  const metrics = computeMetrics(input.workDir);
  const scanners: ScannerRun[] = [];
  const findings: SastFinding[] = [];

  const builtinStarted = Date.now();
  const builtinFindings = runBuiltinScanner(input.workDir, input.commitSha);
  findings.push(...builtinFindings);
  scanners.push({
    name: 'builtin',
    version: '1.1.0',
    status: 'ok',
    findings: builtinFindings.length,
    durationMs: Date.now() - builtinStarted,
  });

  const jobs = [
    runSemgrep(input.workDir, input.commitSha),
    runGitleaks(input.workDir, input.commitSha),
    runTrivy(input.workDir, input.commitSha),
    runEslint(input.workDir, languages, input.commitSha),
    runPhpstan(input.workDir, languages, input.commitSha),
    runNpmAudit(input.workDir, input.commitSha),
  ];

  for (const job of jobs) {
    const result = await job;
    findings.push(...result.findings);
    scanners.push(result.run);
  }

  const output = {
    languages,
    metrics,
    scanners,
    findings: enrichFindings(dedupeFindings(findings)),
    durationMs: Date.now() - started,
  };
  fs.writeFileSync(outputPath, JSON.stringify(output), 'utf8');
}

main().catch((err) => {
  const outputPath = process.argv[3];
  if (outputPath) {
    fs.writeFileSync(
      outputPath,
      JSON.stringify({ error: err?.message || String(err), findings: [], scanners: [] }),
      'utf8',
    );
  }
  process.exit(1);
});
