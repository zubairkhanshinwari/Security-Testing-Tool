import type { CodeMetrics, Rating, SastFinding } from '../models/types';

const WEIGHT: Record<SastFinding['severity'], number> = {
  Critical: 25,
  High: 12,
  Medium: 6,
  Low: 2,
  Informational: 0,
};

export function scoreFindings(findings: SastFinding[]): {
  qualityScore: number;
  securityScore: number;
  optimizationScore: number;
  reliabilityRating: Rating;
  maintainabilityRating: Rating;
  optimizationRating: Rating;
} {
  const active = findings.filter((f) => f.reviewStatus !== 'false-positive' && f.status !== 'false-positive');
  const securityFindings = active.filter(
    (f) => f.kind === 'vulnerability' || f.kind === 'secret' || f.kind === 'dependency' || f.kind === 'hotspot',
  );
  const bugs = active.filter((f) => f.kind === 'bug');
  const smells = active.filter((f) => f.kind === 'code_smell');
  const optimizations = active.filter((f) => f.kind === 'optimization');

  const securityScore = clamp(100 - securityFindings.reduce((sum, f) => sum + WEIGHT[f.severity], 0));
  const reliabilityScore = clamp(100 - bugs.reduce((sum, f) => sum + WEIGHT[f.severity], 0));
  const maintainabilityScore = clamp(100 - smells.reduce((sum, f) => sum + Math.max(1, WEIGHT[f.severity] / 2), 0));
  const optimizationScore = clamp(100 - optimizations.reduce((sum, f) => sum + Math.max(1, WEIGHT[f.severity]), 0));
  const qualityScore = Math.round((securityScore + reliabilityScore + maintainabilityScore + optimizationScore) / 4);

  return {
    qualityScore,
    securityScore,
    optimizationScore,
    reliabilityRating: ratingFromScore(reliabilityScore),
    maintainabilityRating: ratingFromScore(maintainabilityScore),
    optimizationRating: ratingFromScore(optimizationScore),
  };
}

export function ratingFromScore(score: number): Rating {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'E';
}

export function emptyMetrics(): CodeMetrics {
  return {
    files: 0,
    linesOfCode: 0,
    functions: 0,
    cyclomaticComplexity: 0,
    duplicationPercent: null,
    coveragePercent: null,
    coverageSource: null,
  };
}

function clamp(n: number): number {
  return Math.max(0, Math.min(100, Math.round(n)));
}
