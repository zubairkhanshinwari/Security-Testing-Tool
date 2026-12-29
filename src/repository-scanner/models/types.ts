export type SastSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
export type SastConfidence = 'Confirmed' | 'High' | 'Medium' | 'Low';
export type FindingKind = 'vulnerability' | 'hotspot' | 'bug' | 'code_smell' | 'secret' | 'dependency' | 'optimization';
export type ReviewStatus = 'unreviewed' | 'confirmed' | 'false-positive' | 'accepted-risk';
export type FindingLifecycle = 'open' | 'fixed' | 'false-positive';
export type QualityGateStatus = 'PASSED' | 'FAILED' | 'WARNING' | 'NOT CONFIGURED';
export type RepoScanStatus = 'queued' | 'running' | 'completed' | 'partial' | 'failed' | 'cancelled';
export type ScannerRunStatus = 'ok' | 'skipped' | 'failed';
export type Rating = 'A' | 'B' | 'C' | 'D' | 'E';

export interface SastFinding {
  id: string;
  fingerprint: string;
  scanner: string;
  ruleId: string;
  title: string;
  description: string;
  severity: SastSeverity;
  confidence: SastConfidence;
  kind: FindingKind;
  confirmed: boolean;
  hotspot: boolean;
  filePath: string;
  startLine: number;
  endLine: number;
  snippet: string;
  cwe: string[];
  owasp: string[];
  standards?: Array<{ framework: string; control: string; title: string }>;
  remediation: string;
  references: string[];
  firstDetectedCommit: string | null;
  status: FindingLifecycle;
  reviewStatus: ReviewStatus;
}

export interface LanguageDetection {
  languages: string[];
  frameworks: string[];
  manifests: string[];
}

export interface CodeMetrics {
  files: number;
  linesOfCode: number;
  functions: number;
  cyclomaticComplexity: number;
  duplicationPercent: number | null;
  coveragePercent: number | null;
  coverageSource: string | null;
}

export interface ScannerRun {
  name: string;
  version: string | null;
  status: ScannerRunStatus;
  findings: number;
  durationMs: number;
  message?: string;
}

export interface QualityGatePolicy {
  configured: boolean;
  maxCritical: number | null;
  maxHigh: number | null;
  maxNewBugs: number | null;
  maxCodeSmells: number | null;
  maxDuplicationPercent: number | null;
  minCoveragePercent: number | null;
  maxSecurityFindings: number | null;
  failGithubCheck: boolean;
  blockDeployment: boolean;
  branchPolicies: Record<string, Partial<QualityGatePolicy>>;
  pullRequestPolicy: Partial<QualityGatePolicy> | null;
}

export interface QualityGateResult {
  status: QualityGateStatus;
  failures: string[];
  warnings: string[];
  failGithubCheck: boolean;
  blockDeployment: boolean;
}

export interface ScanComparison {
  previousScanId: string | null;
  newVulnerabilities: string[];
  fixedVulnerabilities: string[];
  existingVulnerabilities: string[];
  newCodeSmells: string[];
  fixedCodeSmells: string[];
  newSecrets: string[];
  duplicationDelta: number | null;
  complexityDelta: number | null;
  qualityGateChanged: boolean;
}

export interface RepositoryRecord {
  id: string;
  githubId: number | null;
  name: string;
  fullName: string;
  url: string;
  cloneUrl: string;
  private: boolean;
  defaultBranch: string;
  branches: string[];
  monitoredBranches: string[];
  autoScan: boolean;
  pullRequestScan: boolean;
  scheduledScan: boolean;
  scheduleCron: string | null;
  connectedAt: string;
  lastScanId: string | null;
  source: 'github-oauth' | 'public-url';
}

export interface RepoScanRecord {
  id: string;
  repositoryId: string;
  repositoryName: string;
  repositoryUrl: string;
  branch: string;
  commitSha: string;
  commitAuthor: string;
  commitMessage: string;
  pullRequestNumber: number | null;
  trigger: 'manual' | 'push' | 'pull_request' | 'schedule';
  status: RepoScanStatus;
  startedAt: string | null;
  completedAt: string | null;
  scannerVersions: Record<string, string | null>;
  scanners: ScannerRun[];
  findings: SastFinding[];
  metrics: CodeMetrics | null;
  languages: LanguageDetection | null;
  qualityScore: number | null;
  securityScore: number | null;
  optimizationScore?: number | null;
  reliabilityRating: Rating | null;
  maintainabilityRating: Rating | null;
  optimizationRating?: Rating | null;
  standards?: {
    generatedAt: string;
    disclaimer: string;
    frameworks: Array<{
      id: string;
      name: string;
      version: string;
      domain: string;
      url: string;
      summary: string;
      findings: number;
      controls: string[];
      status: 'findings' | 'no-mapped-findings';
    }>;
  } | null;
  qualityGate: QualityGateResult | null;
  comparison: ScanComparison | null;
  files: Record<string, string>;
  error?: string;
  progress: { stage: string; message: string; percent?: number };
}

export interface GithubConnectionPublic {
  connected: boolean;
  login: string | null;
  scopes: string[];
  oauthConfigured: boolean;
  oauthClientId?: string | null;
  oauthSource?: 'environment' | 'saved' | null;
}
