import type { FindingKind, SastFinding } from '../models/types';
import { CWE_TOP25_2026, OWASP_2025_TITLES, STANDARDS_CATALOG, type StandardControl } from './catalog';

const CWE_TO_OWASP_2025: Record<string, string> = {
  'CWE-22': 'A01:2025',
  'CWE-284': 'A01:2025',
  'CWE-285': 'A01:2025',
  'CWE-639': 'A01:2025',
  'CWE-862': 'A01:2025',
  'CWE-863': 'A01:2025',
  'CWE-918': 'A01:2025',
  'CWE-16': 'A02:2025',
  'CWE-489': 'A02:2025',
  'CWE-611': 'A02:2025',
  'CWE-614': 'A02:2025',
  'CWE-693': 'A02:2025',
  'CWE-942': 'A02:2025',
  'CWE-1104': 'A03:2025',
  'CWE-937': 'A03:2025',
  'CWE-1035': 'A03:2025',
  'CWE-295': 'A04:2025',
  'CWE-319': 'A04:2025',
  'CWE-321': 'A04:2025',
  'CWE-326': 'A04:2025',
  'CWE-327': 'A04:2025',
  'CWE-328': 'A04:2025',
  'CWE-330': 'A04:2025',
  'CWE-77': 'A05:2025',
  'CWE-78': 'A05:2025',
  'CWE-79': 'A05:2025',
  'CWE-89': 'A05:2025',
  'CWE-90': 'A05:2025',
  'CWE-91': 'A05:2025',
  'CWE-94': 'A05:2025',
  'CWE-95': 'A05:2025',
  'CWE-98': 'A05:2025',
  'CWE-601': 'A01:2025',
  'CWE-73': 'A01:2025',
  'CWE-20': 'A06:2025',
  'CWE-209': 'A10:2025',
  'CWE-287': 'A07:2025',
  'CWE-306': 'A07:2025',
  'CWE-307': 'A07:2025',
  'CWE-384': 'A07:2025',
  'CWE-798': 'A07:2025',
  'CWE-347': 'A08:2025',
  'CWE-494': 'A08:2025',
  'CWE-502': 'A08:2025',
  'CWE-829': 'A08:2025',
  'CWE-117': 'A09:2025',
  'CWE-223': 'A09:2025',
  'CWE-532': 'A09:2025',
  'CWE-778': 'A09:2025',
  'CWE-248': 'A10:2025',
  'CWE-390': 'A10:2025',
  'CWE-391': 'A10:2025',
  'CWE-396': 'A10:2025',
  'CWE-397': 'A10:2025',
  'CWE-755': 'A10:2025',
  'CWE-200': 'A01:2025',
  'CWE-434': 'A01:2025',
};

const CWE_TO_OWASP_2021: Record<string, string> = {
  'CWE-22': 'A01:2021',
  'CWE-284': 'A01:2021',
  'CWE-639': 'A01:2021',
  'CWE-862': 'A01:2021',
  'CWE-863': 'A01:2021',
  'CWE-295': 'A02:2021',
  'CWE-319': 'A02:2021',
  'CWE-321': 'A02:2021',
  'CWE-326': 'A02:2021',
  'CWE-327': 'A02:2021',
  'CWE-328': 'A02:2021',
  'CWE-330': 'A02:2021',
  'CWE-77': 'A03:2021',
  'CWE-78': 'A03:2021',
  'CWE-79': 'A03:2021',
  'CWE-89': 'A03:2021',
  'CWE-90': 'A03:2021',
  'CWE-94': 'A03:2021',
  'CWE-95': 'A03:2021',
  'CWE-98': 'A03:2021',
  'CWE-20': 'A04:2021',
  'CWE-16': 'A05:2021',
  'CWE-611': 'A05:2021',
  'CWE-942': 'A05:2021',
  'CWE-1104': 'A06:2021',
  'CWE-937': 'A06:2021',
  'CWE-287': 'A07:2021',
  'CWE-306': 'A07:2021',
  'CWE-798': 'A07:2021',
  'CWE-347': 'A08:2021',
  'CWE-502': 'A08:2021',
  'CWE-778': 'A09:2021',
  'CWE-117': 'A09:2021',
  'CWE-918': 'A10:2021',
};

const CWE_TO_ASVS: Record<string, string[]> = {
  'CWE-79': ['V1', 'V3'],
  'CWE-89': ['V1'],
  'CWE-78': ['V1'],
  'CWE-90': ['V1'],
  'CWE-94': ['V1'],
  'CWE-95': ['V1'],
  'CWE-502': ['V1'],
  'CWE-611': ['V1'],
  'CWE-20': ['V2'],
  'CWE-918': ['V4'],
  'CWE-22': ['V5'],
  'CWE-434': ['V5'],
  'CWE-98': ['V5'],
  'CWE-287': ['V6'],
  'CWE-306': ['V6'],
  'CWE-384': ['V7'],
  'CWE-613': ['V7'],
  'CWE-614': ['V3'],
  'CWE-1004': ['V3'],
  'CWE-942': ['V3'],
  'CWE-284': ['V8'],
  'CWE-862': ['V8'],
  'CWE-863': ['V8'],
  'CWE-639': ['V8'],
  'CWE-269': ['V8'],
  'CWE-347': ['V9'],
  'CWE-327': ['V11'],
  'CWE-328': ['V11'],
  'CWE-326': ['V11'],
  'CWE-330': ['V11'],
  'CWE-321': ['V11'],
  'CWE-295': ['V12'],
  'CWE-319': ['V12'],
  'CWE-16': ['V13'],
  'CWE-489': ['V13'],
  'CWE-798': ['V13'],
  'CWE-200': ['V14'],
  'CWE-532': ['V14'],
  'CWE-1104': ['V15'],
  'CWE-1321': ['V15'],
  'CWE-915': ['V15'],
  'CWE-117': ['V16'],
  'CWE-209': ['V16'],
  'CWE-778': ['V16'],
  'CWE-390': ['V16'],
};

const CWE_TO_LLM: Record<string, string> = {
  'CWE-1427': 'LLM01:2026',
  'CWE-200': 'LLM02:2026',
  'CWE-77': 'LLM03:2026',
  'CWE-1104': 'LLM04:2026',
  'CWE-400': 'LLM06:2026',
  'CWE-79': 'LLM10:2026',
  'CWE-94': 'LLM10:2026',
};

const CWE_TO_API: Record<string, string> = {
  'CWE-639': 'API1:2023',
  'CWE-284': 'API1:2023',
  'CWE-862': 'API5:2023',
  'CWE-863': 'API5:2023',
  'CWE-306': 'API2:2023',
  'CWE-287': 'API2:2023',
  'CWE-770': 'API4:2023',
  'CWE-918': 'API7:2023',
  'CWE-16': 'API8:2023',
  'CWE-1104': 'API10:2023',
  'CWE-502': 'API8:2023',
};

const KIND_QUALITY: Record<FindingKind, string> = {
  vulnerability: 'Security',
  hotspot: 'Security',
  secret: 'Security',
  dependency: 'Security',
  bug: 'Reliability',
  code_smell: 'Maintainability',
  optimization: 'Performance efficiency',
};

export interface StandardsCoverage {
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
}

export function mapFindingStandards(finding: Pick<SastFinding, 'cwe' | 'owasp' | 'kind' | 'ruleId'>): {
  owasp: string[];
  standards: StandardControl[];
} {
  const cwes = normalizeCwes(finding.cwe);
  const owasp = new Set(finding.owasp || []);
  const standards: StandardControl[] = [];

  for (const cwe of cwes) {
    standards.push({ framework: 'cwe', control: cwe, title: cwe });
    if (CWE_TOP25_2026.has(cwe)) {
      standards.push({ framework: 'cwe-top25-2026', control: cwe, title: `${cwe} is in the 2026 CWE Top 25` });
    }
    const owasp2025 = CWE_TO_OWASP_2025[cwe];
    if (owasp2025) {
      owasp.add(owasp2025);
      standards.push({
        framework: 'owasp-top10-2025',
        control: owasp2025,
        title: OWASP_2025_TITLES[owasp2025] || owasp2025,
      });
    }
    const owasp2021 = CWE_TO_OWASP_2021[cwe];
    if (owasp2021) {
      owasp.add(owasp2021);
      standards.push({ framework: 'owasp-top10-2021', control: owasp2021, title: owasp2021 });
    }
    for (const chapter of CWE_TO_ASVS[cwe] || []) {
      standards.push({ framework: 'owasp-asvs-5', control: chapter, title: `ASVS ${chapter}` });
    }
    if (CWE_TO_API[cwe]) {
      standards.push({ framework: 'owasp-api-2023', control: CWE_TO_API[cwe], title: CWE_TO_API[cwe] });
    }
    if (CWE_TO_LLM[cwe] && (finding.ruleId.startsWith('sast.llm.') || cwe === 'CWE-1427')) {
      standards.push({ framework: 'owasp-llm-2026', control: CWE_TO_LLM[cwe], title: CWE_TO_LLM[cwe] });
    }
    standards.push(...governanceControls(cwe, finding.kind));
  }

  for (const item of finding.owasp || []) {
    if (item.includes('2025')) {
      standards.push({
        framework: 'owasp-top10-2025',
        control: item,
        title: OWASP_2025_TITLES[item] || item,
      });
    } else if (item.includes('2021')) {
      standards.push({ framework: 'owasp-top10-2021', control: item, title: item });
    }
  }

  const quality = KIND_QUALITY[finding.kind] || 'Maintainability';
  standards.push({ framework: 'iso-25010', control: quality, title: `ISO/IEC 25010 ${quality}` });
  standards.push({ framework: 'iso-5055', control: quality, title: `ISO/IEC 5055 ${quality}` });
  standards.push({ framework: 'cisq', control: quality, title: `CISQ ${quality}` });

  return { owasp: [...owasp], standards: uniqueControls(standards) };
}

export function enrichFinding(finding: SastFinding): SastFinding {
  const mapped = mapFindingStandards(finding);
  return {
    ...finding,
    owasp: mapped.owasp,
    standards: mapped.standards,
  };
}

export function enrichFindings(findings: SastFinding[]): SastFinding[] {
  return findings.map(enrichFinding);
}

export function buildStandardsCoverage(findings: SastFinding[]): StandardsCoverage {
  const active = findings.filter((f) => f.reviewStatus !== 'false-positive' && f.status !== 'false-positive');
  return {
    generatedAt: new Date().toISOString(),
    disclaimer:
      'SecureAssess maps static-analysis findings to these standards. A framework with no mapped findings is not a certification or proof of compliance.',
    frameworks: STANDARDS_CATALOG.map((framework) => {
      const hits = active.filter((f) => (f.standards || []).some((s) => s.framework === framework.id));
      const controls = [...new Set(hits.flatMap((f) => (f.standards || []).filter((s) => s.framework === framework.id).map((s) => s.control)))];
      return {
        ...framework,
        findings: hits.length,
        controls,
        status: hits.length ? 'findings' : 'no-mapped-findings',
      };
    }),
  };
}

function governanceControls(cwe: string, kind: FindingKind): StandardControl[] {
  const controls: StandardControl[] = [];
  if (kind === 'secret' || cwe === 'CWE-798' || cwe === 'CWE-321') {
    controls.push(
      { framework: 'nist-ssdf', control: 'PW.4', title: 'Reuse existing well-secured software and protect secrets' },
      { framework: 'nist-800-53', control: 'IA-5', title: 'Authenticator management' },
      { framework: 'iso-27001', control: 'A.8.24', title: 'Use of cryptography' },
      { framework: 'pci-dss', control: '8.3', title: 'Strong authentication and secret protection' },
      { framework: 'cert-secure-coding', control: 'MSC03', title: 'Do not hardcode sensitive information' },
    );
  }
  if (['CWE-79', 'CWE-89', 'CWE-78', 'CWE-94', 'CWE-95', 'CWE-77'].includes(cwe)) {
    controls.push(
      { framework: 'nist-ssdf', control: 'PW.5', title: 'Create source code by adhering to secure coding practices' },
      { framework: 'nist-800-53', control: 'SI-10', title: 'Information input validation' },
      { framework: 'pci-dss', control: '6.2.4', title: 'Prevent common software attacks' },
      { framework: 'cert-secure-coding', control: 'IDS00', title: 'Sanitize untrusted input' },
      { framework: 'iso-27001', control: 'A.8.28', title: 'Secure coding' },
    );
  }
  if (kind === 'dependency' || cwe === 'CWE-1104' || cwe === 'CWE-937') {
    controls.push(
      { framework: 'nist-ssdf', control: 'PW.4', title: 'Reuse existing well-secured software' },
      { framework: 'pci-dss', control: '6.3.3', title: 'Protect system components from known vulnerabilities' },
      { framework: 'iso-27001', control: 'A.8.8', title: 'Management of technical vulnerabilities' },
    );
  }
  if (['CWE-327', 'CWE-328', 'CWE-326', 'CWE-295', 'CWE-319'].includes(cwe)) {
    controls.push(
      { framework: 'nist-800-53', control: 'SC-13', title: 'Cryptographic protection' },
      { framework: 'pci-dss', control: '4.2', title: 'Strong cryptography in transit' },
      { framework: 'iso-27001', control: 'A.8.24', title: 'Use of cryptography' },
    );
  }
  if (!controls.length && (kind === 'vulnerability' || kind === 'hotspot')) {
    controls.push(
      { framework: 'nist-ssdf', control: 'PW.7', title: 'Review code to identify vulnerabilities' },
      { framework: 'iso-27001', control: 'A.8.28', title: 'Secure coding' },
      { framework: 'cert-secure-coding', control: 'MSC', title: 'Secure coding review' },
    );
  }
  if (kind === 'vulnerability' || kind === 'hotspot' || kind === 'secret' || kind === 'dependency') {
    controls.push(
      { framework: 'nist-csf-2', control: 'PR.PS', title: 'Platform security' },
      { framework: 'cis-controls', control: '16', title: 'Application software security' },
      { framework: 'iso-27002', control: '8.28', title: 'Secure coding' },
      { framework: 'iso-27034', control: 'ASC', title: 'Application security control' },
    );
  }
  return controls;
}

function normalizeCwes(values: string[] | undefined): string[] {
  return [...new Set((values || []).map((value) => {
    const match = String(value).toUpperCase().match(/CWE-\d+/);
    return match ? match[0] : String(value);
  }).filter(Boolean))];
}

function uniqueControls(controls: StandardControl[]): StandardControl[] {
  const seen = new Set<string>();
  return controls.filter((item) => {
    const key = `${item.framework}|${item.control}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
