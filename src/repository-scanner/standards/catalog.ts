export type StandardDomain = 'security' | 'quality' | 'optimization' | 'governance';

export interface StandardFramework {
  id: string;
  name: string;
  version: string;
  domain: StandardDomain;
  url: string;
  summary: string;
}

export interface StandardControl {
  framework: string;
  control: string;
  title: string;
}

export const STANDARDS_CATALOG: StandardFramework[] = [
  {
    id: 'owasp-top10-2025',
    name: 'OWASP Top 10',
    version: '2025',
    domain: 'security',
    url: 'https://owasp.org/Top10/2025/',
    summary: 'Current OWASP ranking of the most critical web application risks.',
  },
  {
    id: 'owasp-top10-2021',
    name: 'OWASP Top 10',
    version: '2021',
    domain: 'security',
    url: 'https://owasp.org/Top10/',
    summary: 'Previous OWASP Top 10 retained for teams still reporting against 2021.',
  },
  {
    id: 'owasp-api-2023',
    name: 'OWASP API Security Top 10',
    version: '2023',
    domain: 'security',
    url: 'https://owasp.org/API-Security/',
    summary: 'API-specific risks such as broken object authorization and unsafe consumption.',
  },
  {
    id: 'owasp-asvs-5',
    name: 'OWASP ASVS',
    version: '5.0.0',
    domain: 'security',
    url: 'https://asvs.owasp.org/',
    summary: 'Application Security Verification Standard used to verify secure design and implementation.',
  },
  {
    id: 'cwe-top25-2026',
    name: 'CWE Top 25',
    version: '2026',
    domain: 'security',
    url: 'https://cwe.mitre.org/top25/',
    summary: 'MITRE ranking of the most dangerous software weaknesses.',
  },
  {
    id: 'cwe',
    name: 'CWE',
    version: '4.x',
    domain: 'security',
    url: 'https://cwe.mitre.org/',
    summary: 'Common Weakness Enumeration identifiers attached to each finding.',
  },
  {
    id: 'nist-ssdf',
    name: 'NIST SSDF',
    version: 'SP 800-218',
    domain: 'governance',
    url: 'https://csrc.nist.gov/Projects/ssdf',
    summary: 'Secure Software Development Framework practices for producing and reviewing secure software.',
  },
  {
    id: 'nist-800-53',
    name: 'NIST SP 800-53',
    version: 'Rev. 5',
    domain: 'governance',
    url: 'https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final',
    summary: 'Security and privacy control catalog used by many regulated programs.',
  },
  {
    id: 'iso-27001',
    name: 'ISO/IEC 27001',
    version: '2022',
    domain: 'governance',
    url: 'https://www.iso.org/standard/27001',
    summary: 'Information security management controls relevant to secure development and secrets handling.',
  },
  {
    id: 'pci-dss',
    name: 'PCI DSS',
    version: '4.0.1',
    domain: 'governance',
    url: 'https://www.pcisecuritystandards.org/',
    summary: 'Payment-card controls for protecting secrets, cryptography, and application security.',
  },
  {
    id: 'cert-secure-coding',
    name: 'SEI CERT Secure Coding',
    version: 'current',
    domain: 'security',
    url: 'https://wiki.sei.cmu.edu/confluence/display/seccode',
    summary: 'Language-oriented secure coding rules for injection, errors, and unsafe APIs.',
  },
  {
    id: 'owasp-llm-2026',
    name: 'OWASP Top 10 for LLM Applications',
    version: '2026',
    domain: 'security',
    url: 'https://genai.owasp.org/llm-top-10/',
    summary: 'Current OWASP ranking of generative-AI risks such as prompt injection and improper output handling.',
  },
  {
    id: 'nist-csf-2',
    name: 'NIST Cybersecurity Framework',
    version: '2.0',
    domain: 'governance',
    url: 'https://www.nist.gov/cyberframework',
    summary: 'Govern, Identify, Protect, Detect, Respond, and Recover outcomes used by security programs.',
  },
  {
    id: 'cis-controls',
    name: 'CIS Critical Security Controls',
    version: '8.1',
    domain: 'governance',
    url: 'https://www.cisecurity.org/controls',
    summary: 'Prioritized safeguards for secure software, access control, and vulnerability management.',
  },
  {
    id: 'iso-27002',
    name: 'ISO/IEC 27002',
    version: '2022',
    domain: 'governance',
    url: 'https://www.iso.org/standard/75652.html',
    summary: 'Information security control guidance aligned with ISO/IEC 27001:2022.',
  },
  {
    id: 'iso-27034',
    name: 'ISO/IEC 27034',
    version: 'confirmed 2022',
    domain: 'security',
    url: 'https://www.iso.org/standard/44378.html',
    summary: 'Application security lifecycle standard for integrating security into software processes.',
  },
  {
    id: 'iso-25010',
    name: 'ISO/IEC 25010',
    version: '2023',
    domain: 'quality',
    url: 'https://www.iso.org/standard/78176.html',
    summary: 'Product quality model covering security, reliability, maintainability, performance, and safety.',
  },
  {
    id: 'iso-5055',
    name: 'ISO/IEC 5055',
    version: '2021',
    domain: 'quality',
    url: 'https://www.iso.org/standard/80623.html',
    summary: 'Automated source-code quality measures for security, reliability, performance, and maintainability.',
  },
  {
    id: 'cisq',
    name: 'CISQ Quality Measures',
    version: 'current',
    domain: 'quality',
    url: 'https://www.it-cisq.org/',
    summary: 'Consortium measures that underpin automated structural quality analysis.',
  },
];

export const CWE_TOP25_2026 = new Set([
  'CWE-79',
  'CWE-78',
  'CWE-89',
  'CWE-306',
  'CWE-284',
  'CWE-94',
  'CWE-22',
  'CWE-502',
  'CWE-416',
  'CWE-862',
  'CWE-20',
  'CWE-787',
  'CWE-918',
  'CWE-287',
  'CWE-434',
  'CWE-122',
  'CWE-288',
  'CWE-269',
  'CWE-121',
  'CWE-125',
  'CWE-200',
  'CWE-863',
  'CWE-693',
  'CWE-77',
  'CWE-98',
]);

export const OWASP_2025_TITLES: Record<string, string> = {
  'A01:2025': 'Broken Access Control',
  'A02:2025': 'Security Misconfiguration',
  'A03:2025': 'Software Supply Chain Failures',
  'A04:2025': 'Cryptographic Failures',
  'A05:2025': 'Injection',
  'A06:2025': 'Insecure Design',
  'A07:2025': 'Authentication Failures',
  'A08:2025': 'Software or Data Integrity Failures',
  'A09:2025': 'Security Logging and Alerting Failures',
  'A10:2025': 'Mishandling of Exceptional Conditions',
};
