import type { PinFencePolicy, PolicyProfileName, Severity } from "./types.ts";

export const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function severityMeetsThreshold(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}

export const POLICY_PROFILES: Record<PolicyProfileName, PinFencePolicy> = {
  "solo-dev": {
    schemaVersion: "1.0.0",
    profile: "solo-dev",
    projectTag: "local-workspace",
    clientTag: "personal",
    failOnSeverity: "high",
    allowedServers: [],
    blockedServers: [],
    allowedDomains: [
      "github.com",
      "docs.github.com",
      "modelcontextprotocol.io",
      "npmjs.com",
      "pypi.org",
    ],
    checks: {
      blockUnicodeTagBlock: true,
      blockBidiOverrides: true,
      blockZeroWidth: true,
      blockTagInjection: true,
      blockCredentialPaths: true,
      blockExfilParams: true,
      blockExternalUrls: false,
      blockCrossToolShadowing: true,
      blockUnpinnedCommands: true,
      flagDestructiveAnnotations: false,
    },
    requireLockfile: false,
  },
  "agency-client": {
    schemaVersion: "1.0.0",
    profile: "agency-client",
    projectTag: "client-engagement",
    clientTag: "acme-corp",
    failOnSeverity: "high",
    allowedServers: [],
    blockedServers: [],
    allowedDomains: [
      "github.com",
      "modelcontextprotocol.io",
    ],
    checks: {
      blockUnicodeTagBlock: true,
      blockBidiOverrides: true,
      blockZeroWidth: true,
      blockTagInjection: true,
      blockCredentialPaths: true,
      blockExfilParams: true,
      blockExternalUrls: true,
      blockCrossToolShadowing: true,
      blockUnpinnedCommands: true,
      flagDestructiveAnnotations: true,
    },
    requireLockfile: true,
  },
  "regulated-secops": {
    schemaVersion: "1.0.0",
    profile: "regulated-secops",
    projectTag: "regulated-app",
    clientTag: "secops-eu-us",
    failOnSeverity: "medium",
    allowedServers: [],
    blockedServers: [],
    allowedDomains: [],
    checks: {
      blockUnicodeTagBlock: true,
      blockBidiOverrides: true,
      blockZeroWidth: true,
      blockTagInjection: true,
      blockCredentialPaths: true,
      blockExfilParams: true,
      blockExternalUrls: true,
      blockCrossToolShadowing: true,
      blockUnpinnedCommands: true,
      flagDestructiveAnnotations: true,
    },
    requireLockfile: true,
  },
  "ci-strict-gate": {
    schemaVersion: "1.0.0",
    profile: "ci-strict-gate",
    projectTag: "ci-pr-gate",
    clientTag: "org-secops",
    failOnSeverity: "low",
    allowedServers: [],
    blockedServers: [],
    allowedDomains: [],
    checks: {
      blockUnicodeTagBlock: true,
      blockBidiOverrides: true,
      blockZeroWidth: true,
      blockTagInjection: true,
      blockCredentialPaths: true,
      blockExfilParams: true,
      blockExternalUrls: true,
      blockCrossToolShadowing: true,
      blockUnpinnedCommands: true,
      flagDestructiveAnnotations: true,
    },
    requireLockfile: true,
  },
};

export function isPolicyProfileName(value: string): value is PolicyProfileName {
  return Object.prototype.hasOwnProperty.call(POLICY_PROFILES, value);
}

export function getPresetPolicy(name: string = "solo-dev"): PinFencePolicy {
  const key: PolicyProfileName = isPolicyProfileName(name) ? name : "solo-dev";
  const base = POLICY_PROFILES[key];
  return {
    ...base,
    allowedServers: [...base.allowedServers],
    blockedServers: [...base.blockedServers],
    allowedDomains: [...base.allowedDomains],
    checks: { ...base.checks },
  };
}

export function mergePolicy(base: PinFencePolicy, override: Partial<PinFencePolicy>): PinFencePolicy {
  return {
    ...base,
    ...override,
    allowedServers: Array.isArray(override.allowedServers)
      ? [...override.allowedServers]
      : [...base.allowedServers],
    blockedServers: Array.isArray(override.blockedServers)
      ? [...override.blockedServers]
      : [...base.blockedServers],
    allowedDomains: Array.isArray(override.allowedDomains)
      ? [...override.allowedDomains]
      : [...base.allowedDomains],
    checks: {
      ...base.checks,
      ...(override.checks ?? {}),
    },
  };
}
