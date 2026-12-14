import type { IdentityLane, KycStrength, ProtectedRouteRule } from './types.js';

export const KYC_STRENGTH_RANK: Record<KycStrength, number> = {
  lite: 1,
  standard: 2,
  strong: 3,
};

export function isLiteIdentityLane(lane?: string | null): boolean {
  return lane === 'lite_sms' || lane === 'lite_bank';
}

export function isInteractiveIdentityLane(lane?: string | null): lane is IdentityLane {
  return (
    lane === 'default_id_sms' ||
    lane === 'default_id_bank' ||
    lane === 'lite_sms' ||
    lane === 'lite_bank' ||
    lane === 'strong_id_sms_bank'
  );
}

export function normalizeKycStrength(
  raw?: string | null,
  fallback: KycStrength = 'standard',
): KycStrength {
  if (raw === 'lite' || raw === 'standard' || raw === 'strong') {
    return raw;
  }
  return fallback;
}

export function inferClaimKycStrength(
  kycStrength?: KycStrength | null,
  kycLane?: IdentityLane | null,
): KycStrength {
  if (kycStrength === 'lite' || kycStrength === 'standard' || kycStrength === 'strong') {
    return kycStrength;
  }
  if (kycLane === 'strong_id_sms_bank') {
    return 'strong';
  }
  if (isLiteIdentityLane(kycLane)) {
    return 'lite';
  }
  return 'standard';
}

export function satisfiesIdentityStrength(
  actual: KycStrength | null | undefined,
  required: KycStrength | null | undefined,
): boolean {
  const req = normalizeKycStrength(required, 'standard');
  if (!actual || !(actual in KYC_STRENGTH_RANK)) {
    return false;
  }
  return KYC_STRENGTH_RANK[actual] >= KYC_STRENGTH_RANK[req];
}

/**
 * Normalizes a Host header or URL hostname (lowercased, trailing dot stripped, default ports stripped).
 */
export function normalizeHostname(raw: string): string {
  const trimmed = raw.trim().toLowerCase().replace(/\.+$/, '');
  if (!trimmed) return '';
  return trimmed.replace(/:(80|443)$/, '');
}

/**
 * Safely canonicalizes a URL pathname before route matching to defeat path-traversal,
 * double-slash, backslash, trailing-slash, and percent-encoding bypass tricks
 * (e.g. `/%61dmin`, `/public/../admin`, `/admin//users/`).
 */
export function canonicalizePathname(rawPathname: string): string {
  let decoded = rawPathname || '/';
  for (let i = 0; i < 2; i++) {
    if (!decoded.includes('%')) break;
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch {
      decoded = decoded.replace(/%([0-9a-fA-F]{2})/g, (_m, hex: string) =>
        String.fromCharCode(parseInt(hex, 16)),
      );
      break;
    }
  }

  const parts = decoded.replace(/\\/g, '/').split('/');
  const stack: string[] = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      stack.pop();
    } else {
      stack.push(part);
    }
  }

  return '/' + stack.join('/');
}

/**
 * Validates that a callback `next` relative destination stays strictly on the same origin.
 * Prevents open redirects via `//evil.com`, `/\evil.com`, or control characters.
 */
export function sanitizeRelativeNextPath(rawNext: string | null | undefined): string {
  if (!rawNext || typeof rawNext !== 'string') return '/';
  const trimmed = rawNext.trim();
  if (
    !trimmed.startsWith('/') ||
    trimmed.startsWith('//') ||
    trimmed.startsWith('/\\') ||
    /[\u0000-\u001f\u007f]/.test(trimmed) ||
    trimmed.length > 2048
  ) {
    return '/';
  }
  return trimmed;
}

function globToRegExp(pattern: string): RegExp {
  const regexStr =
    '^' +
    pattern
      .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
      .replace(/\*\*/g, '.*')
      .replace(/\*/g, '[^/]*') +
    '$';
  return new RegExp(regexStr);
}

export interface CompiledPathMatcher {
  isEmpty: boolean;
  matches(canonicalPath: string): boolean;
}

export function compilePathMatcher(patterns: readonly string[]): CompiledPathMatcher {
  const exact = new Set<string>();
  const prefixes: Array<{ base: string; prefix: string }> = [];
  const regexes: RegExp[] = [];

  for (const rawPattern of patterns) {
    const trimmed = rawPattern.trim();
    if (!trimmed) continue;
    const normalized = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;

    if (normalized === '/*' || normalized === '/**') {
      prefixes.push({ base: '/', prefix: '/' });
      continue;
    }

    if (normalized.endsWith('/*') && !normalized.slice(0, -2).includes('*')) {
      const base = canonicalizePathname(normalized.slice(0, -2));
      const prefix = base === '/' ? '/' : `${base}/`;
      prefixes.push({ base, prefix });
      continue;
    }

    if (normalized.includes('*')) {
      regexes.push(globToRegExp(normalized));
      continue;
    }

    exact.add(canonicalizePathname(normalized));
  }

  const isEmpty = exact.size === 0 && prefixes.length === 0 && regexes.length === 0;

  return {
    isEmpty,
    matches(canonicalPath: string): boolean {
      if (isEmpty) return false;
      if (exact.has(canonicalPath)) return true;
      for (let i = 0; i < prefixes.length; i++) {
        const entry = prefixes[i]!;
        if (
          entry.prefix === '/' ||
          canonicalPath === entry.base ||
          canonicalPath.startsWith(entry.prefix)
        ) {
          return true;
        }
      }
      for (let i = 0; i < regexes.length; i++) {
        if (regexes[i]!.test(canonicalPath)) return true;
      }
      return false;
    },
  };
}

export function matchesBypassPath(pathname: string, bypassPaths: readonly string[]): boolean {
  if (!bypassPaths || bypassPaths.length === 0) return false;
  return compilePathMatcher(bypassPaths).matches(canonicalizePathname(pathname));
}

interface IndexedRouteRule {
  index: number;
  rule: ProtectedRouteRule;
  methods: Set<string> | null;
}

interface PrefixRouteRule extends IndexedRouteRule {
  base: string;
  prefix: string;
}

interface RegexRouteRule extends IndexedRouteRule {
  regex: RegExp;
}

export interface CompiledRouteMatcher {
  isEmpty: boolean;
  match(canonicalPath: string, method: string): ProtectedRouteRule | null;
}

export function compileRouteMatcher(rules: readonly ProtectedRouteRule[]): CompiledRouteMatcher {
  const exact = new Map<string, IndexedRouteRule[]>();
  const prefixes: PrefixRouteRule[] = [];
  const regexes: RegexRouteRule[] = [];

  for (let index = 0; index < rules.length; index++) {
    const rule = rules[index]!;
    const raw = rule.pattern.trim();
    if (!raw) continue;
    const normalized = raw.startsWith('/') ? raw : `/${raw}`;
    const methods =
      rule.methods && rule.methods.length > 0
        ? new Set(rule.methods.map((m) => m.toUpperCase()))
        : null;

    if (normalized === '/*' || normalized === '/**') {
      prefixes.push({ index, rule, methods, base: '/', prefix: '/' });
      continue;
    }

    if (normalized.endsWith('/*') && !normalized.slice(0, -2).includes('*')) {
      const base = canonicalizePathname(normalized.slice(0, -2));
      const prefix = base === '/' ? '/' : `${base}/`;
      prefixes.push({ index, rule, methods, base, prefix });
      continue;
    }

    if (normalized.includes('*')) {
      regexes.push({ index, rule, methods, regex: globToRegExp(normalized) });
      continue;
    }

    const canon = canonicalizePathname(normalized);
    const bucket = exact.get(canon);
    const item: IndexedRouteRule = { index, rule, methods };
    if (bucket) {
      bucket.push(item);
    } else {
      exact.set(canon, [item]);
    }
  }

  const isEmpty = exact.size === 0 && prefixes.length === 0 && regexes.length === 0;

  return {
    isEmpty,
    match(canonicalPath: string, method: string): ProtectedRouteRule | null {
      if (isEmpty) return null;
      const upperMethod = method.toUpperCase();
      let best: IndexedRouteRule | null = null;

      const exactMatches = exact.get(canonicalPath);
      if (exactMatches) {
        for (let i = 0; i < exactMatches.length; i++) {
          const cand = exactMatches[i]!;
          if (cand.methods && !cand.methods.has(upperMethod)) continue;
          best = cand;
          break;
        }
      }

      for (let i = 0; i < prefixes.length; i++) {
        const cand = prefixes[i]!;
        if (best && cand.index >= best.index) break;
        if (cand.methods && !cand.methods.has(upperMethod)) continue;
        if (
          cand.prefix === '/' ||
          canonicalPath === cand.base ||
          canonicalPath.startsWith(cand.prefix)
        ) {
          best = cand;
          break;
        }
      }

      for (let i = 0; i < regexes.length; i++) {
        const cand = regexes[i]!;
        if (best && cand.index >= best.index) break;
        if (cand.methods && !cand.methods.has(upperMethod)) continue;
        if (cand.regex.test(canonicalPath)) {
          best = cand;
          break;
        }
      }

      return best ? best.rule : null;
    },
  };
}

function parseIpv4(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    num = (num << 8) | octet;
  }
  return num >>> 0;
}

/**
 * Checks whether a client IP matches an allowlist entry (exact IPv4/IPv6 or IPv4 CIDR block).
 */
export function isIpInAllowlist(
  clientIp: string | null | undefined,
  allowlist: readonly string[],
): boolean {
  if (!clientIp || !allowlist || allowlist.length === 0) return false;
  const normalizedIp = clientIp.trim().toLowerCase();

  for (const rawEntry of allowlist) {
    const entry = rawEntry.trim().toLowerCase();
    if (!entry) continue;

    if (!entry.includes('/')) {
      if (normalizedIp === entry) return true;
      continue;
    }

    const [network, prefixStr] = entry.split('/');
    if (!network || !prefixStr) continue;
    const prefix = Number(prefixStr);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) continue;

    const ipInt = parseIpv4(normalizedIp);
    const netInt = parseIpv4(network);
    if (ipInt === null || netInt === null) continue;

    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    if ((ipInt & mask) === (netInt & mask)) {
      return true;
    }
  }

  return false;
}
