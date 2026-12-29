import type {
  GatePolicy,
  IdentityLane,
  KycStrength,
  ProtectedRouteRule,
  UnauthAction,
} from './types.js';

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
    lane === 'default_id_biometric' ||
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
 * Linear-time helper that strips all trailing occurrences of a single character
 * without regex backtracking (avoids polynomial ReDoS on adversarial input).
 */
export function stripTrailingChar(value: string, ch: string): string {
  if (!value || ch.length !== 1) return value;
  const code = ch.charCodeAt(0);
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === code) {
    end -= 1;
  }
  return end === value.length ? value : value.slice(0, end);
}

/**
 * Normalizes a Host header or URL hostname (lowercased, trailing dot stripped, default ports stripped).
 */
export function normalizeHostname(raw: string): string {
  const trimmed = stripTrailingChar(raw.trim().toLowerCase(), '.');
  if (!trimmed) return '';
  return trimmed.replace(/:(80|443)$/, '');
}

function decodePathnameRounds(rawPathname: string): string {
  let decoded = (rawPathname || '/').replace(/\0/g, '');
  for (let i = 0; i < 3; i++) {
    if (!decoded.includes('%')) break;
    try {
      const next = decodeURIComponent(decoded).replace(/\0/g, '');
      if (next === decoded) break;
      decoded = next;
    } catch {
      const next = decoded
        .replace(/%([0-9a-fA-F]{2})/g, (_m, hex: string) =>
          String.fromCharCode(parseInt(hex, 16)),
        )
        .replace(/\0/g, '');
      if (next === decoded) break;
      decoded = next;
    }
  }
  return decoded.replace(/\0/g, '');
}

/**
 * Safely canonicalizes a URL pathname before route matching to defeat path-traversal,
 * double-slash, backslash, matrix-parameter (`;`), trailing-slash, and percent-encoding bypass tricks
 * (e.g. `/%61dmin`, `/public/../admin`, `/admin;v=1/users/`, `/admin//users/`).
 */
export function canonicalizePathname(rawPathname: string): string {
  const decoded = decodePathnameRounds(rawPathname);

  const parts = decoded.replace(/\\/g, '/').split('/');
  const stack: string[] = [];
  for (const rawPart of parts) {
    // Strip Servlet/Spring/IIS matrix parameters (e.g. `/admin;jsessionid=1/users` -> `/admin/users`)
    const semiIdx = rawPart.indexOf(';');
    const part = semiIdx >= 0 ? rawPart.slice(0, semiIdx) : rawPart;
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
 * Normalizes a raw URL pathname WITHOUT stripping `;...` matrix parameters and WITHOUT collapsing
 * `..` segments: strips NULs, converts `\` to `/`, collapses repeated `//`, ensures a leading `/`,
 * and strips trailing `/` (except for `/`).
 *
 * Used alongside `canonicalizePathname` for `protect_listed` route matching to defeat
 * proxy/origin canonicalization discrepancies (e.g. `/admin/..;x/users`, `/api/users/%2e%2e/profile`).
 * NEVER pass this value to `bypass_paths`.
 */
export function normalizeUncollapsedPathname(rawPathname: string): string {
  const cleaned = (rawPathname || '/').replace(/\0/g, '').replace(/\\/g, '/');
  const collapsed = cleaned.replace(/\/{2,}/g, '/');
  const withLead = collapsed.startsWith('/') ? collapsed : `/${collapsed}`;
  if (withLead.length > 1 && withLead.endsWith('/')) {
    return withLead.slice(0, -1);
  }
  return withLead;
}

/**
 * Builds deduplicated candidate paths for `protect_listed` rule matching (canonical path plus
 * uncollapsed raw/decoded variants on suspicious syntax). NEVER use for `bypass_paths`.
 */
export function buildProtectedRouteMatchPaths(
  rawPathname: string,
  canonicalPath?: string,
): string[] {
  const canon = canonicalPath ?? canonicalizePathname(rawPathname);
  const paths: string[] = [canon];
  const pushUnique = (candidate: string) => {
    if (candidate && !paths.includes(candidate)) {
      paths.push(candidate);
    }
  };
  pushUnique(normalizeUncollapsedPathname(rawPathname));
  if (hasSuspiciousRawPathSyntax(rawPathname)) {
    const decoded = decodePathnameRounds(rawPathname);
    pushUnique(normalizeUncollapsedPathname(decoded));
    const noMatrixSegments = decoded
      .replace(/\\/g, '/')
      .split('/')
      .map((seg) => {
        const semiIdx = seg.indexOf(';');
        return semiIdx >= 0 ? seg.slice(0, semiIdx) : seg;
      })
      .filter(Boolean);
    pushUnique('/' + noMatrixSegments.join('/'));
  }
  return paths;
}

const RAW_TRAVERSAL_OR_ENCODED_SEP_RE = /\.\.|\\|%25|%2e|%2f|%5c|%3b|%00|\0|;/i;

/**
 * Returns true if the raw (pre-canonicalized) URL path contains path traversal segments,
 * backslashes, matrix parameters, or percent-encoded path/dot separators (`..`, `\`, `;`, `%2e`, `%2f`, `%5c`).
 * Used to refuse `bypass_paths` matches on ambiguous paths that reverse proxies and origins may parse differently.
 */
export function hasSuspiciousRawPathSyntax(rawPathname: string): boolean {
  return RAW_TRAVERSAL_OR_ENCODED_SEP_RE.test(rawPathname);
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

type GlobToken =
  | { kind: 'literal'; ch: string }
  | { kind: 'single_star' }
  | { kind: 'double_star' }
  | { kind: 'globstar_slash' };

function tokenizeGlobPattern(pattern: string): GlobToken[] {
  const tokens: GlobToken[] = [];
  let i = 0;
  while (i < pattern.length) {
    if (pattern[i] === '*') {
      let stars = 0;
      while (i < pattern.length && pattern[i] === '*') {
        stars += 1;
        i += 1;
      }
      if (stars >= 2) {
        if (i < pattern.length && pattern[i] === '/') {
          // `**/` matches zero or more directory segments including their trailing `/`
          tokens.push({ kind: 'globstar_slash' });
          i += 1;
        } else {
          tokens.push({ kind: 'double_star' });
        }
      } else {
        tokens.push({ kind: 'single_star' });
      }
    } else {
      tokens.push({ kind: 'literal', ch: pattern[i]! });
      i += 1;
    }
  }
  return tokens;
}

/**
 * Deterministic linear-time glob matcher (O(P * T), zero RegExp backtracking / ReDoS).
 * Supports:
 * - `*`: matches zero or more characters within a single path segment (never `/`)
 * - `**`: matches zero or more characters across path segments (including `/`)
 * - `/**\/`: matches zero or more directory segments (so `/admin/**\/settings` matches both `/admin/settings` and `/admin/a/b/settings`)
 */
export function matchGlobPattern(pattern: string, target: string): boolean {
  const tokens = tokenizeGlobPattern(pattern);
  const m = tokens.length;
  // Each token index t has main state `2*t`, and `globstar_slash` also uses sub-state `2*t + 1` (inside segment scan).
  const stateCount = 2 * m + 1;
  const acceptState = 2 * m;

  let cur = new Uint8Array(stateCount);
  let next = new Uint8Array(stateCount);
  cur[0] = 1;

  const closeEpsilon = (states: Uint8Array): void => {
    let changed = true;
    while (changed) {
      changed = false;
      for (let t = 0; t < m; t++) {
        if (!states[2 * t]) continue;
        const kind = tokens[t]!.kind;
        if (kind === 'single_star' || kind === 'double_star' || kind === 'globstar_slash') {
          if (!states[2 * (t + 1)]) {
            states[2 * (t + 1)] = 1;
            changed = true;
          }
        }
      }
    }
  };

  closeEpsilon(cur);

  for (let i = 0; i < target.length; i++) {
    const ch = target[i]!;
    next.fill(0);
    let anyActive = false;

    for (let t = 0; t < m; t++) {
      const tok = tokens[t]!;
      const mainState = 2 * t;
      const inState = mainState + 1;
      const nextMain = 2 * (t + 1);

      if (cur[mainState]) {
        if (tok.kind === 'literal') {
          if (ch === tok.ch) {
            next[nextMain] = 1;
            anyActive = true;
          }
        } else if (tok.kind === 'single_star') {
          if (ch !== '/') {
            next[mainState] = 1;
            anyActive = true;
          }
        } else if (tok.kind === 'double_star') {
          next[mainState] = 1;
          anyActive = true;
        } else if (tok.kind === 'globstar_slash') {
          next[inState] = 1;
          if (ch === '/') {
            next[nextMain] = 1;
          }
          anyActive = true;
        }
      }

      if (tok.kind === 'globstar_slash' && cur[inState]) {
        next[inState] = 1;
        if (ch === '/') {
          next[nextMain] = 1;
        }
        anyActive = true;
      }
    }

    if (!anyActive) return false;
    closeEpsilon(next);
    const tmp = cur;
    cur = next;
    next = tmp;
  }

  return cur[acceptState] === 1;
}

export interface CompiledPathMatcher {
  isEmpty: boolean;
  matches(canonicalPath: string): boolean;
}

export function compilePathMatcher(
  patterns: readonly string[],
  options?: { caseInsensitive?: boolean },
): CompiledPathMatcher {
  const caseInsensitive = options?.caseInsensitive === true;
  const fold = (s: string) => (caseInsensitive ? s.toLowerCase() : s);
  const exact = new Set<string>();
  const prefixes: Array<{ base: string; prefix: string }> = [];
  const globs: string[] = [];

  for (const rawPattern of patterns) {
    const trimmed = rawPattern.trim();
    if (!trimmed) continue;
    const normalized = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;

    if (normalized === '/*' || normalized === '/**') {
      prefixes.push({ base: '/', prefix: '/' });
      continue;
    }

    if (
      (normalized.endsWith('/*') && !normalized.slice(0, -2).includes('*')) ||
      (normalized.endsWith('/**') && !normalized.slice(0, -3).includes('*'))
    ) {
      const stripLen = normalized.endsWith('/**') ? 3 : 2;
      const base = fold(canonicalizePathname(normalized.slice(0, -stripLen)));
      const prefix = base === '/' ? '/' : `${base}/`;
      prefixes.push({ base, prefix });
      continue;
    }

    if (normalized.includes('*')) {
      globs.push(fold(normalized));
      continue;
    }

    exact.add(fold(canonicalizePathname(normalized)));
  }

  const isEmpty = exact.size === 0 && prefixes.length === 0 && globs.length === 0;

  return {
    isEmpty,
    matches(canonicalPath: string): boolean {
      if (isEmpty) return false;
      const candidate = fold(canonicalPath);
      if (exact.has(candidate)) return true;
      for (let i = 0; i < prefixes.length; i++) {
        const entry = prefixes[i]!;
        if (
          entry.prefix === '/' ||
          candidate === entry.base ||
          candidate.startsWith(entry.prefix)
        ) {
          return true;
        }
      }
      for (let i = 0; i < globs.length; i++) {
        if (matchGlobPattern(globs[i]!, candidate)) return true;
      }
      return false;
    },
  };
}

export function matchesBypassPath(pathname: string, bypassPaths: readonly string[]): boolean {
  if (!bypassPaths || bypassPaths.length === 0) return false;
  // Refuse bypass matches whenever the raw URL path contains traversal/encoded separators/matrix params
  if (hasSuspiciousRawPathSyntax(pathname)) return false;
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

interface GlobRouteRule extends IndexedRouteRule {
  pattern: string;
}

export interface CompiledRouteMatcher {
  isEmpty: boolean;
  match(canonicalPath: string, method: string): ProtectedRouteRule | null;
  matchAll(candidatePath: string, method: string): ProtectedRouteRule[];
}

const UNAUTH_ACTION_RANK: Record<UnauthAction, number> = {
  auto: 0,
  redirect: 1,
  json_401: 2,
  block_403: 3,
};

/**
 * Unsatisfiable sentinel digest set by `mergeProtectedRouteRules` when overlapping matched
 * protected routes require distinct non-null `email_policy_hash` policies (MED-18 fail-closed).
 */
export const CONFLICTING_EMAIL_POLICY_HASH_SENTINEL = '__pass23_conflicting_email_policy__';

/**
 * Merges multiple matched `ProtectedRouteRule` entries using strictest-wins semantics
 * so an overlapping weaker rule can never downgrade a stricter matched rule.
 */
export function mergeProtectedRouteRules(
  rules: readonly ProtectedRouteRule[],
  policyDefaults: {
    gate_policy?: GatePolicy;
    min_identity_strength?: KycStrength;
    require_hardware_key?: boolean;
    biometric_only?: boolean;
    allowed_countries?: string[];
    allowed_physical_countries?: string[];
    email_policy_hash?: string | null;
    min_age?: number | null;
  } = {},
): ProtectedRouteRule {
  const first = rules[0]!;
  if (rules.length <= 1) return first;

  const defaultGate: GatePolicy =
    policyDefaults.gate_policy === 'all_traffic' ? 'all_traffic' : 'foreign_only';
  const defaultStrength: KycStrength = normalizeKycStrength(
    policyDefaults.min_identity_strength,
    'standard',
  );
  const defaultHwk = policyDefaults.require_hardware_key === true;
  const defaultBiometricOnly = policyDefaults.biometric_only === true;
  const defaultCountries = Array.isArray(policyDefaults.allowed_countries)
    ? policyDefaults.allowed_countries
    : ['AU'];
  const defaultPhysicalCountries = Array.isArray(policyDefaults.allowed_physical_countries)
    ? policyDefaults.allowed_physical_countries
    : ['*'];
  const defaultEmailHash =
    typeof policyDefaults.email_policy_hash === 'string' && policyDefaults.email_policy_hash.trim()
      ? policyDefaults.email_policy_hash.trim()
      : null;
  const defaultMinAge =
    typeof policyDefaults.min_age === 'number' &&
    Number.isInteger(policyDefaults.min_age) &&
    policyDefaults.min_age >= 1 &&
    policyDefaults.min_age <= 120
      ? policyDefaults.min_age
      : null;

  let mergedGate: GatePolicy = 'foreign_only';
  let mergedStrength: KycStrength = 'lite';
  let mergedStrengthRank = 0;
  let mergedHwk = false;
  let mergedBiometricOnly = false;
  let mergedCountries: string[] | null = null;
  let mergedPhysicalCountries: string[] | null = null;
  let mergedEmailHash: string | null = null;
  const mergedScopes: string[] = [];
  let maxMinAge: number | null = null;
  let allExplicitNullAge = true;
  let mergedAction: UnauthAction = 'auto';
  let mergedActionRank = 0;

  for (const rule of rules) {
    const effGate: GatePolicy = rule.gate_policy ?? defaultGate;
    if (effGate === 'all_traffic') {
      mergedGate = 'all_traffic';
    }

    const effStrength: KycStrength = normalizeKycStrength(
      rule.min_identity_strength ?? defaultStrength,
      defaultStrength,
    );
    const sRank = KYC_STRENGTH_RANK[effStrength];
    if (sRank > mergedStrengthRank) {
      mergedStrengthRank = sRank;
      mergedStrength = effStrength;
    }

    const effHwk =
      rule.require_hardware_key !== undefined ? Boolean(rule.require_hardware_key) : defaultHwk;
    if (effHwk) {
      mergedHwk = true;
    }

    const effBiometricOnly =
      rule.biometric_only !== undefined ? Boolean(rule.biometric_only) : defaultBiometricOnly;
    if (effBiometricOnly) {
      mergedBiometricOnly = true;
    }

    const effCountries = Array.isArray(rule.allowed_countries)
      ? rule.allowed_countries
      : defaultCountries;
    if (mergedCountries === null) {
      mergedCountries = [...effCountries];
    } else if (mergedCountries.includes('*')) {
      mergedCountries = [...effCountries];
    } else if (!effCountries.includes('*')) {
      const intersection: string[] = mergedCountries.filter((c) => effCountries.includes(c));
      // HIGH-09 (Internal Pentest #2): Preserve empty intersection [] (fail-closed deny-all)
      // instead of falling back to ['AU'], matching `allowed_physical_countries`.
      mergedCountries = intersection;
    }

    const effPhysicalCountries = Array.isArray(rule.allowed_physical_countries)
      ? rule.allowed_physical_countries
      : defaultPhysicalCountries;
    if (mergedPhysicalCountries === null) {
      mergedPhysicalCountries = [...effPhysicalCountries];
    } else if (mergedPhysicalCountries.includes('*')) {
      mergedPhysicalCountries = [...effPhysicalCountries];
    } else if (!effPhysicalCountries.includes('*')) {
      const physIntersection: string[] = mergedPhysicalCountries.filter((c) =>
        effPhysicalCountries.includes(c),
      );
      mergedPhysicalCountries = physIntersection;
    }

    const rawEffEmailHash =
      rule.email_policy_hash !== undefined ? (rule.email_policy_hash ?? null) : defaultEmailHash;
    const effEmailHash =
      typeof rawEffEmailHash === 'string' && rawEffEmailHash.trim()
        ? rawEffEmailHash.trim()
        : null;
    if (effEmailHash) {
      if (mergedEmailHash === null) {
        mergedEmailHash = effEmailHash;
      } else if (mergedEmailHash !== effEmailHash) {
        // MED-18: Fail closed when overlapping matched rules carry distinct email_policy_hash digests
        // instead of silently overwriting or dropping one policy.
        mergedEmailHash = CONFLICTING_EMAIL_POLICY_HASH_SENTINEL;
      }
    }

    if (Array.isArray(rule.required_scopes)) {
      for (const sc of rule.required_scopes) {
        if (typeof sc === 'string' && sc.trim() && !mergedScopes.includes(sc.trim())) {
          mergedScopes.push(sc.trim());
        }
      }
    }

    if (Object.prototype.hasOwnProperty.call(rule, 'min_age') && rule.min_age !== undefined) {
      if (rule.min_age === null) {
        // Only exempts when ALL matched rules explicitly set min_age: null
      } else if (
        typeof rule.min_age === 'number' &&
        Number.isInteger(rule.min_age) &&
        rule.min_age >= 1 &&
        rule.min_age <= 120
      ) {
        allExplicitNullAge = false;
        if (maxMinAge === null || rule.min_age > maxMinAge) {
          maxMinAge = rule.min_age;
        }
      } else {
        allExplicitNullAge = false;
      }
    } else {
      allExplicitNullAge = false;
      if (defaultMinAge !== null && (maxMinAge === null || defaultMinAge > maxMinAge)) {
        maxMinAge = defaultMinAge;
      }
    }

    const act: UnauthAction = rule.unauth_action ?? 'auto';
    const actRank = UNAUTH_ACTION_RANK[act] ?? 0;
    if (actRank > mergedActionRank) {
      mergedActionRank = actRank;
      mergedAction = act;
    }
  }

  return {
    ...first,
    gate_policy: mergedGate,
    min_identity_strength: mergedStrength,
    require_hardware_key: mergedHwk,
    ...(mergedBiometricOnly ? { biometric_only: true } : {}),
    ...(mergedCountries ? { allowed_countries: mergedCountries } : {}),
    ...(mergedPhysicalCountries
      ? { allowed_physical_countries: mergedPhysicalCountries }
      : {}),
    ...(mergedEmailHash ? { email_policy_hash: mergedEmailHash } : {}),
    ...(mergedScopes.length > 0 ? { required_scopes: mergedScopes } : { required_scopes: undefined }),
    ...(maxMinAge !== null
      ? { min_age: maxMinAge }
      : allExplicitNullAge
        ? { min_age: null }
        : { min_age: undefined }),
    unauth_action: mergedAction,
  };
}

export function compileRouteMatcher(rules: readonly ProtectedRouteRule[]): CompiledRouteMatcher {
  // Protected routes match case-insensitively by default to defeat case-variation bypasses (`/Admin/Panel`).
  const exact = new Map<string, IndexedRouteRule[]>();
  const prefixes: PrefixRouteRule[] = [];
  const globs: GlobRouteRule[] = [];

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

    if (
      (normalized.endsWith('/*') && !normalized.slice(0, -2).includes('*')) ||
      (normalized.endsWith('/**') && !normalized.slice(0, -3).includes('*'))
    ) {
      const stripLen = normalized.endsWith('/**') ? 3 : 2;
      const base = canonicalizePathname(normalized.slice(0, -stripLen)).toLowerCase();
      const prefix = base === '/' ? '/' : `${base}/`;
      prefixes.push({ index, rule, methods, base, prefix });
      continue;
    }

    if (normalized.includes('*')) {
      globs.push({ index, rule, methods, pattern: normalized.toLowerCase() });
      continue;
    }

    const canon = canonicalizePathname(normalized).toLowerCase();
    const bucket = exact.get(canon);
    const item: IndexedRouteRule = { index, rule, methods };
    if (bucket) {
      bucket.push(item);
    } else {
      exact.set(canon, [item]);
    }
  }

  const isEmpty = exact.size === 0 && prefixes.length === 0 && globs.length === 0;

  return {
    isEmpty,
    match(canonicalPath: string, method: string): ProtectedRouteRule | null {
      if (isEmpty) return null;
      const candidate = canonicalPath.toLowerCase();
      const upperMethod = method.toUpperCase();
      let best: IndexedRouteRule | null = null;

      const exactMatches = exact.get(candidate);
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
          candidate === cand.base ||
          candidate.startsWith(cand.prefix)
        ) {
          best = cand;
          break;
        }
      }

      for (let i = 0; i < globs.length; i++) {
        const cand = globs[i]!;
        if (best && cand.index >= best.index) break;
        if (cand.methods && !cand.methods.has(upperMethod)) continue;
        if (matchGlobPattern(cand.pattern, candidate)) {
          best = cand;
          break;
        }
      }

      return best ? best.rule : null;
    },
    matchAll(candidatePath: string, method: string): ProtectedRouteRule[] {
      if (isEmpty) return [];
      const candidate = candidatePath.toLowerCase();
      const upperMethod = method.toUpperCase();
      const matched: IndexedRouteRule[] = [];

      const exactMatches = exact.get(candidate);
      if (exactMatches) {
        for (let i = 0; i < exactMatches.length; i++) {
          const cand = exactMatches[i]!;
          if (cand.methods && !cand.methods.has(upperMethod)) continue;
          matched.push(cand);
        }
      }

      for (let i = 0; i < prefixes.length; i++) {
        const cand = prefixes[i]!;
        if (cand.methods && !cand.methods.has(upperMethod)) continue;
        if (
          cand.prefix === '/' ||
          candidate === cand.base ||
          candidate.startsWith(cand.prefix)
        ) {
          matched.push(cand);
        }
      }

      for (let i = 0; i < globs.length; i++) {
        const cand = globs[i]!;
        if (cand.methods && !cand.methods.has(upperMethod)) continue;
        if (matchGlobPattern(cand.pattern, candidate)) {
          matched.push(cand);
        }
      }

      matched.sort((a, b) => a.index - b.index);
      return matched.map((m) => m.rule);
    },
  };
}

function parseIpv4(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    num = (num << 8) | octet;
  }
  return num >>> 0;
}

function parseIpv6ToBigInt(raw: string): bigint | null {
  let s = raw.trim().toLowerCase();
  if (s.startsWith('[') && s.endsWith(']')) {
    s = s.slice(1, -1);
  }
  const zoneIdx = s.indexOf('%');
  if (zoneIdx >= 0) {
    s = s.slice(0, zoneIdx);
  }
  if (!s || !s.includes(':')) return null;

  const lastColon = s.lastIndexOf(':');
  const tail = s.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseIpv4(tail);
    if (v4 === null) return null;
    const hi16 = ((v4 >>> 16) & 0xffff).toString(16);
    const lo16 = (v4 & 0xffff).toString(16);
    s = `${s.slice(0, lastColon + 1)}${hi16}:${lo16}`;
  }

  const dc = s.split('::');
  if (dc.length > 2) return null;

  const parseGroups = (seg: string): number[] | null => {
    if (!seg) return [];
    const parts = seg.split(':');
    const out: number[] = [];
    for (const p of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
      out.push(Number.parseInt(p, 16));
    }
    return out;
  };

  let hextets: number[];
  if (dc.length === 2) {
    const left = parseGroups(dc[0]!);
    const right = parseGroups(dc[1]!);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    hextets = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    const groups = parseGroups(s);
    if (!groups || groups.length !== 8) return null;
    hextets = groups;
  }

  let acc = 0n;
  for (let i = 0; i < 8; i++) {
    acc = (acc << 16n) | BigInt(hextets[i]!);
  }
  return acc;
}

function unwrapIpv4FromIpv6(v6: bigint): number | null {
  // ::ffff:0:0/96
  if ((v6 >> 32n) === 0xffffn) {
    return Number(v6 & 0xffffffffn) >>> 0;
  }
  return null;
}

export interface CompiledIpAllowlist {
  isEmpty: boolean;
  matches(clientIp: string | null | undefined): boolean;
}

/**
 * Pre-compiles an IP/CIDR allowlist once per policy snapshot so hot-path checks avoid
 * repeated string splitting and CIDR parsing on every request, while supporting exact IPv4/IPv6
 * canonicalization, IPv4-mapped IPv6 unwrapping (`::ffff:a.b.c.d`), and IPv4/IPv6 CIDR blocks.
 */
export function compileIpAllowlist(allowlist: readonly string[]): CompiledIpAllowlist {
  const exactRaw = new Set<string>();
  const exactV4 = new Set<number>();
  const exactV6 = new Set<bigint>();
  const v4Cidrs: Array<{ netMasked: number; mask: number }> = [];
  const v6Cidrs: Array<{ netShifted: bigint; shift: bigint; prefix: number }> = [];

  for (const rawEntry of allowlist ?? []) {
    const entry = rawEntry.trim().toLowerCase();
    if (!entry) continue;

    if (!entry.includes('/')) {
      exactRaw.add(entry);
      let entryV4 = parseIpv4(entry);
      const entryV6 = entryV4 === null ? parseIpv6ToBigInt(entry) : null;
      if (entryV4 === null && entryV6 !== null) {
        const mapped = unwrapIpv4FromIpv6(entryV6);
        if (mapped !== null) entryV4 = mapped;
      }
      if (entryV4 !== null) exactV4.add(entryV4);
      if (entryV6 !== null) exactV6.add(entryV6);
      continue;
    }

    const parts = entry.split('/');
    if (parts.length !== 2) continue;
    const [network, prefixStr] = parts;
    if (!network || !prefixStr || !/^\d{1,3}$/.test(prefixStr)) continue;
    const prefix = Number(prefixStr);

    const netV4 = parseIpv4(network);
    if (netV4 !== null) {
      if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) continue;
      const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
      v4Cidrs.push({ netMasked: (netV4 & mask) >>> 0, mask });
      continue;
    }

    const netV6 = parseIpv6ToBigInt(network);
    if (netV6 !== null) {
      if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) continue;
      const shift = BigInt(128 - prefix);
      v6Cidrs.push({ netShifted: prefix === 0 ? 0n : netV6 >> shift, shift, prefix });
    }
  }

  const isEmpty = exactRaw.size === 0 && v4Cidrs.length === 0 && v6Cidrs.length === 0;
  return {
    isEmpty,
    matches(clientIp: string | null | undefined): boolean {
      if (isEmpty || !clientIp) return false;
      const normalizedIp = clientIp.trim().toLowerCase();
      if (exactRaw.has(normalizedIp)) return true;

      let clientV4 = parseIpv4(normalizedIp);
      const clientV6 = clientV4 === null ? parseIpv6ToBigInt(normalizedIp) : null;
      if (clientV4 === null && clientV6 !== null) {
        const mapped = unwrapIpv4FromIpv6(clientV6);
        if (mapped !== null) clientV4 = mapped;
      }

      if (clientV4 !== null && exactV4.has(clientV4)) return true;
      if (clientV6 !== null && exactV6.has(clientV6)) return true;

      if (clientV4 !== null && v4Cidrs.length > 0) {
        for (let i = 0; i < v4Cidrs.length; i++) {
          const cidr = v4Cidrs[i]!;
          if (((clientV4 & cidr.mask) >>> 0) === cidr.netMasked) {
            return true;
          }
        }
      }

      if (v6Cidrs.length > 0) {
        const targetV6 =
          clientV6 ?? (clientV4 !== null ? (0xffffn << 32n) | BigInt(clientV4) : null);
        if (targetV6 !== null) {
          for (let i = 0; i < v6Cidrs.length; i++) {
            const cidr = v6Cidrs[i]!;
            if (cidr.prefix === 0 || (targetV6 >> cidr.shift) === cidr.netShifted) {
              return true;
            }
          }
        }
      }

      return false;
    },
  };
}

/**
 * Checks whether a client IP matches an allowlist entry (exact IPv4/IPv6 with canonicalization,
 * IPv4-mapped IPv6 unwrapping, or IPv4/IPv6 CIDR block).
 */
export function isIpInAllowlist(
  clientIp: string | null | undefined,
  allowlist: readonly string[],
): boolean {
  if (!clientIp || !allowlist || allowlist.length === 0) return false;
  return compileIpAllowlist(allowlist).matches(clientIp);
}
