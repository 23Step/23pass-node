/**
 * Privacy-preserving IP prefix normalization (`/24` IPv4, `/48` IPv6),
 * trusted peer-IP resolution, and bounded LRU cache for 23Pass Edge `/api/v1/geo`.
 */

export type TrustedGeoProvider =
  | 'auto'
  | 'edge'
  | 'cloudflare'
  | 'vercel'
  | 'cloudfront'
  | 'gcp'
  | 'none';

export interface NormalizedClientIp {
  kind: 'v4' | 'v6';
  normalizedIp: string;
  prefix: string;
  isPrivate: boolean;
}

export interface EdgeGeoCacheEntry {
  country: string;
  asn: number | null;
  isAuVpn: boolean;
  expiresAtMs: number;
}

export const DEFAULT_GEO_LOOKUP_TIMEOUT_MS = 800;
export const DEFAULT_GEO_CACHE_TTL_MS = 15 * 60 * 1000;
export const DEFAULT_GEO_CACHE_MAX_ENTRIES = 4096;

function parseIpv4ToUint32(raw: string): number | null {
  const parts = raw.trim().split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (let i = 0; i < 4; i++) {
    const part = parts[i]!;
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    const octet = Number.parseInt(part, 10);
    if (octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value >>> 0;
}

function formatIpv4FromUint32(ip: number): string {
  const u = ip >>> 0;
  return `${(u >>> 24) & 0xff}.${(u >>> 16) & 0xff}.${(u >>> 8) & 0xff}.${u & 0xff}`;
}

function isPrivateOrReservedIpv4(ip: number): boolean {
  const u = ip >>> 0;
  const first = (u >>> 24) & 0xff;
  const second = (u >>> 16) & 0xff;
  if (first === 0) return true; // 0.0.0.0/8
  if (first === 10) return true; // 10.0.0.0/8
  if (first === 100 && second >= 64 && second <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (first === 127) return true; // 127.0.0.0/8
  if (first === 169 && second === 254) return true; // 169.254.0.0/16
  if (first === 172 && second >= 16 && second <= 31) return true; // 172.16.0.0/12
  if (first === 192 && second === 168) return true; // 192.168.0.0/16
  if (first >= 224) return true; // Multicast & reserved
  return false;
}

function parseIpv6ToHextets(raw: string): Uint16Array | null {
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
    const v4 = parseIpv4ToUint32(tail);
    if (v4 === null) return null;
    const hi16 = ((v4 >>> 16) & 0xffff).toString(16);
    const lo16 = (v4 & 0xffff).toString(16);
    s = `${s.slice(0, lastColon + 1)}${hi16}:${lo16}`;
  }

  const doubleColonParts = s.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseGroups = (segment: string): number[] | null => {
    if (!segment) return [];
    const parts = segment.split(':');
    const out: number[] = [];
    for (const p of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
      out.push(Number.parseInt(p, 16));
    }
    return out;
  };

  let hextets: number[];
  if (doubleColonParts.length === 2) {
    const left = parseGroups(doubleColonParts[0]!);
    const right = parseGroups(doubleColonParts[1]!);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    hextets = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    const groups = parseGroups(s);
    if (!groups || groups.length !== 8) return null;
    hextets = groups;
  }

  const out = new Uint16Array(8);
  for (let i = 0; i < 8; i++) {
    out[i] = hextets[i]!;
  }
  return out;
}

function isPrivateOrReservedIpv6(hextets: Uint16Array): boolean {
  const h0 = hextets[0]!;
  if (
    h0 === 0 &&
    hextets[1] === 0 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0 &&
    hextets[6] === 0 &&
    (hextets[7] === 0 || hextets[7] === 1)
  ) {
    return true; // :: and ::1
  }
  if ((h0 & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
  if ((h0 & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((h0 & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  return false;
}

/**
 * Strips optional `:port` / `[ipv6]:port` wrappers and normalizes an IP address into
 * its privacy-preserving `/24` (IPv4) or `/48` (IPv6) subnet prefix.
 * Automatically unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to IPv4.
 */
export function normalizeIpToGeoPrefix(raw: string | null | undefined): NormalizedClientIp | null {
  if (!raw) return null;
  let trimmed = raw.trim();
  if (!trimmed) return null;

  // Strip optional CIDR suffix
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx >= 0) {
    trimmed = trimmed.slice(0, slashIdx).trim();
  }

  // Strip [ipv6]:port or ipv4:port
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx > 0) {
      trimmed = trimmed.slice(1, closeIdx);
    }
  } else {
    const firstColon = trimmed.indexOf(':');
    const lastColon = trimmed.lastIndexOf(':');
    if (firstColon > 0 && firstColon === lastColon && trimmed.includes('.')) {
      trimmed = trimmed.slice(0, firstColon);
    }
  }

  const v4 = parseIpv4ToUint32(trimmed);
  if (v4 !== null) {
    const masked = (v4 & 0xffffff00) >>> 0;
    return {
      kind: 'v4',
      normalizedIp: formatIpv4FromUint32(v4),
      prefix: `${formatIpv4FromUint32(masked)}/24`,
      isPrivate: isPrivateOrReservedIpv4(v4),
    };
  }

  const hextets = parseIpv6ToHextets(trimmed);
  if (!hextets) return null;

  // Unwrap IPv4-mapped IPv6 (e.g. Node dual-stack "::ffff:1.128.0.5")
  if (
    hextets[0] === 0 &&
    hextets[1] === 0 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0xffff
  ) {
    const mappedV4 = (((hextets[6]! << 16) | hextets[7]!) >>> 0);
    const masked = (mappedV4 & 0xffffff00) >>> 0;
    return {
      kind: 'v4',
      normalizedIp: formatIpv4FromUint32(mappedV4),
      prefix: `${formatIpv4FromUint32(masked)}/24`,
      isPrivate: isPrivateOrReservedIpv4(mappedV4),
    };
  }

  const h0 = hextets[0]!;
  const h1 = hextets[1]!;
  const h2 = hextets[2]!;
  const canonicalV6 = Array.from(hextets)
    .map((h) => h.toString(16))
    .join(':');

  return {
    kind: 'v6',
    normalizedIp: canonicalV6,
    prefix: `${h0.toString(16)}:${h1.toString(16)}:${h2.toString(16)}::/48`,
    isPrivate: isPrivateOrReservedIpv6(hextets),
  };
}

/**
 * Extracts the trusted hop IP from a comma-separated `X-Forwarded-For` chain using a bounded
 * reverse-proxy hop count from the right (default `1`, matching the immediate trusted proxy).
 * Unlike leftward chain-walking, this never skips past private/CGNAT hops into attacker-prepended
 * headers and still preserves valid internal/RFC1918 peer IPs for CIDR allowlist matching.
 */
function pickTrustedHopFromChain(
  headerVal: string | null,
  trustedProxyHops = 1,
): NormalizedClientIp | null {
  if (!headerVal) return null;
  const parts = headerVal
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length === 0) return null;
  const hops = Number.isInteger(trustedProxyHops)
    ? Math.max(1, Math.min(10, trustedProxyHops))
    : 1;
  const targetIdx = Math.max(0, parts.length - hops);
  return normalizeIpToGeoPrefix(parts[targetIdx]);
}

/**
 * Resolves the trusted client IP according to the configured edge/CDN provider and TCP peer IP.
 *
 * - On pinned CDN providers (`cloudflare`, `vercel`, `cloudfront`, `gcp`), reads that provider's
 *   authoritative client-IP header (falling back to hop-bounded XFF / `peerIp`).
 * - On unpinned origins (`auto`, `edge`, `none`):
 *   - If `peerIp` is already a **public** IP, returns `peerIp` directly and ignores spoofable
 *     `CF-Connecting-IP` / `X-Real-IP` / `X-Forwarded-For` headers.
 *   - If `peerIp` is a **private/loopback** IP (app sits behind an internal load balancer such as
 *     Railway, Render, Fly.io, nginx, or AWS ALB), picks the exact trusted hop from the right of
 *     `X-Forwarded-For` (bounded by `trustedProxyHops`, default `1`, defeating attacker-prepended
 *     left-side spoofing even behind CGNAT/internal hops), then `X-Real-IP`.
 *   - If `peerIp` is unavailable (generic Web Fetch runtime), refuses untrusted forwarded headers
 *     unless `trustForwardedWithoutPeerIp` is explicitly enabled.
 */
export function resolveTrustedClientIp(
  headers: Headers,
  peerIp: string | null | undefined,
  trustedGeoProvider: TrustedGeoProvider,
  hasNativeCf: boolean,
  trustForwardedWithoutPeerIp = false,
  trustedProxyHops = 1,
): NormalizedClientIp | null {
  const parsedPeer = normalizeIpToGeoPrefix(peerIp);

  if (trustedGeoProvider === 'cloudflare' || hasNativeCf) {
    return (
      normalizeIpToGeoPrefix(headers.get('CF-Connecting-IP')) ??
      parsedPeer ??
      normalizeIpToGeoPrefix(headers.get('X-Real-IP')) ??
      pickTrustedHopFromChain(headers.get('X-Forwarded-For'), trustedProxyHops)
    );
  }

  if (trustedGeoProvider === 'vercel') {
    return (
      pickTrustedHopFromChain(headers.get('X-Vercel-Forwarded-For'), trustedProxyHops) ??
      normalizeIpToGeoPrefix(headers.get('X-Real-IP')) ??
      pickTrustedHopFromChain(headers.get('X-Forwarded-For'), trustedProxyHops) ??
      parsedPeer
    );
  }

  if (trustedGeoProvider === 'cloudfront') {
    return (
      normalizeIpToGeoPrefix(headers.get('CloudFront-Viewer-Address')) ??
      pickTrustedHopFromChain(headers.get('X-Forwarded-For'), trustedProxyHops) ??
      parsedPeer
    );
  }

  if (trustedGeoProvider === 'gcp') {
    // P17-MED-09: GCP External HTTP(S) LB and Cloud Run set X-Forwarded-For and do NOT
    // strip client-supplied X-Real-IP — never fall back to X-Real-IP on GCP.
    return (
      pickTrustedHopFromChain(headers.get('X-Forwarded-For'), trustedProxyHops) ??
      parsedPeer
    );
  }

  // Unpinned origin (`auto`, `edge`, `none`):
  if (parsedPeer) {
    if (!parsedPeer.isPrivate) {
      // Direct TCP peer is already a public internet client — never trust client-supplied IP headers!
      return parsedPeer;
    }
    // Behind an internal reverse proxy / load balancer: read the exact trusted hop from the right
    // without walking leftward past private/CGNAT hops into spoofed entries.
    // P17-MED-09: If X-Forwarded-For is present and non-empty, fail closed to `parsedPeer`
    // when the target hop cannot be parsed rather than falling back to spoofable X-Real-IP.
    const rawXff = headers.get('X-Forwarded-For');
    if (rawXff && rawXff.trim().length > 0) {
      return pickTrustedHopFromChain(rawXff, trustedProxyHops) ?? parsedPeer;
    }
    const realIp = normalizeIpToGeoPrefix(headers.get('X-Real-IP'));
    if (realIp) return realIp;
    return parsedPeer;
  }

  // Generic Fetch runtime without socket peer IP on an unpinned origin:
  // Refuse untrusted X-Forwarded-For / X-Real-IP unless explicitly opted in.
  if (!trustForwardedWithoutPeerIp) {
    return null;
  }
  const rawXff = headers.get('X-Forwarded-For');
  if (rawXff && rawXff.trim().length > 0) {
    return pickTrustedHopFromChain(rawXff, trustedProxyHops);
  }
  return normalizeIpToGeoPrefix(headers.get('X-Real-IP'));
}

export function isCloudflareWorkersRuntime(): boolean {
  return (
    typeof navigator !== 'undefined' &&
    typeof navigator.userAgent === 'string' &&
    navigator.userAgent === 'Cloudflare-Workers'
  );
}

const DEFAULT_GEO_NEGATIVE_TTL_MS = 60_000; // 60s negative cache on edge geo failures
const MAX_GEO_NEGATIVE_ENTRIES = 1024;

/**
 * Bounded LRU cache with TTL, negative caching, and runtime-safe in-flight deduplication
 * for `/24` & `/48` edge geo lookups.
 */
export class EdgeGeoLruCache {
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private readonly negativeTtlMs: number;
  private readonly entries = new Map<string, EdgeGeoCacheEntry>();
  private readonly negativeEntries = new Map<string, number>();
  private readonly inflight = new Map<string, Promise<EdgeGeoCacheEntry | null>>();

  constructor(options?: { maxEntries?: number; ttlMs?: number; negativeTtlMs?: number }) {
    this.maxEntries = Math.max(16, options?.maxEntries ?? DEFAULT_GEO_CACHE_MAX_ENTRIES);
    this.ttlMs = Math.max(1000, options?.ttlMs ?? DEFAULT_GEO_CACHE_TTL_MS);
    this.negativeTtlMs = Math.max(0, options?.negativeTtlMs ?? DEFAULT_GEO_NEGATIVE_TTL_MS);
  }

  get(prefix: string, nowMs = Date.now()): EdgeGeoCacheEntry | null {
    const entry = this.entries.get(prefix);
    if (!entry) return null;
    if (entry.expiresAtMs <= nowMs) {
      this.entries.delete(prefix);
      return null;
    }
    // Refresh LRU recency
    this.entries.delete(prefix);
    this.entries.set(prefix, entry);
    return entry;
  }

  set(
    prefix: string,
    value: { country: string; asn: number | null; isAuVpn: boolean },
    nowMs = Date.now(),
  ): EdgeGeoCacheEntry {
    const entry: EdgeGeoCacheEntry = {
      country: value.country,
      asn: value.asn,
      isAuVpn: value.isAuVpn,
      expiresAtMs: nowMs + this.ttlMs,
    };
    this.negativeEntries.delete(prefix);
    this.entries.delete(prefix);
    if (this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey !== undefined) {
        this.entries.delete(oldestKey);
      }
    }
    this.entries.set(prefix, entry);
    return entry;
  }

  private isNegativelyCached(prefix: string, nowMs = Date.now()): boolean {
    const exp = this.negativeEntries.get(prefix);
    if (exp === undefined) return false;
    if (exp <= nowMs) {
      this.negativeEntries.delete(prefix);
      return false;
    }
    return true;
  }

  private recordNegative(prefix: string, nowMs = Date.now()): void {
    if (this.negativeTtlMs <= 0) return;
    this.negativeEntries.delete(prefix);
    if (this.negativeEntries.size >= MAX_GEO_NEGATIVE_ENTRIES) {
      const oldest = this.negativeEntries.keys().next().value;
      if (oldest !== undefined) this.negativeEntries.delete(oldest);
    }
    this.negativeEntries.set(prefix, nowMs + this.negativeTtlMs);
  }

  async getOrLoad(
    prefix: string,
    loader: () => Promise<{ country: string; asn: number | null; isAuVpn: boolean } | null>,
  ): Promise<EdgeGeoCacheEntry | null> {
    const hit = this.get(prefix);
    if (hit) return hit;

    if (this.isNegativelyCached(prefix)) {
      return null;
    }

    // In Cloudflare Workers, never share pending I/O Promises across requests
    if (isCloudflareWorkersRuntime()) {
      const result = await loader();
      if (!result) {
        this.recordNegative(prefix);
        return null;
      }
      return this.set(prefix, result);
    }

    const existing = this.inflight.get(prefix);
    if (existing) return existing;

    const promise = (async () => {
      try {
        const result = await loader();
        if (!result) {
          this.recordNegative(prefix);
          return null;
        }
        return this.set(prefix, result);
      } finally {
        this.inflight.delete(prefix);
      }
    })();

    this.inflight.set(prefix, promise);
    return promise;
  }

  clear(): void {
    this.entries.clear();
    this.negativeEntries.clear();
    this.inflight.clear();
  }
}
