export const PASS23_DEFAULT_AUTH_ORIGIN = 'https://auth.23pass.com';
export const SDK_PACKAGE_NAME = '@23pass/node';
export const SDK_PACKAGE_VERSION = '2.7.0';

export const SESSION_COOKIE_NAME = '__Host-23pass_session';
export const DEV_SESSION_COOKIE_NAME = '23pass_session';

export const CALLBACK_PATH = '/__23pass/callback';
export const CALLBACK_TOKEN_PARAM = 'pass_token';
export const CALLBACK_NEXT_PARAM = 'next';

export const DEFAULT_SESSION_TTL_DAYS = 30;
export const MAX_SESSION_TTL_DAYS = 90;
export const DEFAULT_ACTION_SESSION_TTL_SECONDS = 15 * 60; // 15-minute step-up window for session_ttl_days = 0
export const MIN_ACTION_SESSION_TTL_SECONDS = 60;
export const MAX_ACTION_SESSION_TTL_SECONDS = 60 * 60; // 1-hour ceiling for action-only step-up sessions
export const POLICY_SYNC_DEFAULT_INTERVAL_MS = 60_000;

export const PASS23_HEADERS = {
  VERIFIED: 'X-23Pass-Verified',
  USER_ID: 'X-23Pass-User-Id',
  LANE: 'X-23Pass-Lane',
  STRENGTH: 'X-23Pass-Strength',
  HARDWARE_KEY: 'X-23Pass-Hardware-Key',
  COUNTRY: 'X-23Pass-Country',
  DECISION: 'X-23Pass-Decision',
  ROUTE: 'X-23Pass-Route',
  BREAK_GLASS_CODE: 'X-23Pass-Break-Glass',
  TOKEN: 'X-23Pass-Token',
  TOKEN_MODE: 'X-23Pass-Token-Mode',
  REDIRECT: 'X-23Pass-Redirect',
  ACTION: 'X-23Pass-Action',
  MONITOR_WOULD_GATE: 'X-23Pass-Monitor-Would-Gate',
  FAIL_OPEN: 'X-23Pass-Fail-Open',
  FAIL_OPEN_REASON: 'X-23Pass-Fail-Open-Reason',
  SECRET_KEY: 'X-23Pass-Secret-Key',
  SDK_CLIENT: 'X-23Pass-SDK',
  PROBE: 'X-23Pass-Probe',
  REQUEST_ID: 'X-23Pass-Request-Id',
  WEBHOOK_SIGNATURE: 'X-23Pass-Signature',
  WEBHOOK_EVENT: 'X-23Pass-Event',
  WEBHOOK_DELIVERY_ID: 'X-23Pass-Delivery-Id',
  CF_COUNTRY: 'X-23Pass-CF-Country',
  CF_ASN: 'X-23Pass-CF-ASN',
  CF_AU_VPN: 'X-23Pass-CF-AU-VPN',
  CF_TCP_RTT: 'X-23Pass-CF-TCP-RTT',
  CF_COLO: 'X-23Pass-CF-Colo',
  EDGE_RTT: 'X-23Pass-Edge-RTT',
  EDGE_COLO: 'X-23Pass-Edge-Colo',
  LATENCY_ANOMALY: 'X-23Pass-Latency-Anomaly',
  DEV_COUNTRY: 'X-23Pass-Dev-Country',
  DEV_ASN: 'X-23Pass-Dev-Asn',
  DEV_TCP_RTT: 'X-23Pass-Dev-Tcp-Rtt',
  DEV_COLO: 'X-23Pass-Dev-Colo',
  DEV_BOT_CATEGORY: 'X-23Pass-Dev-Bot-Category',
} as const;
