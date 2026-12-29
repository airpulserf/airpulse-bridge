// AirPulse RF Local Wi-Fi Bridge & LAN Probe Target (run via: node wifi-bridge.mjs)
import { execFile, spawn } from 'node:child_process';
import { randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import dgram from 'node:dgram';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { homedir, networkInterfaces } from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const BRIDGE_VERSION = '2.3.0';
export const MIN_WEB_SUPPORTED_VERSION = '2.1.0';
export const BRIDGE_TOKEN_HEADER = 'x-airpulse-token';
export const BRIDGE_INSTANCE_ID = randomBytes(4).toString('hex');
export const LOCAL_PROBE_COOLDOWN_MS = 2500;
export const MIN_WLAN_SCAN_INTERVAL_MS = 3500;
export const MAX_PROBE_LEASE_DURATION_MS = 15_000;
export const DEFAULT_SCAN_WAIT_FRESH_MS = 1200;

/**
 * Safely detects whether running inside a Node.js Single Executable Application (.exe)
 * or regular Node.js runtime without crashing under Vitest/CJS/ESM loaders.
 */
export function detectRuntimeMode() {
  try {
    const sea =
      typeof process !== 'undefined' &&
      typeof process.getBuiltinModule === 'function'
        ? process.getBuiltinModule('node:sea')
        : typeof require === 'function'
          ? require('node:sea')
          : null;
    if (sea && typeof sea.isSea === 'function' && sea.isSea()) {
      return 'exe';
    }
  } catch {
    // Fallback to node runtime mode when node:sea is unavailable
  }
  return 'node';
}

function resolveBridgeBaseDir() {
  if (detectRuntimeMode() === 'exe' && typeof process !== 'undefined' && process.execPath) {
    return path.dirname(process.execPath);
  }
  try {
    if (typeof import.meta !== 'undefined' && import.meta.url) {
      return path.dirname(fileURLToPath(import.meta.url));
    }
  } catch {
    // Ignore when bundled into CJS where import.meta.url is absent
  }
  return process.cwd();
}

export const DEFAULT_BRIDGE_PORT = 19283;
export const DEFAULT_UDP_PORT = 19284;
export const DEFAULT_BRIDGE_HOST = '127.0.0.1';
export const LAN_TARGET_BIND_HOST = '0.0.0.0';
export const BRIDGE_RATE_LIMIT_PER_MINUTE = 120;
export const BRIDGE_UNAUTH_RATE_LIMIT_PER_MINUTE = 60;
export const BRIDGE_AUTH_RATE_LIMIT_PER_MINUTE = 3600;
export const BRIDGE_RATE_LIMIT_WINDOW_MS = 60_000;
export const MAX_PROBE_UP_BYTES = 32 * 1024 * 1024; // 32 MiB hard cap for /api/probe/up
export const G711_PACKET_BYTES = 160;
export const G711_INTERVAL_MS = 20;
export const ICMP_TARGET_REGEX = /^[a-zA-Z0-9.-]{1,253}$/;

export const DEFAULT_ALLOWED_ORIGIN_PATTERNS = [
  'http://localhost',
  'http://localhost:*',
  'https://localhost',
  'https://localhost:*',
  'http://127.0.0.1',
  'http://127.0.0.1:*',
  'https://127.0.0.1',
  'https://127.0.0.1:*',
  'https://airpulserf.com',
  'https://www.airpulserf.com',
  'https://airpulse.app',
  'https://www.airpulse.app',
  'https://app.airpulse.app',
  'https://airpulse.io',
  'https://www.airpulse.io',
];

const OFFICIAL_AIRPULSE_SUBDOMAIN_RE = /^https:\/\/[a-z0-9-]+\.(?:airpulserf\.com|airpulse\.(?:app|io))$/i;

const MAX_DOWN_BYTES = 50 * 1024 * 1024; // 50 MB hard cap
const DEFAULT_DOWN_BYTES = 10 * 1024 * 1024; // 10 MB default
const STREAM_CHUNK = randomBytes(65536); // Reusable 64 KiB random chunk

const SAFE_REQUEST_HEADERS = new Set([
  'content-type',
  'x-airpulse-token',
  'cache-control',
  'pragma',
]);

/**
 * Loads optional local bridge configuration from `bridge-config.json` or
 * `~/.airpulse-bridge/config.json` to extend allowed HTTPS origins or token persistence.
 */
export function loadBridgeConfig(configPaths = []) {
  const candidates =
    configPaths.length > 0
      ? configPaths
      : [
          path.join(resolveBridgeBaseDir(), 'bridge-config.json'),
          path.join(homedir(), '.airpulse-bridge', 'config.json'),
        ];
  const merged = {
    allowedOrigins: [],
    persistToken: false,
    token: '',
  };
  for (const cfgPath of candidates) {
    try {
      if (!cfgPath || !existsSync(cfgPath)) continue;
      const parsed = JSON.parse(readFileSync(cfgPath, 'utf8'));
      if (!parsed || typeof parsed !== 'object') continue;
      if (Array.isArray(parsed.allowedOrigins)) {
        for (const item of parsed.allowedOrigins) {
          if (typeof item === 'string' && item.trim()) {
            merged.allowedOrigins.push(item.trim());
          }
        }
      }
      if (typeof parsed.persistToken === 'boolean') {
        merged.persistToken = parsed.persistToken;
      }
      if (typeof parsed.token === 'string' && parsed.token.trim()) {
        merged.token = parsed.token.trim();
      }
    } catch {
      // Ignore malformed optional config file
    }
  }
  return merged;
}

/**
 * Parses comma-separated origins from env (`AIRPULSE_ALLOWED_ORIGINS`) and CLI `--allow-origin=...`.
 */
export function parseAllowedOriginsFromArgsAndEnv(argv = [], env = {}) {
  const out = [];
  const pushCsv = (raw) => {
    if (typeof raw !== 'string') return;
    for (const part of raw.split(',')) {
      const trimmed = part.trim();
      if (trimmed) out.push(trimmed);
    }
  };
  pushCsv(env.AIRPULSE_ALLOWED_ORIGINS);
  pushCsv(env.BRIDGE_ALLOWED_ORIGINS);
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (typeof arg !== 'string') continue;
    if (arg.startsWith('--allow-origin=')) {
      pushCsv(arg.slice('--allow-origin='.length));
    } else if (arg === '--allow-origin' && typeof argv[i + 1] === 'string') {
      pushCsv(argv[i + 1]);
      i += 1;
    }
  }
  return out;
}

function matchOriginPattern(parsedOrigin, pattern) {
  if (typeof pattern !== 'string') return false;
  const raw = pattern.trim();
  if (!raw || raw === '*') return false;

  // Support wildcard subdomain pattern like https://*.example.com
  const wildcardSubMatch = raw.match(/^(https?):\/\/\*\.([a-z0-9.-]+)(?::(\d+|\*))?$/i);
  if (wildcardSubMatch) {
    const [, scheme, baseDomain, portRule] = wildcardSubMatch;
    if (parsedOrigin.protocol.toLowerCase() !== `${scheme.toLowerCase()}:`) return false;
    const host = parsedOrigin.hostname.toLowerCase();
    const domainLower = baseDomain.toLowerCase();
    if (!host.endsWith(`.${domainLower}`)) return false;
    if (portRule && portRule !== '*' && parsedOrigin.port !== portRule) return false;
    return true;
  }

  // Support port wildcard like http://localhost:*
  const wildcardPortMatch = raw.match(/^(https?):\/\/([^/:]+):\*$/i);
  if (wildcardPortMatch) {
    const [, scheme, host] = wildcardPortMatch;
    return (
      parsedOrigin.protocol.toLowerCase() === `${scheme.toLowerCase()}:` &&
      parsedOrigin.hostname.toLowerCase() === host.toLowerCase()
    );
  }

  try {
    const patternUrl = new URL(raw);
    return patternUrl.origin.toLowerCase() === parsedOrigin.origin.toLowerCase();
  } catch {
    return false;
  }
}

/**
 * Strictly validates an HTTP `Origin` header against localhost/127.0.0.1,
 * official AirPulse HTTPS domains, and configured extra allowed origins.
 */
export function isAllowedOrigin(origin, extraAllowedOrigins = []) {
  if (typeof origin !== 'string') return false;
  const trimmed = origin.trim();
  if (!trimmed || trimmed.toLowerCase() === 'null') return false;

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return false;
  }

  const normalizedOrigin = parsed.origin;
  if (OFFICIAL_AIRPULSE_SUBDOMAIN_RE.test(normalizedOrigin)) {
    return true;
  }

  for (const pat of DEFAULT_ALLOWED_ORIGIN_PATTERNS) {
    if (matchOriginPattern(parsed, pat)) return true;
  }

  if (Array.isArray(extraAllowedOrigins)) {
    for (const pat of extraAllowedOrigins) {
      if (matchOriginPattern(parsed, pat)) return true;
    }
  }

  return false;
}

/**
 * Builds strict CORS + Chrome 142+ Local/Private Network Access headers.
 * Never emits `Access-Control-Allow-Origin: *`.
 */
export function buildCorsHeaders(req, options = {}) {
  const { allowedOrigins = [], extra = {} } =
    options && ('allowedOrigins' in options || 'extra' in options)
      ? options
      : { allowedOrigins: [], extra: options || {} };

  const originHeader = req?.headers?.origin;
  const baseVary =
    'Origin, Access-Control-Request-Private-Network, Access-Control-Request-Headers';

  if (typeof originHeader === 'string' && originHeader.trim() !== '') {
    if (!isAllowedOrigin(originHeader, allowedOrigins)) {
      return {
        allowed: false,
        origin: originHeader,
        headers: {
          Vary: baseVary,
          'Cache-Control': 'no-store',
          ...extra,
        },
      };
    }
  }

  const reqHeadersRaw = req?.headers?.['access-control-request-headers'];
  const allowedHeaderList = ['Content-Type', 'X-AirPulse-Token'];
  if (typeof reqHeadersRaw === 'string' && reqHeadersRaw.trim()) {
    for (const h of reqHeadersRaw.split(',')) {
      const clean = h.trim();
      if (!clean) continue;
      if (
        SAFE_REQUEST_HEADERS.has(clean.toLowerCase()) &&
        !allowedHeaderList.some((x) => x.toLowerCase() === clean.toLowerCase())
      ) {
        allowedHeaderList.push(clean);
      }
    }
  }

  const parsedOrigin =
    typeof originHeader === 'string' && originHeader.trim()
      ? new URL(originHeader.trim()).origin
      : null;

  return {
    allowed: true,
    origin: parsedOrigin,
    headers: {
      ...(parsedOrigin ? { 'Access-Control-Allow-Origin': parsedOrigin } : {}),
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': allowedHeaderList.join(', '),
      'Access-Control-Allow-Private-Network': 'true',
      'Access-Control-Max-Age': '600',
      Vary: baseVary,
      'Cache-Control': 'no-store',
      ...extra,
    },
  };
}

/**
 * Generates a high-readability 6-digit pairing code formatted as `XXX-XXX` (e.g. `482-915`).
 */
export function generatePairingCode() {
  const num = randomInt(0, 1_000_000);
  const digits = String(num).padStart(6, '0');
  return `${digits.slice(0, 3)}-${digits.slice(3, 6)}`;
}

/**
 * Normalizes pairing code / token input by stripping whitespace and hyphens.
 */
export function normalizePairingToken(raw) {
  if (typeof raw !== 'string') return '';
  return raw.trim().replace(/[\s-]+/g, '');
}

/**
 * Formats a 6-digit token as `XXX-XXX` for console/UI readability.
 */
export function formatPairingToken(raw) {
  const norm = normalizePairingToken(raw);
  if (/^\d{6}$/.test(norm)) {
    return `${norm.slice(0, 3)}-${norm.slice(3, 6)}`;
  }
  return typeof raw === 'string' ? raw.trim() : '';
}

/**
 * Constant-time token verification (`482-915` and `482915` both match).
 */
export function verifyPairingToken(provided, expected) {
  const a = normalizePairingToken(provided);
  const b = normalizePairingToken(expected);
  if (!a || !b) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/**
 * Resolves active Bridge pairing token with precedence:
 * `--token` CLI arg > `AIRPULSE_BRIDGE_TOKEN` env > persisted `~/.airpulse-bridge/token.json` > fresh 6-digit code.
 */
export function resolveBridgeToken({
  cliToken = '',
  envToken = '',
  configToken = '',
  persistToken = false,
  configDir = path.join(homedir(), '.airpulse-bridge'),
} = {}) {
  const explicit = normalizePairingToken(cliToken || envToken || configToken);
  if (explicit) {
    return {
      token: explicit,
      formattedToken: formatPairingToken(explicit),
      persisted: false,
      source: cliToken ? 'cli' : envToken ? 'env' : 'config',
    };
  }

  const tokenFile = path.join(configDir, 'token.json');
  if (persistToken) {
    try {
      if (existsSync(tokenFile)) {
        const parsed = JSON.parse(readFileSync(tokenFile, 'utf8'));
        const saved = normalizePairingToken(parsed?.token || '');
        if (saved) {
          return {
            token: saved,
            formattedToken: formatPairingToken(saved),
            persisted: true,
            source: 'persisted',
          };
        }
      }
    } catch {
      // Regenerate below
    }
  }

  const freshFormatted = generatePairingCode();
  const freshNormalized = normalizePairingToken(freshFormatted);
  if (persistToken) {
    try {
      mkdirSync(configDir, { recursive: true });
      writeFileSync(
        tokenFile,
        JSON.stringify({ token: freshFormatted, createdAt: new Date().toISOString() }, null, 2),
        { encoding: 'utf8', mode: 0o600 },
      );
    } catch {
      // Non-fatal if disk is read-only
    }
  }

  return {
    token: freshNormalized,
    formattedToken: freshFormatted,
    persisted: Boolean(persistToken),
    source: persistToken ? 'persisted' : 'ephemeral',
  };
}

/**
 * Validates hostname/IPv4 targets strictly against injection characters.
 */
export function isValidIcmpTarget(target) {
  if (typeof target !== 'string') return false;
  const trimmed = target.trim();
  if (!trimmed || trimmed.startsWith('-')) return false;
  return ICMP_TARGET_REGEX.test(trimmed);
}

function decodeConsoleBuffer(buf) {
  if (!buf || buf.length === 0) return '';
  const utf8 = buf.toString('utf8');
  if (!utf8.includes('\uFFFD')) return utf8;
  try {
    return new TextDecoder('gbk').decode(buf);
  } catch {
    return utf8;
  }
}

/**
 * Maps IEEE 802.11 center frequency in kHz to canonical Wi-Fi band and channel number.
 * Accurately resolves 6 GHz channels 1-233 (including CH 2 at 5935 MHz and CH 1 at 5955 MHz).
 */
export function frequencyKhzToBandAndChannel(freqKhz) {
  const f = Number(freqKhz);
  if (!Number.isFinite(f) || f <= 0) return null;
  const mhz = f / 1000;

  if (Math.abs(mhz - 2484) <= 2) {
    return { band: '2.4GHz', channel: 14 };
  }
  if (mhz >= 2410 && mhz <= 2475) {
    const ch = Math.round((mhz - 2407) / 5);
    if (ch >= 1 && ch <= 13) return { band: '2.4GHz', channel: ch };
  }
  if (mhz >= 5160 && mhz <= 5895) {
    const ch = Math.round((mhz - 5000) / 5);
    if (ch >= 32 && ch <= 179) return { band: '5GHz', channel: ch };
  }
  if (mhz >= 5925 && mhz <= 7125) {
    if (Math.abs(mhz - 5935) <= 2) {
      return { band: '6GHz', channel: 2 };
    }
    const ch = Math.max(1, Math.round((mhz - 5950) / 5));
    if (ch >= 1 && ch <= 233) return { band: '6GHz', channel: ch };
  }
  return null;
}

/**
 * Safely parses real channel width (20 / 40 / 80 / 160 / 320 MHz) from raw 802.11
 * Information Elements (HT Op 61, VHT Op 192, HE Op Ext 36, EHT Op Ext 106).
 * Strictly bounds-checked so truncated/malformed frames never throw.
 */
export function parseChannelWidthFromIes(ieBytes) {
  if (!ieBytes) return null;
  let bytes;
  if (ieBytes instanceof Uint8Array) {
    bytes = ieBytes;
  } else if (Array.isArray(ieBytes)) {
    bytes = Uint8Array.from(ieBytes);
  } else {
    return null;
  }
  if (bytes.length < 2) return null;

  let htWidth = null;
  let vhtWidth = null;
  let heWidth = null;
  let ehtWidth = null;

  let offset = 0;
  while (offset + 2 <= bytes.length) {
    const tag = bytes[offset];
    const len = bytes[offset + 1];
    const payloadStart = offset + 2;
    const payloadEnd = payloadStart + len;
    if (payloadEnd > bytes.length) break;

    if (tag === 61 && len >= 2) {
      // HT Operation (802.11n)
      const info1 = bytes[payloadStart + 1];
      const secOffset = info1 & 0x03;
      const staWidth = (info1 >> 2) & 0x01;
      htWidth = staWidth === 1 && (secOffset === 1 || secOffset === 3) ? 40 : 20;
    } else if (tag === 192 && len >= 3) {
      // VHT Operation (802.11ac)
      const cw = bytes[payloadStart];
      const ccfs0 = bytes[payloadStart + 1];
      const ccfs1 = bytes[payloadStart + 2];
      if (cw === 1) {
        if (ccfs1 === 0) {
          vhtWidth = 80;
        } else {
          const diff = Math.abs(ccfs1 - ccfs0);
          vhtWidth = diff === 8 || diff > 16 ? 160 : 80;
        }
      } else if (cw === 2 || cw === 3) {
        vhtWidth = 160;
      }
    } else if (tag === 255 && len >= 1) {
      const extTag = bytes[payloadStart];
      if (extTag === 36 && len >= 7) {
        // HE Operation (802.11ax)
        const heParams0 = bytes[payloadStart + 2];
        const heParams1 = bytes[payloadStart + 3];
        const vhtInfoPresent = (heParams0 & 0x40) !== 0;
        const coHostedPresent = (heParams0 & 0x80) !== 0;
        const sixGhzInfoPresent = (heParams1 & 0x02) !== 0;
        let pos = payloadStart + 7;
        if (vhtInfoPresent) {
          if (pos + 3 <= payloadEnd) {
            const vhtCw = bytes[pos];
            const vhtCcfs0 = bytes[pos + 1];
            const vhtCcfs1 = bytes[pos + 2];
            if (vhtCw === 1) {
              const diff = Math.abs(vhtCcfs1 - vhtCcfs0);
              heWidth =
                vhtCcfs1 === 0
                  ? 80
                  : diff === 8 || diff > 16
                    ? 160
                    : 80;
            } else if (vhtCw === 2 || vhtCw === 3) {
              heWidth = 160;
            }
          }
          pos += 3;
        }
        if (coHostedPresent) {
          pos += 1;
        }
        if (sixGhzInfoPresent && pos + 2 <= payloadEnd) {
          const cw6 = bytes[pos + 1] & 0x03;
          if (cw6 === 0) heWidth = 20;
          else if (cw6 === 1) heWidth = 40;
          else if (cw6 === 2) heWidth = 80;
          else if (cw6 === 3) heWidth = 160;
        }
      } else if (extTag === 106 && len >= 6) {
        // EHT Operation (802.11be)
        const ehtParams = bytes[payloadStart + 1];
        const ehtInfoPresent = (ehtParams & 0x01) !== 0;
        if (ehtInfoPresent && len >= 9) {
          const cwEht = bytes[payloadStart + 6] & 0x07;
          if (cwEht === 0) ehtWidth = 20;
          else if (cwEht === 1) ehtWidth = 40;
          else if (cwEht === 2) ehtWidth = 80;
          else if (cwEht === 3) ehtWidth = 160;
          else if (cwEht === 4) ehtWidth = 320;
        }
      }
    }

    offset = payloadEnd;
  }

  return ehtWidth ?? heWidth ?? vhtWidth ?? htWidth ?? null;
}

const FILETIME_EPOCH_OFFSET_100NS = 116444736000000000n;
const MIN_VALID_FILETIME_100NS = 126227808000000000n; // ~2001-01-01 UTC
const MAX_VALID_FILETIME_100NS = 160000000000000000n; // ~2108-01-01 UTC

/**
 * Converts a Windows WLAN_BSS_ENTRY.ullHostTimestamp (FILETIME 100ns ticks) string
 * to non-negative scan age in milliseconds relative to `nowMs`.
 * Returns null if the driver reports an invalid or out-of-range monotonic counter.
 */
export function computeScanAgeMsFromHostTimestamp(hostTimestampStr, nowMs = Date.now()) {
  if (hostTimestampStr === null || hostTimestampStr === undefined) return null;
  const clean = String(hostTimestampStr).trim();
  if (!/^\d+$/.test(clean)) return null;
  let ft;
  try {
    ft = BigInt(clean);
  } catch {
    return null;
  }
  if (ft < MIN_VALID_FILETIME_100NS || ft > MAX_VALID_FILETIME_100NS) {
    return null;
  }
  const unixMs = Number((ft - FILETIME_EPOCH_OFFSET_100NS) / 10000n);
  if (!Number.isFinite(unixMs)) return null;
  const delta = Math.round(nowMs - unixMs);
  if (delta < -60_000 || delta > 86_400_000) return null;
  return Math.max(0, delta);
}

/**
 * Maps Win32 DOT11_PHY_TYPE enum integer to human-readable 802.11 standard name.
 */
export function mapDot11PhyTypeToRadioString(phyType) {
  switch (Number(phyType)) {
    case 4:
      return '802.11a';
    case 5:
      return '802.11b';
    case 6:
      return '802.11g';
    case 7:
      return '802.11n';
    case 8:
      return '802.11ac';
    case 9:
      return '802.11ad';
    case 10:
      return '802.11ax';
    case 11:
      return '802.11be';
    default:
      return '';
  }
}

function normalizeGuidString(raw) {
  if (typeof raw !== 'string') return null;
  const clean = raw.trim().replace(/^\{|\}$/g, '').toLowerCase();
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(clean)) {
    return clean;
  }
  return null;
}

function normalizeSupportedBands(rawBands) {
  if (!Array.isArray(rawBands)) return [];
  const order = ['2.4GHz', '5GHz', '6GHz'];
  const set = new Set();
  for (const item of rawBands) {
    const clean = String(item || '').toLowerCase();
    if (clean.includes('6')) set.add('6GHz');
    else if (clean.includes('5')) set.add('5GHz');
    else if (clean.includes('2.4') || clean.includes('2,4')) set.add('2.4GHz');
  }
  return order.filter((b) => set.has(b));
}

/**
 * Normalizes a raw snapshot emitted by the Windows Native wlanapi.dll worker into
 * the canonical Bridge status + interface list structure.
 * Preserves real signed lRssi (e.g. -32 dBm) without -50 dBm clamping when matched in BSS list.
 */
export function normalizeNativeWlanSnapshot(
  nativeData,
  { preferredInterface = '', nowMs = Date.now() } = {},
) {
  if (!nativeData || typeof nativeData !== 'object') {
    return null;
  }
  const locationPermissionDenied = Boolean(
    nativeData.locationPermissionDenied || Number(nativeData.win32Error) === 5,
  );
  const rawIfaces = Array.isArray(nativeData.interfaces) ? nativeData.interfaces : [];

  const processed = rawIfaces.map((iface, idx) => {
    const interfaceGuid = normalizeGuidString(iface?.interfaceGuid || iface?.guid || '');
    const interfaceName = String(iface?.name || iface?.description || `Wi-Fi ${idx + 1}`).trim();
    const adapterName = String(iface?.description || interfaceName).trim();
    const connected = Boolean(iface?.connected);
    const ssid = typeof iface?.ssid === 'string' ? iface.ssid : '';
    const bssid = typeof iface?.bssid === 'string' ? iface.bssid.trim().toLowerCase() : '';
    const signalPct = Math.max(0, Math.min(100, Math.round(Number(iface?.signalPct) || 0)));
    const radioType =
      (typeof iface?.radioType === 'string' && iface.radioType.trim()) ||
      mapDot11PhyTypeToRadioString(iface?.phyType);
    const rxRateMbps =
      typeof iface?.rxRateKbps === 'number' && Number.isFinite(iface.rxRateKbps)
        ? Math.round(iface.rxRateKbps / 1000)
        : Math.max(0, Math.round(Number(iface?.rxRateMbps) || 0));
    const txRateMbps =
      typeof iface?.txRateKbps === 'number' && Number.isFinite(iface.txRateKbps)
        ? Math.round(iface.txRateKbps / 1000)
        : Math.max(0, Math.round(Number(iface?.txRateMbps) || 0));

    const bssList = Array.isArray(iface?.bssList) ? iface.bssList : [];
    let matchedBss = null;
    if (connected && bssid && bssid !== '00:00:00:00:00:00') {
      let bestTs = -1n;
      for (const entry of bssList) {
        const entryBssid = String(entry?.bssid || '').trim().toLowerCase();
        if (entryBssid !== bssid) continue;
        let tsVal = 0n;
        try {
          if (entry?.hostTimestamp && /^\d+$/.test(String(entry.hostTimestamp).trim())) {
            tsVal = BigInt(String(entry.hostTimestamp).trim());
          }
        } catch {
          tsVal = 0n;
        }
        if (!matchedBss || tsVal >= bestTs) {
          matchedBss = entry;
          bestTs = tsVal;
        }
      }
    }

    let rssiDbm = Math.round(signalPct / 2 - 100);
    let rssiSource = 'netsh';
    if (
      matchedBss &&
      typeof matchedBss.lRssi === 'number' &&
      Number.isInteger(matchedBss.lRssi) &&
      matchedBss.lRssi >= -110 &&
      matchedBss.lRssi <= -10
    ) {
      rssiDbm = matchedBss.lRssi;
      rssiSource = 'wlanapi';
    }

    const centerFreqKhz =
      matchedBss && typeof matchedBss.centerFreqKhz === 'number' && matchedBss.centerFreqKhz > 0
        ? Math.round(matchedBss.centerFreqKhz)
        : null;
    const freqMapped = centerFreqKhz ? frequencyKhzToBandAndChannel(centerFreqKhz) : null;
    const band = freqMapped ? freqMapped.band : inferWifiBand(iface?.band || '', Number(iface?.channel));
    const channel = freqMapped ? freqMapped.channel : Number(iface?.channel) > 0 ? Number(iface.channel) : 36;

    let ieWidth = null;
    if (matchedBss && typeof matchedBss.ieBase64 === 'string' && matchedBss.ieBase64.length > 0) {
      try {
        ieWidth = parseChannelWidthFromIes(Buffer.from(matchedBss.ieBase64, 'base64'));
      } catch {
        ieWidth = null;
      }
    }
    const channelWidthMhz = inferChannelWidthMhz({
      explicitWidthMhz: ieWidth,
      band,
      radioType,
      rxRateMbps,
      txRateMbps,
      connected,
    });

    const scanHostTimestamp =
      matchedBss && matchedBss.hostTimestamp !== null && matchedBss.hostTimestamp !== undefined && String(matchedBss.hostTimestamp).trim() !== '' && String(matchedBss.hostTimestamp).trim() !== '0'
        ? String(matchedBss.hostTimestamp).trim()
        : null;
    const scanAgeMs = computeScanAgeMsFromHostTimestamp(scanHostTimestamp, nowMs);

    const nearbyAps = [];
    const seenBss = new Set();
    for (const entry of bssList) {
      const eb = String(entry?.bssid || '').trim().toLowerCase();
      if (!eb || eb === '00:00:00:00:00:00' || seenBss.has(eb)) continue;
      seenBss.add(eb);
      const ef = Number(entry?.centerFreqKhz) || 0;
      const eMap = frequencyKhzToBandAndChannel(ef);
      const ePct = Math.max(0, Math.min(100, Math.round(Number(entry?.linkQuality) || 0)));
      const eRssi =
        typeof entry?.lRssi === 'number' &&
        Number.isInteger(entry.lRssi) &&
        entry.lRssi >= -110 &&
        entry.lRssi <= -10
          ? entry.lRssi
          : Math.round(ePct / 2 - 100);
      nearbyAps.push({
        ssid: typeof entry?.ssid === 'string' && entry.ssid ? entry.ssid : '(Hidden SSID)',
        bssid: eb,
        channel: eMap ? eMap.channel : 36,
        band: eMap ? eMap.band : '5GHz',
        signalPct: ePct,
        rssiDbm: eRssi,
        ...(ef > 0 ? { centerFreqKhz: Math.round(ef) } : {}),
      });
    }

    const macAddress =
      typeof iface?.macAddress === 'string' && iface.macAddress.trim()
        ? iface.macAddress.trim().toLowerCase()
        : null;
    const pnpDeviceId =
      typeof iface?.pnpDeviceId === 'string' && iface.pnpDeviceId.trim()
        ? iface.pnpDeviceId.trim()
        : null;
    const driverVersion =
      typeof iface?.driverVersion === 'string' && iface.driverVersion.trim()
        ? iface.driverVersion.trim()
        : 'Unknown';
    const driverDate =
      typeof iface?.driverDate === 'string' && iface.driverDate.trim()
        ? iface.driverDate.trim()
        : null;
    const driverProvider =
      typeof iface?.driverProvider === 'string' && iface.driverProvider.trim()
        ? iface.driverProvider.trim()
        : null;

    const bandSet = new Set(normalizeSupportedBands(iface?.supportedBands));
    if (connected) bandSet.add(band);
    for (const ap of nearbyAps) {
      if (ap.band === '2.4GHz' || ap.band === '5GHz' || ap.band === '6GHz') {
        bandSet.add(ap.band);
      }
    }
    const supportedBands = ['2.4GHz', '5GHz', '6GHz'].filter((b) => bandSet.has(b));

    return {
      interfaceName,
      adapterName,
      interfaceGuid,
      macAddress,
      pnpDeviceId,
      driverVersion,
      driverDate,
      driverProvider,
      supportedBands,
      state: connected ? 'connected' : String(iface?.state || 'disconnected'),
      connected,
      ssid,
      bssid,
      signalPct,
      rssiDbm,
      rssiSource,
      band,
      channel,
      centerFreqKhz,
      channelWidthMhz,
      radioType,
      phyType: radioType,
      rxRateMbps,
      txRateMbps,
      scanHostTimestamp,
      scanAgeMs,
      nearbyAps,
    };
  });

  const wanted = String(preferredInterface || '').trim().toLowerCase();
  let chosen = null;
  if (wanted) {
    chosen =
      processed.find((p) => p.interfaceName.toLowerCase() === wanted) ||
      processed.find((p) => p.interfaceGuid && p.interfaceGuid.toLowerCase() === wanted) ||
      null;
  }
  if (!chosen) {
    const connectedOnes = processed.filter((p) => p.connected);
    if (connectedOnes.length > 0) {
      connectedOnes.sort((a, b) => {
        const aHasBssid = a.bssid && a.bssid !== '00:00:00:00:00:00' ? 1 : 0;
        const bHasBssid = b.bssid && b.bssid !== '00:00:00:00:00:00' ? 1 : 0;
        if (bHasBssid !== aHasBssid) return bHasBssid - aHasBssid;
        if (b.rssiDbm !== a.rssiDbm) return b.rssiDbm - a.rssiDbm;
        return b.signalPct - a.signalPct;
      });
      chosen = connectedOnes[0];
    } else {
      chosen = processed[0] || null;
    }
  }

  const interfaces = processed.map((p) => ({
    name: p.interfaceName,
    description: p.adapterName,
    state: p.state,
    connected: p.connected,
    ssid: p.ssid,
    bssid: p.bssid,
    signalPct: p.signalPct,
    rssiDbm: p.rssiDbm,
    rssiSource: p.rssiSource,
    radioType: p.radioType,
    band: p.band,
    channel: p.channel,
    centerFreqKhz: p.centerFreqKhz,
    interfaceGuid: p.interfaceGuid,
    macAddress: p.macAddress,
    pnpDeviceId: p.pnpDeviceId,
    driverVersion: p.driverVersion,
    driverDate: p.driverDate,
    driverProvider: p.driverProvider,
    supportedBands: p.supportedBands,
    scanHostTimestamp: p.scanHostTimestamp,
    scanAgeMs: p.scanAgeMs,
  }));

  if (!chosen) {
    return {
      status: {
        ...finalizeWlanInterfaceBlock(createEmptyWlanInterfaceBlock()),
        rssiSource: 'netsh',
        centerFreqKhz: null,
        scanHostTimestamp: null,
        scanAgeMs: null,
        interfaceGuid: null,
        macAddress: null,
        pnpDeviceId: null,
        driverVersion: 'Unknown',
        driverDate: null,
        driverProvider: null,
        supportedBands: [],
      },
      nearbyAps: [],
      interfaces,
      selectedInterfaceName: '',
      selectedInterfaceGuid: null,
      locationPermissionDenied,
    };
  }

  return {
    status: {
      connected: chosen.connected,
      adapterName: chosen.adapterName,
      driverVersion: chosen.driverVersion,
      driverDate: chosen.driverDate,
      driverProvider: chosen.driverProvider,
      interfaceGuid: chosen.interfaceGuid,
      macAddress: chosen.macAddress,
      pnpDeviceId: chosen.pnpDeviceId,
      supportedBands: chosen.supportedBands,
      ssid: chosen.ssid,
      bssid: chosen.bssid,
      signalPct: chosen.signalPct,
      rssiDbm: chosen.rssiDbm,
      rssiSource: chosen.rssiSource,
      band: chosen.band,
      channel: chosen.channel,
      centerFreqKhz: chosen.centerFreqKhz,
      channelWidthMhz: chosen.channelWidthMhz,
      radioType: chosen.radioType,
      phyType: chosen.phyType,
      rxRateMbps: chosen.rxRateMbps,
      txRateMbps: chosen.txRateMbps,
      scanHostTimestamp: chosen.scanHostTimestamp,
      scanAgeMs: chosen.scanAgeMs,
      rawBandText: chosen.band,
    },
    nearbyAps: chosen.nearbyAps,
    interfaces,
    selectedInterfaceName: chosen.interfaceName,
    selectedInterfaceGuid: chosen.interfaceGuid,
    locationPermissionDenied,
  };
}

/**
 * Infers Wi-Fi band ('2.4GHz' | '5GHz' | '6GHz') from explicit netsh Band string or channel number.
 */
export function inferWifiBand(bandText, channel) {
  if (typeof bandText === 'string' && bandText.trim()) {
    const clean = bandText.toLowerCase();
    if (clean.includes('6')) return '6GHz';
    if (clean.includes('5')) return '5GHz';
    if (clean.includes('2.4') || clean.includes('2,4')) return '2.4GHz';
  }
  if (typeof channel === 'number' && Number.isFinite(channel)) {
    if (channel >= 1 && channel <= 14) return '2.4GHz';
    if (channel >= 32 && channel <= 177) return '5GHz';
    if (channel > 177) return '6GHz';
  }
  return '5GHz';
}

/**
 * Infers channel width (20 / 40 / 80 / 160 MHz) from explicit netsh output or PHY/rate heuristics.
 */
export function inferChannelWidthMhz({
  explicitWidthMhz = null,
  band = '5GHz',
  radioType = '',
  rxRateMbps = 0,
  txRateMbps = 0,
  connected = true,
} = {}) {
  if (
    typeof explicitWidthMhz === 'number' &&
    (explicitWidthMhz === 20 ||
      explicitWidthMhz === 40 ||
      explicitWidthMhz === 80 ||
      explicitWidthMhz === 160 ||
      explicitWidthMhz === 320)
  ) {
    return explicitWidthMhz;
  }
  if (!connected) return null;
  const maxRate = Math.max(Number(rxRateMbps) || 0, Number(txRateMbps) || 0);
  const phy = String(radioType || '').toLowerCase();

  if (band === '2.4GHz') {
    if (maxRate >= 300) return 40;
    return maxRate > 0 ? 20 : null;
  }

  if (maxRate >= 1700 || (band === '6GHz' && maxRate >= 1300)) return 160;
  if (maxRate >= 500 || phy.includes('ax') || phy.includes('ac') || phy.includes('be')) {
    return maxRate >= 500 ? 80 : maxRate >= 200 ? 40 : maxRate > 0 ? 20 : null;
  }
  if (maxRate >= 200) return 40;
  return maxRate > 0 ? 20 : null;
}

function createEmptyWlanInterfaceBlock() {
  return {
    interfaceName: '',
    hasOtherFields: false,
    state: '',
    connected: false,
    adapterName: '',
    interfaceGuid: null,
    macAddress: null,
    ssid: '',
    bssid: '',
    signalPct: 0,
    rssiDbm: -100,
    rssiSource: 'netsh',
    band: '5GHz',
    channel: 36,
    channelWidthMhz: null,
    radioType: '',
    phyType: '',
    rxRateMbps: 0,
    txRateMbps: 0,
    rawBandText: '',
    explicitBandText: '',
    parsedChannel: null,
    explicitWidthMhz: null,
  };
}

function finalizeWlanInterfaceBlock(block) {
  const adapterName = block.adapterName || block.interfaceName || '';
  const band = inferWifiBand(
    block.explicitBandText,
    block.parsedChannel ?? block.channel,
  );
  const channelWidthMhz = inferChannelWidthMhz({
    explicitWidthMhz: block.explicitWidthMhz,
    band,
    radioType: block.radioType,
    rxRateMbps: block.rxRateMbps,
    txRateMbps: block.txRateMbps,
    connected: block.connected,
  });
  return {
    connected: block.connected,
    adapterName,
    interfaceGuid: block.interfaceGuid || null,
    macAddress: block.macAddress || null,
    ssid: block.ssid,
    bssid: block.bssid,
    signalPct: block.signalPct,
    rssiDbm: block.rssiDbm,
    rssiSource: 'netsh',
    band,
    channel: block.channel,
    channelWidthMhz,
    radioType: block.radioType,
    phyType: block.phyType,
    rxRateMbps: block.rxRateMbps,
    txRateMbps: block.txRateMbps,
    rawBandText: block.rawBandText,
  };
}

function isRedactedOrEmptyWifiField(value) {
  if (typeof value !== 'string') return true;
  const clean = value.trim().toLowerCase();
  if (!clean) return true;
  return (
    clean === '00:00:00:00:00:00' ||
    clean === '<redacted>' ||
    clean === 'redacted' ||
    clean === 'n/a' ||
    clean === 'none'
  );
}

/**
 * Heuristic detector for Windows 11 24H2+ Location Services blocking SSID/BSSID reads.
 */
export function isLocationPermissionLikelyBlocked(status) {
  if (!status || typeof status !== 'object') return false;
  const isConnectedOrActive =
    status.connected === true || Number(status.signalPct) > 0;
  if (!isConnectedOrActive) return false;
  return (
    isRedactedOrEmptyWifiField(status.ssid) &&
    isRedactedOrEmptyWifiField(status.bssid)
  );
}

/**
 * Strict validator for wireless interface names passed via POST /api/interface.
 * Allows null or empty string (restore auto-selection) or safe 1..128 char adapter names.
 */
export function isValidInterfaceName(name) {
  if (name === null || name === undefined) return true;
  if (typeof name !== 'string') return false;
  const trimmed = name.trim();
  if (trimmed === '') return true;
  if (trimmed.length > 128) return false;
  if (/[\x00-\x1f\x7f]/.test(trimmed)) return false;
  if (/[;&|`$<>^%!"\\]/.test(trimmed)) return false;
  return true;
}

function extractRawWlanInterfaceBlocks(stdout) {
  if (!stdout || typeof stdout !== 'string') return [];

  const rawBlocks = [];
  let current = null;
  const lines = stdout.split(/\r?\n/);

  for (const rawLine of lines) {
    const line = rawLine.trim();
    const sepIdx = line.indexOf(':');
    if (sepIdx <= 0) continue;

    const key = line.slice(0, sepIdx).trim().toLowerCase();
    const val = line.slice(sepIdx + 1).trim();
    if (!key) continue;

    const isInterfaceNameKey =
      key === 'name' || key === '名称' || key === '名稱';

    if (isInterfaceNameKey) {
      if (current && (current.interfaceName || current.hasOtherFields)) {
        rawBlocks.push(current);
        current = null;
      }
      if (!current) {
        current = createEmptyWlanInterfaceBlock();
      }
      if (!current.interfaceName && val) {
        current.interfaceName = val;
      }
      continue;
    }

    if (!current) {
      if (
        /^(?:there (?:is|are) \d+ interface|系统上有\s*\d+\s*个接口|系統上有\s*\d+\s*個介面)/i.test(
          line,
        )
      ) {
        continue;
      }
      current = createEmptyWlanInterfaceBlock();
    }
    current.hasOtherFields = true;

    if (key === 'description' || key === '说明' || key === '描述') {
      if (!current.adapterName && val) current.adapterName = val;
    } else if (key === 'guid') {
      const normalized = normalizeGuidString(val);
      if (normalized) current.interfaceGuid = normalized;
    } else if (
      key === 'physical address' ||
      key === '物理地址' ||
      key === '實體位址'
    ) {
      if (val) current.macAddress = val.toLowerCase();
    } else if (key === 'state' || key === '状态' || key === '狀態') {
      current.state = val;
      const lowerVal = val.toLowerCase();
      if (
        lowerVal === 'connected' ||
        lowerVal.startsWith('connected') ||
        val.includes('已连接') ||
        val.includes('已連線')
      ) {
        current.connected = true;
      } else if (
        lowerVal.includes('disconnected') ||
        val.includes('已断开') ||
        val.includes('已中斷')
      ) {
        current.connected = false;
      }
    } else if (key === 'ssid') {
      current.ssid = val;
    } else if (key === 'bssid' || key === 'ap bssid') {
      current.bssid = val.toLowerCase();
    } else if (key === 'signal' || key === '信号' || key === '訊號') {
      const m = val.match(/(\d+(?:\.\d+)?)\s*%?/);
      if (m) {
        const pct = Math.max(0, Math.min(100, Math.round(Number(m[1]))));
        current.signalPct = pct;
        current.rssiDbm = Math.round(pct / 2 - 100);
      }
    } else if (key === 'channel' || key === '信道' || key === '頻道') {
      const m = val.match(/(\d+)/);
      if (m) {
        current.parsedChannel = Number(m[1]);
        current.channel = current.parsedChannel;
      }
    } else if (
      key === 'channel width' ||
      key === '信道宽度' ||
      key === '頻道寬度'
    ) {
      const m = val.match(/(\d+)/);
      if (m) current.explicitWidthMhz = Number(m[1]);
    } else if (key === 'band' || key === '频段' || key === '頻段') {
      current.explicitBandText = val;
      current.rawBandText = val;
    } else if (
      key === 'radio type' ||
      key === '无线电类型' ||
      key === '無線電類型'
    ) {
      current.radioType = val;
      current.phyType = val;
    } else if (
      key.startsWith('receive rate') ||
      key.includes('接收速率')
    ) {
      const m = val.match(/(\d+(?:\.\d+)?)/);
      if (m) current.rxRateMbps = Math.round(Number(m[1]));
    } else if (
      key.startsWith('transmit rate') ||
      key.includes('传输速率') ||
      key.includes('傳輸速率')
    ) {
      const m = val.match(/(\d+(?:\.\d+)?)/);
      if (m) current.txRateMbps = Math.round(Number(m[1]));
    }
  }

  if (current && (current.interfaceName || current.hasOtherFields)) {
    rawBlocks.push(current);
  }
  return rawBlocks;
}

function chooseWlanInterfaceBlock(rawBlocks, preferredInterface = '') {
  if (!Array.isArray(rawBlocks) || rawBlocks.length === 0) return null;
  const wantedName = String(preferredInterface || '').trim().toLowerCase();
  if (wantedName) {
    const exact = rawBlocks.find(
      (b) => b.interfaceName.trim().toLowerCase() === wantedName,
    );
    if (exact) return exact;
  }
  const connectedBlocks = rawBlocks.filter((b) => b.connected);
  if (connectedBlocks.length > 0) {
    connectedBlocks.sort((a, b) => {
      const aHasBssid =
        a.bssid && a.bssid !== '00:00:00:00:00:00' ? 1 : 0;
      const bHasBssid =
        b.bssid && b.bssid !== '00:00:00:00:00:00' ? 1 : 0;
      if (bHasBssid !== aHasBssid) return bHasBssid - aHasBssid;
      if (b.rssiDbm !== a.rssiDbm) return b.rssiDbm - a.rssiDbm;
      return b.signalPct - a.signalPct;
    });
    return connectedBlocks[0];
  }
  return rawBlocks[0];
}

/**
 * Parses ALL wireless interface blocks from `netsh wlan show interfaces`
 * across EN / zh-CN / zh-TW Windows locales.
 */
export function parseNetshWlanInterfaces(rawOutput) {
  const rawBlocks = extractRawWlanInterfaceBlocks(rawOutput).filter(
    (b) =>
      b.interfaceName ||
      b.adapterName ||
      b.state ||
      b.ssid ||
      b.bssid ||
      b.signalPct > 0,
  );
  return rawBlocks.map((block, idx) => {
    const band = inferWifiBand(
      block.explicitBandText,
      block.parsedChannel ?? block.channel,
    );
    return {
      name: block.interfaceName || block.adapterName || `Wi-Fi ${idx + 1}`,
      description: block.adapterName || block.interfaceName || '',
      state: block.state || (block.connected ? 'connected' : 'disconnected'),
      connected: block.connected,
      ssid: block.ssid,
      bssid: block.bssid,
      signalPct: block.signalPct,
      rssiDbm: block.rssiDbm,
      rssiSource: 'netsh',
      interfaceGuid: block.interfaceGuid || null,
      macAddress: block.macAddress || null,
      radioType: block.radioType,
      band,
      channel: block.channel,
    };
  });
}

/**
 * Parses UTF-8 `netsh wlan show interfaces` stdout across EN / zh-CN / zh-TW Windows locales,
 * isolating multiple wireless adapters and preferring the active connected NIC.
 */
export function parseNetshWlanOutput(
  stdout,
  preferredInterface = process.env.BRIDGE_INTERFACE || '',
) {
  const rawBlocks = extractRawWlanInterfaceBlocks(stdout);
  const chosen = chooseWlanInterfaceBlock(rawBlocks, preferredInterface);
  if (!chosen) {
    return finalizeWlanInterfaceBlock(createEmptyWlanInterfaceBlock());
  }
  return finalizeWlanInterfaceBlock(chosen);
}

/**
 * Parses `netsh wlan show drivers` across EN / zh-CN / zh-TW locales.
 * Gracefully degrades to `{ driverVersion: 'Unknown', driverDescription: '' }` when unavailable.
 */
export function parseNetshDriversOutput(stdout, preferredAdapterName = '') {
  if (!stdout || typeof stdout !== 'string') {
    return {
      driverVersion: 'Unknown',
      driverDescription: '',
      driverProvider: null,
      driverDate: null,
      supportedBands: [],
    };
  }
  const blocks = [];
  let cur = null;

  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;

    if (cur && /(?:2[.,]4|5|6)\s*ghz/i.test(line)) {
      if (/2[.,]4\s*ghz/i.test(line)) cur.bandSet.add('2.4GHz');
      if (/\b5\s*ghz/i.test(line)) cur.bandSet.add('5GHz');
      if (/\b6\s*ghz/i.test(line)) cur.bandSet.add('6GHz');
    }

    const sepIdx = line.indexOf(':');
    if (sepIdx <= 0) continue;
    const key = line.slice(0, sepIdx).trim().toLowerCase();
    const val = line.slice(sepIdx + 1).trim();

    if (
      key === 'interface name' ||
      key === '接口名称' ||
      key === '介面名稱'
    ) {
      if (cur) blocks.push(cur);
      cur = {
        interfaceName: val,
        driver: '',
        version: '',
        provider: '',
        date: '',
        bandSet: new Set(),
      };
    } else {
      if (!cur) {
        cur = {
          interfaceName: '',
          driver: '',
          version: '',
          provider: '',
          date: '',
          bandSet: new Set(),
        };
      }
      if (key === 'driver' || key === '驱动程序' || key === '驅動程式') {
        cur.driver = val;
      } else if (key === 'version' || key === '版本') {
        cur.version = val;
      } else if (key === 'provider' || key === '提供商' || key === '提供者') {
        cur.provider = val;
      } else if (key === 'date' || key === '日期') {
        cur.date = val;
      }
    }
  }
  if (cur) blocks.push(cur);

  if (blocks.length === 0) {
    return {
      driverVersion: 'Unknown',
      driverDescription: '',
      driverProvider: null,
      driverDate: null,
      supportedBands: [],
    };
  }

  const pref = String(preferredAdapterName || '').trim().toLowerCase();
  const matched =
    (pref &&
      blocks.find(
        (b) =>
          b.driver.toLowerCase().includes(pref) ||
          b.interfaceName.toLowerCase() === pref,
      )) ||
    blocks.find((b) => b.version || b.driver) ||
    blocks[0];

  const version = matched.version || '';
  const desc = matched.driver || '';
  const supportedBands = ['2.4GHz', '5GHz', '6GHz'].filter((b) =>
    matched.bandSet.has(b),
  );
  return {
    driverVersion: version || (desc ? desc : 'Unknown'),
    driverDescription: desc,
    driverProvider: matched.provider || null,
    driverDate: matched.date || null,
    supportedBands,
  };
}

/**
 * Parses UTF-8 `netsh wlan show networks mode=bssid` stdout across EN / zh-CN / zh-TW locales
 * into a flat array of nearby visible BSSIDs.
 */
export function parseNetshNetworksOutput(stdout) {
  if (!stdout || typeof stdout !== 'string') return [];

  const aps = [];
  let currentSsid = '';
  let current = null;

  const commitCurrent = () => {
    if (!current || !current.bssid) return;
    const band = inferWifiBand(current.bandText, current.channel);
    aps.push({
      ssid: current.ssid,
      bssid: current.bssid,
      channel: current.channel,
      band,
      signalPct: current.signalPct,
      rssiDbm: Math.round(current.signalPct / 2 - 100),
    });
    current = null;
  };

  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;

    const sepIdx = line.indexOf(':');
    if (sepIdx <= 0) continue;

    const key = line.slice(0, sepIdx).trim().toLowerCase();
    const val = line.slice(sepIdx + 1).trim();

    if (/^ssid\s+\d+/.test(key)) {
      commitCurrent();
      currentSsid = val || '(Hidden SSID)';
    } else if (/^bssid\s+\d+/.test(key)) {
      commitCurrent();
      current = {
        ssid: currentSsid || '(Hidden SSID)',
        bssid: val.toLowerCase(),
        signalPct: 0,
        channel: 36,
        bandText: '',
      };
    } else if (current) {
      if (key === 'signal' || key === '信号' || key === '訊號') {
        const m = val.match(/(\d+(?:\.\d+)?)\s*%?/);
        if (m) {
          current.signalPct = Math.max(0, Math.min(100, Math.round(Number(m[1]))));
        }
      } else if (key === 'channel' || key === '信道' || key === '頻道') {
        const m = val.match(/(\d+)/);
        if (m) {
          current.channel = Number(m[1]);
        }
      } else if (key === 'band' || key === '频段' || key === '頻段') {
        current.bandText = val;
      }
    }
  }

  commitCurrent();
  return aps;
}

/**
 * Extracts active default IPv4 gateway from `route print 0.0.0.0` (lowest metric wins)
 * or `ipconfig` output across EN / zh-CN / zh-TW Windows locales.
 */
export function parseDefaultGatewayOutput(stdout) {
  if (!stdout || typeof stdout !== 'string') return '';

  const routeCandidates = [];
  const lines = stdout.split(/\r?\n/);

  for (const raw of lines) {
    const m = raw.match(
      /^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)/,
    );
    if (m && m[1] !== '0.0.0.0') {
      routeCandidates.push({
        gateway: m[1],
        metric: Number(m[3]) || 9999,
      });
    }
  }

  if (routeCandidates.length > 0) {
    routeCandidates.sort((a, b) => a.metric - b.metric);
    return routeCandidates[0].gateway;
  }

  // Fallback: ipconfig style "Default Gateway . . . . . . . . . : 192.168.1.1"
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (
      /default gateway|默认网关|預設閘道/i.test(line)
    ) {
      const m = line.match(/(\d{1,3}(?:\.\d{1,3}){3})/);
      if (m && m[1] !== '0.0.0.0') {
        return m[1];
      }
      const next = lines[i + 1] || '';
      const mNext = next.match(/^\s*(\d{1,3}(?:\.\d{1,3}){3})\s*$/);
      if (mNext && mNext[1] !== '0.0.0.0') {
        return mNext[1];
      }
    }
  }

  return '';
}

/**
 * Parses Windows `ping -n <count>` reply timings across EN / zh-CN / zh-TW locales
 * (`time=12ms`, `time<1ms`, `时间=12ms`, `时间<1ms`, `時間<1ms`, or TTL fallback lines).
 */
export function parseWindowsPingOutput(stdout, requestedCount = 5) {
  const sent = Math.max(1, Math.floor(Number(requestedCount) || 5));
  const samples = [];

  if (typeof stdout === 'string' && stdout.trim()) {
    for (const line of stdout.split(/\r?\n/)) {
      const explicit = line.match(
        /(?:time|时间|時間)\s*([=<])\s*(\d+(?:\.\d+)?)\s*ms/i,
      );
      if (explicit) {
        const ms = explicit[1] === '<' ? 0.5 : Number(explicit[2]);
        if (Number.isFinite(ms) && ms >= 0) {
          samples.push(ms);
        }
        continue;
      }
      if (/ttl\s*=\s*\d+/i.test(line)) {
        const fallback = line.match(/([=<])\s*(\d+(?:\.\d+)?)\s*ms\b/i);
        if (fallback) {
          const ms = fallback[1] === '<' ? 0.5 : Number(fallback[2]);
          if (Number.isFinite(ms) && ms >= 0) {
            samples.push(ms);
          }
        }
      }
    }
  }

  const received = Math.min(sent, samples.length);
  const lossPct = Number((((sent - received) / sent) * 100).toFixed(1));
  if (received === 0) {
    return {
      sent,
      received: 0,
      lossPct: 100,
      rttMs: null,
      minRttMs: null,
      maxRttMs: null,
      jitterMs: null,
      arpSpikeDropped: false,
      samples: [],
    };
  }

  const used = samples.slice(0, received);
  let steady = used;
  let arpSpikeDropped = false;
  if (used.length >= 3) {
    const restSorted = [...used.slice(1)].sort((a, b) => a - b);
    const mid = Math.floor(restSorted.length / 2);
    const medianRest =
      restSorted.length % 2 === 1
        ? restSorted[mid]
        : (restSorted[mid - 1] + restSorted[mid]) / 2;
    if (medianRest > 0 && used[0] > medianRest * 3) {
      steady = used.slice(1);
      arpSpikeDropped = true;
    }
  }

  const sum = steady.reduce((acc, v) => acc + v, 0);
  const rttMs = Number((sum / steady.length).toFixed(1));
  const minRttMs = Number(Math.min(...steady).toFixed(1));
  const maxRttMs = Number(Math.max(...steady).toFixed(1));

  let diffSum = 0;
  for (let i = 1; i < steady.length; i++) {
    diffSum += Math.abs(steady[i] - steady[i - 1]);
  }
  const jitterMs =
    steady.length > 1 ? Number((diffSum / (steady.length - 1)).toFixed(1)) : 0;

  return {
    sent,
    received,
    lossPct,
    rttMs,
    minRttMs,
    maxRttMs,
    jitterMs,
    arpSpikeDropped,
    samples: steady,
  };
}

/**
 * Standard ITU-T G.107 E-Model (G.711 + standard PLC):
 *   d = RTT/2 + 25 + 2*jitterMs
 *   Id = 0.024*d + (d > 177.3 ? 0.11*(d - 177.3) : 0)
 *   Ie-eff = 95 * lossPct / (lossPct + 10)
 *   R = clamp(93.2 - Id - Ie-eff, 0, 100)
 */
export function computeBridgeVoipMetrics({ rttMs, jitterMs, lossPct }) {
  const rtt = Math.max(0, Number(rttMs) || 0);
  const jitter = Math.max(0, Number(jitterMs) || 0);
  const loss = Math.max(0, Math.min(100, Number(lossPct) || 0));

  const d = rtt / 2 + 25 + 2 * jitter;
  const id = 0.024 * d + (d > 177.3 ? 0.11 * (d - 177.3) : 0);
  const ieEff = (95 * loss) / (loss + 10);
  const rRaw = Math.max(0, Math.min(100, 93.2 - id - ieEff));
  const voipRFactor = Number(rRaw.toFixed(1));

  let mos;
  if (rRaw <= 0) {
    mos = 1.0;
  } else if (rRaw >= 100) {
    mos = 4.5;
  } else {
    mos = 1 + 0.035 * rRaw + 7e-6 * rRaw * (rRaw - 60) * (100 - rRaw);
  }
  const voipMos = Number(Math.max(1.0, Math.min(4.5, mos)).toFixed(2));

  const stabilityScore = Math.max(
    0,
    Math.min(
      100,
      100 -
        Math.max(0, rtt - 15) * 0.35 -
        Math.max(0, jitter - 2) * 1.8 -
        loss * 10,
    ),
  );
  const meetingScore = Math.round(
    Math.max(0, Math.min(100, 0.55 * voipRFactor + 0.45 * stabilityScore)),
  );

  return { voipRFactor, voipMos, meetingScore };
}

/**
 * Computes RFC 3550 exponential jitter, packet loss, average RTT, and ITU-T G.107 VoIP metrics
 * from received UDP G.711 echo samples using nanosecond monotonic transit differences
 * D(i-1, i) = (R_i - R_{i-1}) - (S_i - S_{i-1}) = RTT_i - RTT_{i-1}.
 */
export function computeRfc3550UdpVoipStats(receivedSamples, sentCount) {
  const sent = Math.max(1, Math.floor(Number(sentCount) || 1));
  const raw = Array.isArray(receivedSamples) ? receivedSamples : [];

  const deduped = [];
  const seenSeq = new Set();
  let hasSeq = false;
  for (const s of raw) {
    if (!s || typeof s.rttMs !== 'number' || !Number.isFinite(s.rttMs)) continue;
    if (typeof s.seq === 'number' && Number.isInteger(s.seq)) {
      hasSeq = true;
      if (s.seq < 0 || s.seq >= sent || seenSeq.has(s.seq)) continue;
      seenSeq.add(s.seq);
    }
    deduped.push(s);
  }

  if (hasSeq) {
    deduped.sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0));
  }

  const valid = deduped.slice(0, sent);
  const received = valid.length;
  const lossPct = Number((((sent - received) / sent) * 100).toFixed(1));

  if (received === 0) {
    return {
      sent,
      received: 0,
      rttMs: null,
      jitterMs: null,
      lossPct: 100,
      voipRFactor: 0,
      voipMos: 1.0,
      meetingScore: 0,
    };
  }

  let rttSum = 0;
  let rfcJitter = 0;
  for (let i = 0; i < received; i++) {
    const curr = valid[i];
    const rtt = Math.max(0, curr.rttMs);
    rttSum += rtt;
    if (i > 0) {
      const prev = valid[i - 1];
      let dMs;
      if (
        typeof curr.sendNs === 'bigint' &&
        typeof curr.recvNs === 'bigint' &&
        typeof prev.sendNs === 'bigint' &&
        typeof prev.recvNs === 'bigint'
      ) {
        const diffNs =
          curr.recvNs - prev.recvNs - (curr.sendNs - prev.sendNs);
        dMs = Number(diffNs) / 1e6;
      } else if (
        typeof curr.sendMs === 'number' &&
        typeof curr.recvMs === 'number' &&
        typeof prev.sendMs === 'number' &&
        typeof prev.recvMs === 'number'
      ) {
        dMs = curr.recvMs - prev.recvMs - (curr.sendMs - prev.sendMs);
      } else {
        dMs = rtt - Math.max(0, prev.rttMs);
      }
      rfcJitter = rfcJitter + (Math.abs(dMs) - rfcJitter) / 16;
    }
  }

  const rttMs = Number((rttSum / received).toFixed(1));
  const jitterMs = Number(rfcJitter.toFixed(2));
  const eModel = computeBridgeVoipMetrics({ rttMs, jitterMs, lossPct });

  return {
    sent,
    received,
    rttMs,
    jitterMs,
    lossPct,
    ...eModel,
  };
}

const WLAN_WORKER_PREFIX = '__AIRPULSE_WLAN_JSON__:';
const WLAN_WORKER_INIT_TIMEOUT_MS = 5500;
const WLAN_WORKER_QUERY_TIMEOUT_MS = 2200;

// Plaintext embedded PowerShell + C# wlanapi.dll worker (zero external files, plaintext stdin loop).
const POWERSHELL_WLAN_WORKER_SCRIPT = [
  '& {',
  '  $ErrorActionPreference = "Stop"',
  '  [Console]::InputEncoding = [System.Text.Encoding]::UTF8',
  '  [Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
  '  if ($ExecutionContext.SessionState.LanguageMode -ne "FullLanguage") {',
  `    [Console]::WriteLine("${WLAN_WORKER_PREFIX}" + '{"ok":false,"error":"constrained_language_mode"}')`,
  '    exit 0',
  '  }',
  '  $csharp = @\'',
  'using System;',
  'using System.Collections.Generic;',
  'using System.Net.NetworkInformation;',
  'using System.Runtime.InteropServices;',
  'using System.Text;',
  'using Microsoft.Win32;',
  'public static class AirPulseWlanNative {',
  '    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]',
  '    public struct WLAN_INTERFACE_INFO {',
  '        public Guid InterfaceGuid;',
  '        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]',
  '        public string strInterfaceDescription;',
  '        public int isState;',
  '    }',
  '    [StructLayout(LayoutKind.Sequential)]',
  '    public struct DOT11_SSID {',
  '        public uint uSSIDLength;',
  '        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]',
  '        public byte[] ucSSID;',
  '    }',
  '    [StructLayout(LayoutKind.Sequential)]',
  '    public struct WLAN_RATE_SET {',
  '        public uint uRateSetLength;',
  '        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 126)]',
  '        public ushort[] usRateSet;',
  '    }',
  '    [StructLayout(LayoutKind.Sequential)]',
  '    public struct WLAN_BSS_ENTRY {',
  '        public DOT11_SSID dot11Ssid;',
  '        public uint uPhyId;',
  '        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]',
  '        public byte[] dot11Bssid;',
  '        public int dot11BssType;',
  '        public int dot11BssPhyType;',
  '        public int lRssi;',
  '        public uint uLinkQuality;',
  '        public byte bInRegDomain;',
  '        public ushort usBeaconPeriod;',
  '        public ulong ullTimestamp;',
  '        public ulong ullHostTimestamp;',
  '        public ushort usCapabilityInformation;',
  '        public uint ulChCenterFrequency;',
  '        public WLAN_RATE_SET wlanRateSet;',
  '        public uint ulIeOffset;',
  '        public uint ulIeSize;',
  '    }',
  '    [StructLayout(LayoutKind.Sequential)]',
  '    public struct WLAN_ASSOCIATION_ATTRIBUTES {',
  '        public DOT11_SSID dot11Ssid;',
  '        public int dot11BssType;',
  '        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]',
  '        public byte[] dot11Bssid;',
  '        public int dot11PhyType;',
  '        public uint uDot11PhyIndex;',
  '        public uint wlanSignalQuality;',
  '        public uint ulRxRate;',
  '        public uint ulTxRate;',
  '    }',
  '    [StructLayout(LayoutKind.Sequential)]',
  '    public struct WLAN_SECURITY_ATTRIBUTES {',
  '        public int bSecurityEnabled;',
  '        public int bOneXEnabled;',
  '        public int dot11AuthAlgorithm;',
  '        public int dot11CipherAlgorithm;',
  '    }',
  '    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]',
  '    public struct WLAN_CONNECTION_ATTRIBUTES {',
  '        public int isState;',
  '        public int wlanConnectionMode;',
  '        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]',
  '        public string strProfileName;',
  '        public WLAN_ASSOCIATION_ATTRIBUTES wlanAssociationAttributes;',
  '        public WLAN_SECURITY_ATTRIBUTES wlanSecurityAttributes;',
  '    }',
  '    [DllImport("wlanapi.dll")]',
  '    private static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved, out uint pdwNegotiatedVersion, out IntPtr phClientHandle);',
  '    [DllImport("wlanapi.dll")]',
  '    private static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);',
  '    [DllImport("wlanapi.dll")]',
  '    private static extern void WlanFreeMemory(IntPtr pMemory);',
  '    [DllImport("wlanapi.dll")]',
  '    private static extern uint WlanEnumInterfaces(IntPtr hClientHandle, IntPtr pReserved, out IntPtr ppInterfaceList);',
  '    [DllImport("wlanapi.dll")]',
  '    private static extern uint WlanQueryInterface(IntPtr hClientHandle, ref Guid pInterfaceGuid, int OpCode, IntPtr pReserved, out uint pdwDataSize, out IntPtr ppData, out int pWlanOpcodeValueType);',
  '    [DllImport("wlanapi.dll")]',
  '    private static extern uint WlanGetNetworkBssList(IntPtr hClientHandle, ref Guid pInterfaceGuid, IntPtr pDot11Ssid, int dot11BssType, bool bSecurityEnabled, IntPtr pReserved, out IntPtr ppWlanBssList);',
  '    [DllImport("wlanapi.dll")]',
  '    private static extern uint WlanScan(IntPtr hClientHandle, ref Guid pInterfaceGuid, IntPtr pDot11Ssid, IntPtr pIeData, IntPtr pReserved);',
  '    private sealed class RegMeta {',
  '        public long FetchedTicks;',
  '        public string PnpDeviceId = "";',
  '        public string DriverVersion = "";',
  '        public string DriverDate = "";',
  '        public string DriverProvider = "";',
  '    }',
  '    private sealed class NicMeta {',
  '        public string Name = "";',
  '        public string MacAddress = "";',
  '    }',
  '    private static IntPtr _handle = IntPtr.Zero;',
  '    private static uint _negotiatedVersion = 0;',
  '    private static readonly Dictionary<string, RegMeta> _regCache = new Dictionary<string, RegMeta>(StringComparer.OrdinalIgnoreCase);',
  '    private static Dictionary<string, NicMeta> _nicCache = new Dictionary<string, NicMeta>(StringComparer.OrdinalIgnoreCase);',
  '    private static long _nicCacheTicks = 0;',
  '    private static string Esc(string s) {',
  '        if (string.IsNullOrEmpty(s)) return "";',
  '        StringBuilder sb = new StringBuilder(s.Length + 8);',
  '        for (int i = 0; i < s.Length; i++) {',
  '            char c = s[i];',
  '            if (c == \'\\\\\') sb.Append("\\\\\\\\");',
  '            else if (c == \'"\') sb.Append("\\\\\\"");',
  '            else if (c == \'\\r\') sb.Append("\\\\r");',
  '            else if (c == \'\\n\') sb.Append("\\\\n");',
  '            else if (c == \'\\t\') sb.Append("\\\\t");',
  '            else if (c < 0x20) sb.Append("\\\\u").Append(((int)c).ToString("x4"));',
  '            else sb.Append(c);',
  '        }',
  '        return sb.ToString();',
  '    }',
  '    private static string FormatMac(byte[] b) {',
  '        if (b == null || b.Length < 6) return "";',
  '        return string.Format("{0:x2}:{1:x2}:{2:x2}:{3:x2}:{4:x2}:{5:x2}", b[0], b[1], b[2], b[3], b[4], b[5]);',
  '    }',
  '    private static string DecodeSsid(DOT11_SSID s) {',
  '        if (s.ucSSID == null || s.uSSIDLength == 0) return "";',
  '        int len = (int)Math.Min(s.uSSIDLength, (uint)s.ucSSID.Length);',
  '        return Encoding.UTF8.GetString(s.ucSSID, 0, len).TrimEnd(\'\\0\');',
  '    }',
  '    private static Dictionary<string, NicMeta> GetNicMap() {',
  '        long now = Environment.TickCount;',
  '        if (_nicCacheTicks != 0 && (unchecked(now - _nicCacheTicks)) < 60000 && _nicCache.Count > 0) return _nicCache;',
  '        var map = new Dictionary<string, NicMeta>(StringComparer.OrdinalIgnoreCase);',
  '        try {',
  '            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces()) {',
  '                string id = (nic.Id ?? "").Trim().Trim(\'{\', \'}\').ToLowerInvariant();',
  '                if (id.Length == 0) continue;',
  '                byte[] pb = null;',
  '                try { pb = nic.GetPhysicalAddress().GetAddressBytes(); } catch {}',
  '                string mac = (pb != null && pb.Length == 6) ? FormatMac(pb) : "";',
  '                map[id] = new NicMeta { Name = nic.Name ?? "", MacAddress = mac };',
  '            }',
  '        } catch {}',
  '        _nicCache = map;',
  '        _nicCacheTicks = now == 0 ? 1 : now;',
  '        return map;',
  '    }',
  '    private static RegMeta GetRegMeta(string guidLower) {',
  '        long nowTicks = DateTime.UtcNow.Ticks;',
  '        RegMeta cached;',
  '        if (_regCache.TryGetValue(guidLower, out cached) && (nowTicks - cached.FetchedTicks) < 600000000L) return cached;',
  '        RegMeta meta = new RegMeta { FetchedTicks = nowTicks };',
  '        try {',
  '            using (var baseKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}", false)) {',
  '                if (baseKey != null) {',
  '                    foreach (var subName in baseKey.GetSubKeyNames()) {',
  '                        if (subName.Length != 4) continue;',
  '                        try {',
  '                            using (var sk = baseKey.OpenSubKey(subName, false)) {',
  '                                if (sk == null) continue;',
  '                                string netId = Convert.ToString(sk.GetValue("NetCfgInstanceId", "")) ?? "";',
  '                                string normId = netId.Trim().Trim(\'{\', \'}\').ToLowerInvariant();',
  '                                if (!string.Equals(normId, guidLower, StringComparison.OrdinalIgnoreCase)) continue;',
  '                                string matching = Convert.ToString(sk.GetValue("MatchingDeviceId", "")) ?? "";',
  '                                string devInst = Convert.ToString(sk.GetValue("DeviceInstanceID", "")) ?? "";',
  '                                meta.PnpDeviceId = !string.IsNullOrEmpty(matching) ? matching : devInst;',
  '                                meta.DriverVersion = Convert.ToString(sk.GetValue("DriverVersion", "")) ?? "";',
  '                                meta.DriverDate = Convert.ToString(sk.GetValue("DriverDate", "")) ?? "";',
  '                                meta.DriverProvider = Convert.ToString(sk.GetValue("ProviderName", "")) ?? "";',
  '                                break;',
  '                            }',
  '                        } catch {}',
  '                    }',
  '                }',
  '            }',
  '        } catch {}',
  '        _regCache[guidLower] = meta;',
  '        return meta;',
  '    }',
  '    public static string Init() {',
  '        int szBss = Marshal.SizeOf(typeof(WLAN_BSS_ENTRY));',
  '        int szIface = Marshal.SizeOf(typeof(WLAN_INTERFACE_INFO));',
  '        if (szBss != 360 || szIface != 532) {',
  '            return "{\\"ok\\":false,\\"error\\":\\"struct_size_mismatch\\",\\"sizeofBssEntry\\":" + szBss + ",\\"sizeofInterfaceInfo\\":" + szIface + "}";',
  '        }',
  '        if (_handle != IntPtr.Zero) {',
  '            return "{\\"ok\\":true,\\"sizeofBssEntry\\":" + szBss + ",\\"sizeofInterfaceInfo\\":" + szIface + ",\\"negotiatedVersion\\":" + _negotiatedVersion + "}";',
  '        }',
  '        uint rc = WlanOpenHandle(2, IntPtr.Zero, out _negotiatedVersion, out _handle);',
  '        if (rc != 0) {',
  '            bool denied = (rc == 5);',
  '            return "{\\"ok\\":false,\\"error\\":\\"wlan_open_failed\\",\\"win32Error\\":" + rc + ",\\"locationPermissionDenied\\":" + (denied ? "true" : "false") + ",\\"sizeofBssEntry\\":" + szBss + ",\\"sizeofInterfaceInfo\\":" + szIface + "}";',
  '        }',
  '        return "{\\"ok\\":true,\\"sizeofBssEntry\\":" + szBss + ",\\"sizeofInterfaceInfo\\":" + szIface + ",\\"negotiatedVersion\\":" + _negotiatedVersion + "}";',
  '    }',
  '    public static void Close() {',
  '        if (_handle != IntPtr.Zero) {',
  '            try { WlanCloseHandle(_handle, IntPtr.Zero); } catch {}',
  '            _handle = IntPtr.Zero;',
  '        }',
  '    }',
  '    public static string TriggerScan(string guidText) {',
  '        if (_handle == IntPtr.Zero) {',
  '            string initRes = Init();',
  '            if (_handle == IntPtr.Zero) return initRes;',
  '        }',
  '        IntPtr listPtr = IntPtr.Zero;',
  '        Guid targetGuid = Guid.Empty;',
  '        bool hasTarget = !string.IsNullOrEmpty(guidText) && Guid.TryParse(guidText.Trim(\'{\', \'}\'), out targetGuid);',
  '        uint rc = WlanEnumInterfaces(_handle, IntPtr.Zero, out listPtr);',
  '        if (rc != 0) {',
  '            bool denied = (rc == 5);',
  '            return "{\\"ok\\":false,\\"error\\":\\"enum_failed\\",\\"win32Error\\":" + rc + ",\\"locationPermissionDenied\\":" + (denied ? "true" : "false") + "}";',
  '        }',
  '        try {',
  '            if (listPtr == IntPtr.Zero) return "{\\"ok\\":false,\\"error\\":\\"no_interfaces\\"}";',
  '            int count = Marshal.ReadInt32(listPtr, 0);',
  '            if (count <= 0) return "{\\"ok\\":false,\\"error\\":\\"no_interfaces\\"}";',
  '            Guid chosen = Guid.Empty;',
  '            bool found = false;',
  '            for (int i = 0; i < count; i++) {',
  '                IntPtr itemPtr = IntPtr.Add(listPtr, 8 + i * 532);',
  '                var info = (WLAN_INTERFACE_INFO)Marshal.PtrToStructure(itemPtr, typeof(WLAN_INTERFACE_INFO));',
  '                if (hasTarget && info.InterfaceGuid == targetGuid) { chosen = info.InterfaceGuid; found = true; break; }',
  '                if (!found && info.isState == 1) { chosen = info.InterfaceGuid; found = true; }',
  '                if (i == 0 && chosen == Guid.Empty) chosen = info.InterfaceGuid;',
  '            }',
  '            if (chosen == Guid.Empty) return "{\\"ok\\":false,\\"error\\":\\"no_interfaces\\"}";',
  '            uint src = WlanScan(_handle, ref chosen, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);',
  '            bool scanDenied = (src == 5);',
  '            return "{\\"ok\\":" + (src == 0 ? "true" : "false") + ",\\"win32Error\\":" + src + ",\\"locationPermissionDenied\\":" + (scanDenied ? "true" : "false") + ",\\"interfaceGuid\\":\\"" + chosen.ToString("D").ToLowerInvariant() + "\\"}";',
  '        } finally {',
  '            if (listPtr != IntPtr.Zero) WlanFreeMemory(listPtr);',
  '        }',
  '    }',
  '    public static string QueryAll() {',
  '        if (_handle == IntPtr.Zero) {',
  '            string initRes = Init();',
  '            if (_handle == IntPtr.Zero) return initRes;',
  '        }',
  '        int szBss = Marshal.SizeOf(typeof(WLAN_BSS_ENTRY));',
  '        int szIface = Marshal.SizeOf(typeof(WLAN_INTERFACE_INFO));',
  '        if (szBss != 360 || szIface != 532) {',
  '            return "{\\"ok\\":false,\\"error\\":\\"struct_size_mismatch\\",\\"sizeofBssEntry\\":" + szBss + ",\\"sizeofInterfaceInfo\\":" + szIface + "}";',
  '        }',
  '        IntPtr listPtr = IntPtr.Zero;',
  '        uint rc = WlanEnumInterfaces(_handle, IntPtr.Zero, out listPtr);',
  '        if (rc != 0) {',
  '            bool denied = (rc == 5);',
  '            return "{\\"ok\\":false,\\"error\\":\\"enum_failed\\",\\"win32Error\\":" + rc + ",\\"locationPermissionDenied\\":" + (denied ? "true" : "false") + ",\\"sizeofBssEntry\\":" + szBss + ",\\"sizeofInterfaceInfo\\":" + szIface + "}";',
  '        }',
  '        try {',
  '            var nicMap = GetNicMap();',
  '            bool anyDenied = false;',
  '            uint firstErr = 0;',
  '            StringBuilder sb = new StringBuilder(4096);',
  '            sb.Append("{\\"ok\\":true,\\"sizeofBssEntry\\":").Append(szBss).Append(",\\"sizeofInterfaceInfo\\":").Append(szIface).Append(",\\"interfaces\\":[");',
  '            int count = listPtr != IntPtr.Zero ? Marshal.ReadInt32(listPtr, 0) : 0;',
  '            for (int i = 0; i < count; i++) {',
  '                if (i > 0) sb.Append(",");',
  '                IntPtr itemPtr = IntPtr.Add(listPtr, 8 + i * 532);',
  '                var info = (WLAN_INTERFACE_INFO)Marshal.PtrToStructure(itemPtr, typeof(WLAN_INTERFACE_INFO));',
  '                Guid g = info.InterfaceGuid;',
  '                string guidLower = g.ToString("D").ToLowerInvariant();',
  '                NicMeta nm; nicMap.TryGetValue(guidLower, out nm);',
  '                RegMeta rm = GetRegMeta(guidLower);',
  '                string name = (nm != null && !string.IsNullOrEmpty(nm.Name)) ? nm.Name : (info.strInterfaceDescription ?? "");',
  '                string mac = (nm != null) ? nm.MacAddress : "";',
  '                bool connected = (info.isState == 1);',
  '                string ssid = ""; string bssid = ""; int phyType = 0; uint signalPct = 0; uint rxKbps = 0; uint txKbps = 0;',
  '                if (connected) {',
  '                    uint dataSize = 0; IntPtr connPtr = IntPtr.Zero; int opType = 0;',
  '                    uint qrc = WlanQueryInterface(_handle, ref g, 7, IntPtr.Zero, out dataSize, out connPtr, out opType);',
  '                    if (qrc == 5) { anyDenied = true; if (firstErr == 0) firstErr = 5; }',
  '                    if (qrc == 0 && connPtr != IntPtr.Zero) {',
  '                        try {',
  '                            if (dataSize >= 604) {',
  '                                var conn = (WLAN_CONNECTION_ATTRIBUTES)Marshal.PtrToStructure(connPtr, typeof(WLAN_CONNECTION_ATTRIBUTES));',
  '                                var a = conn.wlanAssociationAttributes;',
  '                                ssid = DecodeSsid(a.dot11Ssid);',
  '                                bssid = FormatMac(a.dot11Bssid);',
  '                                phyType = a.dot11PhyType;',
  '                                signalPct = a.wlanSignalQuality;',
  '                                rxKbps = a.ulRxRate;',
  '                                txKbps = a.ulTxRate;',
  '                            }',
  '                        } finally { WlanFreeMemory(connPtr); }',
  '                    }',
  '                }',
  '                sb.Append("{\\"interfaceGuid\\":\\"").Append(Esc(guidLower)).Append("\\"");',
  '                sb.Append(",\\"name\\":\\"").Append(Esc(name)).Append("\\"");',
  '                sb.Append(",\\"description\\":\\"").Append(Esc(info.strInterfaceDescription ?? "")).Append("\\"");',
  '                sb.Append(",\\"state\\":\\"").Append(connected ? "connected" : "disconnected").Append("\\"");',
  '                sb.Append(",\\"connected\\":").Append(connected ? "true" : "false");',
  '                sb.Append(",\\"macAddress\\":\\"").Append(Esc(mac)).Append("\\"");',
  '                sb.Append(",\\"pnpDeviceId\\":\\"").Append(Esc(rm.PnpDeviceId)).Append("\\"");',
  '                sb.Append(",\\"driverVersion\\":\\"").Append(Esc(rm.DriverVersion)).Append("\\"");',
  '                sb.Append(",\\"driverDate\\":\\"").Append(Esc(rm.DriverDate)).Append("\\"");',
  '                sb.Append(",\\"driverProvider\\":\\"").Append(Esc(rm.DriverProvider)).Append("\\"");',
  '                sb.Append(",\\"ssid\\":\\"").Append(Esc(ssid)).Append("\\"");',
  '                sb.Append(",\\"bssid\\":\\"").Append(Esc(bssid)).Append("\\"");',
  '                sb.Append(",\\"phyType\\":").Append(phyType);',
  '                sb.Append(",\\"signalPct\\":").Append(signalPct);',
  '                sb.Append(",\\"rxRateKbps\\":").Append(rxKbps);',
  '                sb.Append(",\\"txRateKbps\\":").Append(txKbps);',
  '                sb.Append(",\\"bssList\\":[");',
  '                IntPtr bssPtr = IntPtr.Zero;',
  '                uint brc = WlanGetNetworkBssList(_handle, ref g, IntPtr.Zero, 3, false, IntPtr.Zero, out bssPtr);',
  '                if (brc == 5) { anyDenied = true; if (firstErr == 0) firstErr = 5; }',
  '                if (brc == 0 && bssPtr != IntPtr.Zero) {',
  '                    try {',
  '                        uint totalSize = (uint)Marshal.ReadInt32(bssPtr, 0);',
  '                        uint bssCount = (uint)Marshal.ReadInt32(bssPtr, 4);',
  '                        int emitted = 0;',
  '                        for (uint j = 0; j < bssCount && emitted < 128; j++) {',
  '                            ulong entryOff = 8UL + (ulong)j * 360UL;',
  '                            if (entryOff + 360UL > (ulong)totalSize) break;',
  '                            IntPtr ePtr = IntPtr.Add(bssPtr, (int)entryOff);',
  '                            var e = (WLAN_BSS_ENTRY)Marshal.PtrToStructure(ePtr, typeof(WLAN_BSS_ENTRY));',
  '                            string ebssid = FormatMac(e.dot11Bssid);',
  '                            string essid = DecodeSsid(e.dot11Ssid);',
  '                            string ieB64 = "";',
  '                            if (!string.IsNullOrEmpty(bssid) && string.Equals(ebssid, bssid, StringComparison.OrdinalIgnoreCase)) {',
  '                                if (e.ulIeSize > 0 && e.ulIeSize <= 65536 && e.ulIeOffset >= 360 && entryOff + (ulong)e.ulIeOffset + (ulong)e.ulIeSize <= (ulong)totalSize) {',
  '                                    byte[] ieBuf = new byte[e.ulIeSize];',
  '                                    Marshal.Copy(IntPtr.Add(ePtr, (int)e.ulIeOffset), ieBuf, 0, (int)e.ulIeSize);',
  '                                    ieB64 = Convert.ToBase64String(ieBuf);',
  '                                }',
  '                            }',
  '                            if (emitted > 0) sb.Append(",");',
  '                            sb.Append("{\\"ssid\\":\\"").Append(Esc(essid)).Append("\\"");',
  '                            sb.Append(",\\"bssid\\":\\"").Append(Esc(ebssid)).Append("\\"");',
  '                            sb.Append(",\\"lRssi\\":").Append(e.lRssi);',
  '                            sb.Append(",\\"linkQuality\\":").Append(e.uLinkQuality);',
  '                            sb.Append(",\\"phyType\\":").Append(e.dot11BssPhyType);',
  '                            sb.Append(",\\"centerFreqKhz\\":").Append(e.ulChCenterFrequency);',
  '                            sb.Append(",\\"hostTimestamp\\":\\"").Append(e.ullHostTimestamp.ToString()).Append("\\"");',
  '                            if (ieB64.Length > 0) sb.Append(",\\"ieBase64\\":\\"").Append(ieB64).Append("\\"");',
  '                            sb.Append("}");',
  '                            emitted++;',
  '                        }',
  '                    } finally { WlanFreeMemory(bssPtr); }',
  '                }',
  '                sb.Append("]}");',
  '            }',
  '            sb.Append("],\\"locationPermissionDenied\\":").Append(anyDenied ? "true" : "false").Append(",\\"win32Error\\":").Append(firstErr).Append("}");',
  '            return sb.ToString();',
  '        } finally {',
  '            if (listPtr != IntPtr.Zero) WlanFreeMemory(listPtr);',
  '        }',
  '    }',
  '}',
  "'@",
  '  Add-Type -TypeDefinition $csharp -Language CSharp',
  '  $initJson = [AirPulseWlanNative]::Init()',
  `  [Console]::WriteLine("${WLAN_WORKER_PREFIX}" + $initJson)`,
  '  try {',
  '    while (($line = [Console]::In.ReadLine()) -ne $null) {',
  '      if ([string]::IsNullOrWhiteSpace($line)) { continue }',
  '      $trimmed = $line.Trim()',
  '      if ($trimmed -eq "quit" -or $trimmed -eq \'{"cmd":"quit"}\') { break }',
  '      try {',
  '        $req = $trimmed | ConvertFrom-Json',
  '        $cmd = [string]$req.cmd',
  '        if ($cmd -eq "quit") { break }',
  '        elseif ($cmd -eq "query") {',
  `          [Console]::WriteLine("${WLAN_WORKER_PREFIX}" + [AirPulseWlanNative]::QueryAll())`,
  '        }',
  '        elseif ($cmd -eq "scan") {',
  '          $g = if ($req.interfaceGuid) { [string]$req.interfaceGuid } else { "" }',
  `          [Console]::WriteLine("${WLAN_WORKER_PREFIX}" + [AirPulseWlanNative]::TriggerScan($g))`,
  '        }',
  '        else {',
  `          [Console]::WriteLine("${WLAN_WORKER_PREFIX}" + '{"ok":false,"error":"unknown_cmd"}')`,
  '        }',
  '      } catch {',
  `        [Console]::WriteLine("${WLAN_WORKER_PREFIX}" + '{"ok":false,"error":"worker_cmd_exception"}')`,
  '      }',
  '    }',
  '  } finally {',
  '    [AirPulseWlanNative]::Close()',
  '  }',
  '}',
  '',
  '',
].join('\n');

const nativeWlanState = {
  proc: null,
  pid: null,
  readyPromise: null,
  queue: Promise.resolve(),
  stdoutBuf: '',
  pendingResolve: null,
  pendingReject: null,
  pendingTimer: null,
  circuitBroken: false,
  fallbackReason: null,
  sizeofBssEntry: null,
  sizeofInterfaceInfo: null,
  initCount: 0,
  queryCount: 0,
  lastQueryMs: null,
};

function resolvePowerShellExecutable() {
  const sysRoot = process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows';
  const candidate = path.join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  try {
    if (existsSync(candidate)) return candidate;
  } catch {
    // fallback
  }
  return 'powershell.exe';
}

function clearPendingWorkerCommand(err) {
  if (nativeWlanState.pendingTimer) {
    clearTimeout(nativeWlanState.pendingTimer);
    nativeWlanState.pendingTimer = null;
  }
  const rej = nativeWlanState.pendingReject;
  nativeWlanState.pendingResolve = null;
  nativeWlanState.pendingReject = null;
  if (rej && err) {
    rej(err);
  }
}

function tearDownWorkerProcess({ tripCircuit = false, reason = null } = {}) {
  const proc = nativeWlanState.proc;
  nativeWlanState.proc = null;
  nativeWlanState.pid = null;
  nativeWlanState.readyPromise = null;
  nativeWlanState.stdoutBuf = '';
  if (tripCircuit) {
    nativeWlanState.circuitBroken = true;
    nativeWlanState.fallbackReason = reason || nativeWlanState.fallbackReason || 'native_worker_error';
  }
  clearPendingWorkerCommand(new Error(reason || 'native_worker_closed'));
  if (proc) {
    try {
      proc.stdin?.end();
    } catch {
      // ignore
    }
    try {
      if (!proc.killed) proc.kill();
    } catch {
      // ignore
    }
  }
}

function handleWorkerStdoutChunk(chunk) {
  nativeWlanState.stdoutBuf += chunk;
  let nlIdx;
  while ((nlIdx = nativeWlanState.stdoutBuf.indexOf('\n')) >= 0) {
    const rawLine = nativeWlanState.stdoutBuf.slice(0, nlIdx).replace(/\r$/, '');
    nativeWlanState.stdoutBuf = nativeWlanState.stdoutBuf.slice(nlIdx + 1);
    const markerIdx = rawLine.indexOf(WLAN_WORKER_PREFIX);
    if (markerIdx < 0) continue;
    const jsonText = rawLine.slice(markerIdx + WLAN_WORKER_PREFIX.length).trim();
    if (!nativeWlanState.pendingResolve) continue;
    if (nativeWlanState.pendingTimer) {
      clearTimeout(nativeWlanState.pendingTimer);
      nativeWlanState.pendingTimer = null;
    }
    const res = nativeWlanState.pendingResolve;
    const rej = nativeWlanState.pendingReject;
    nativeWlanState.pendingResolve = null;
    nativeWlanState.pendingReject = null;
    try {
      res(JSON.parse(jsonText));
    } catch {
      rej?.(new Error('invalid_worker_json'));
    }
  }
}

function ensureNativeWlanWorkerStarted() {
  if (process.platform !== 'win32') {
    nativeWlanState.fallbackReason = 'non_windows';
    return Promise.reject(new Error('non_windows'));
  }
  if (nativeWlanState.circuitBroken) {
    return Promise.reject(new Error(nativeWlanState.fallbackReason || 'circuit_broken'));
  }
  if (nativeWlanState.readyPromise) {
    return nativeWlanState.readyPromise;
  }

  nativeWlanState.initCount += 1;
  const readyPromise = new Promise((resolve, reject) => {
    let settled = false;
    const finishOk = (initPayload) => {
      if (settled) return;
      settled = true;
      resolve(initPayload);
    };
    const finishErr = (reason) => {
      if (settled) return;
      settled = true;
      tearDownWorkerProcess({ tripCircuit: true, reason });
      reject(new Error(reason));
    };

    let proc;
    try {
      proc = spawn(
        resolvePowerShellExecutable(),
        ['-NoProfile', '-NoLogo', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', '-'],
        { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true },
      );
    } catch {
      finishErr('powershell_spawn_failed');
      return;
    }

    nativeWlanState.proc = proc;
    nativeWlanState.pid = proc.pid || null;
    nativeWlanState.stdoutBuf = '';

    nativeWlanState.pendingResolve = (payload) => {
      if (!payload || payload.ok !== true) {
        const reason =
          payload?.locationPermissionDenied || Number(payload?.win32Error) === 5
            ? 'location_permission_denied'
            : String(payload?.error || 'native_init_failed');
        finishErr(reason);
        return;
      }
      if (
        Number(payload.sizeofBssEntry) !== 360 ||
        Number(payload.sizeofInterfaceInfo) !== 532
      ) {
        finishErr('struct_size_mismatch');
        return;
      }
      nativeWlanState.sizeofBssEntry = Number(payload.sizeofBssEntry);
      nativeWlanState.sizeofInterfaceInfo = Number(payload.sizeofInterfaceInfo);
      nativeWlanState.fallbackReason = null;
      finishOk(payload);
    };
    nativeWlanState.pendingReject = (err) => {
      finishErr(err instanceof Error ? err.message : 'native_init_failed');
    };
    nativeWlanState.pendingTimer = setTimeout(() => {
      finishErr('native_init_timeout');
    }, WLAN_WORKER_INIT_TIMEOUT_MS);

    proc.stdout.setEncoding('utf8');
    proc.stdout.on('data', handleWorkerStdoutChunk);
    proc.stderr.resume();
    proc.on('error', () => finishErr('powershell_process_error'));
    proc.on('exit', () => {
      if (nativeWlanState.proc === proc) {
        nativeWlanState.proc = null;
        nativeWlanState.pid = null;
        nativeWlanState.readyPromise = null;
        clearPendingWorkerCommand(new Error('worker_exited'));
      }
      if (!settled) {
        finishErr('worker_exited_during_init');
      }
    });

    try {
      proc.stdin.write(POWERSHELL_WLAN_WORKER_SCRIPT.replace(/\r\n/g, '\n'));
    } catch {
      finishErr('worker_stdin_write_failed');
    }
  });

  nativeWlanState.readyPromise = readyPromise;
  return readyPromise;
}

function sendNativeWorkerCommand(cmdObj, timeoutMs = WLAN_WORKER_QUERY_TIMEOUT_MS) {
  const run = async () => {
    await ensureNativeWlanWorkerStarted();
    const proc = nativeWlanState.proc;
    if (!proc || !proc.stdin || proc.killed || proc.stdin.destroyed) {
      throw new Error('worker_unavailable');
    }
    const t0 = performance.now();
    const result = await new Promise((resolve, reject) => {
      nativeWlanState.pendingResolve = resolve;
      nativeWlanState.pendingReject = reject;
      nativeWlanState.pendingTimer = setTimeout(() => {
        tearDownWorkerProcess({ tripCircuit: true, reason: 'native_query_timeout' });
      }, timeoutMs);
      try {
        proc.stdin.write(`${JSON.stringify(cmdObj)}\n`);
      } catch {
        tearDownWorkerProcess({ tripCircuit: true, reason: 'worker_stdin_write_failed' });
      }
    });
    if (cmdObj.cmd === 'query') {
      nativeWlanState.queryCount += 1;
      nativeWlanState.lastQueryMs = Number((performance.now() - t0).toFixed(2));
    }
    return result;
  };
  const next = nativeWlanState.queue.then(run, run);
  nativeWlanState.queue = next.catch(() => {});
  return next;
}

/**
 * Returns diagnostic snapshot of the lazy persistent Windows wlanapi.dll worker.
 */
export function getNativeWlanWorkerStats() {
  return {
    running: Boolean(nativeWlanState.proc && !nativeWlanState.proc.killed),
    workerPid: nativeWlanState.pid,
    circuitBroken: nativeWlanState.circuitBroken,
    fallbackReason: nativeWlanState.fallbackReason,
    sizeofBssEntry: nativeWlanState.sizeofBssEntry,
    sizeofInterfaceInfo: nativeWlanState.sizeofInterfaceInfo,
    initCount: nativeWlanState.initCount,
    queryCount: nativeWlanState.queryCount,
    lastQueryMs: nativeWlanState.lastQueryMs,
  };
}

/**
 * Cleanly closes the persistent wlanapi.dll PowerShell worker and waits for process exit.
 */
export function shutdownNativeWlanWorker() {
  const proc = nativeWlanState.proc;
  nativeWlanState.proc = null;
  nativeWlanState.pid = null;
  nativeWlanState.readyPromise = null;
  nativeWlanState.stdoutBuf = '';
  clearPendingWorkerCommand(new Error('worker_shutdown'));
  if (!proc) return Promise.resolve();

  return new Promise((resolve) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      resolve();
    };
    const killTimer = setTimeout(() => {
      try {
        if (!proc.killed) proc.kill();
      } catch {
        // ignore
      }
      finish();
    }, 800);
    proc.once('exit', () => {
      clearTimeout(killTimer);
      finish();
    });
    try {
      if (proc.stdin && !proc.stdin.destroyed) {
        proc.stdin.write('{"cmd":"quit"}\n');
        proc.stdin.end();
      } else {
        proc.kill();
      }
    } catch {
      try {
        proc.kill();
      } catch {
        // ignore
      }
      clearTimeout(killTimer);
      finish();
    }
  });
}

/**
 * Lazily queries Windows Native Wi-Fi (wlanapi.dll) and normalizes real lRssi, 6 GHz center
 * frequency, IE channel width, ullHostTimestamp, and non-admin adapter hardware fingerprint.
 */
export async function queryNativeWlan(preferredInterface = '') {
  const raw = await sendNativeWorkerCommand({ cmd: 'query' }, WLAN_WORKER_QUERY_TIMEOUT_MS);
  if (!raw || raw.ok !== true) {
    const reason =
      raw?.locationPermissionDenied || Number(raw?.win32Error) === 5
        ? 'location_permission_denied'
        : String(raw?.error || 'native_query_failed');
    if (raw?.error === 'struct_size_mismatch') {
      tearDownWorkerProcess({ tripCircuit: true, reason: 'struct_size_mismatch' });
    }
    const err = new Error(reason);
    err.locationPermissionDenied = Boolean(
      raw?.locationPermissionDenied || Number(raw?.win32Error) === 5,
    );
    err.win32Error = raw?.win32Error ?? null;
    throw err;
  }
  const normalized = normalizeNativeWlanSnapshot(raw, {
    preferredInterface,
    nowMs: Date.now(),
  });
  if (!normalized) {
    throw new Error('native_normalize_failed');
  }
  return {
    ...normalized,
    sizeofBssEntry: Number(raw.sizeofBssEntry) || nativeWlanState.sizeofBssEntry,
    sizeofInterfaceInfo: Number(raw.sizeofInterfaceInfo) || nativeWlanState.sizeofInterfaceInfo,
  };
}

/**
 * Triggers an asynchronous WlanScan via the persistent Windows wlanapi.dll worker.
 */
export async function triggerNativeWlanScan(interfaceGuid = '') {
  const raw = await sendNativeWorkerCommand(
    { cmd: 'scan', interfaceGuid: String(interfaceGuid || '') },
    WLAN_WORKER_QUERY_TIMEOUT_MS,
  );
  return {
    ok: Boolean(raw?.ok),
    win32Error: raw?.win32Error ?? null,
    locationPermissionDenied: Boolean(
      raw?.locationPermissionDenied || Number(raw?.win32Error) === 5,
    ),
    interfaceGuid: raw?.interfaceGuid || null,
  };
}

function queryWindowsNetshRaw() {
  return new Promise((resolve, reject) => {
    execFile(
      'cmd.exe',
      ['/d', '/s', '/c', 'chcp 65001 >nul && netsh wlan show interfaces'],
      { encoding: 'utf8', timeout: 3000, windowsHide: true },
      (err, stdout, stderr) => {
        if (err && !stdout) {
          reject(new Error(stderr || err.message || 'netsh invocation failed'));
          return;
        }
        resolve(stdout || '');
      },
    );
  });
}

async function queryWindowsNetsh(preferredInterface = '') {
  const stdout = await queryWindowsNetshRaw();
  const rawBlocks = extractRawWlanInterfaceBlocks(stdout);
  const chosenBlock = chooseWlanInterfaceBlock(rawBlocks, preferredInterface);
  const status = chosenBlock
    ? finalizeWlanInterfaceBlock(chosenBlock)
    : finalizeWlanInterfaceBlock(createEmptyWlanInterfaceBlock());
  const interfaces = parseNetshWlanInterfaces(stdout);
  const selectedInterfaceName =
    chosenBlock?.interfaceName || status.adapterName || '';
  return { status, interfaces, selectedInterfaceName };
}

let cachedDriverInfo = { fetchedAt: 0, value: { driverVersion: 'Unknown', driverDescription: '' } };

function queryWindowsDriverInfo(adapterName = '') {
  const now = Date.now();
  if (now - cachedDriverInfo.fetchedAt < 60_000 && cachedDriverInfo.value) {
    return Promise.resolve(cachedDriverInfo.value);
  }
  return new Promise((resolve) => {
    execFile(
      'cmd.exe',
      ['/d', '/s', '/c', 'chcp 65001 >nul && netsh wlan show drivers'],
      { encoding: 'utf8', timeout: 2500, windowsHide: true },
      (err, stdout) => {
        if (err && !stdout) {
          resolve({ driverVersion: 'Unknown', driverDescription: '' });
          return;
        }
        const parsed = parseNetshDriversOutput(stdout || '', adapterName);
        cachedDriverInfo = { fetchedAt: Date.now(), value: parsed };
        resolve(parsed);
      },
    );
  });
}

function queryWindowsNearbyAps() {
  return new Promise((resolve) => {
    execFile(
      'cmd.exe',
      ['/d', '/s', '/c', 'chcp 65001 >nul && netsh wlan show networks mode=bssid'],
      { encoding: 'utf8', timeout: 3500, windowsHide: true },
      (err, stdout) => {
        if (err && !stdout) {
          resolve([]);
          return;
        }
        resolve(parseNetshNetworksOutput(stdout || ''));
      },
    );
  });
}

function queryWindowsDefaultGateway() {
  return new Promise((resolve) => {
    execFile(
      'cmd.exe',
      ['/d', '/s', '/c', 'chcp 65001 >nul && route print 0.0.0.0'],
      { encoding: 'buffer', timeout: 2500, windowsHide: true },
      (err, stdoutBuf) => {
        const text = decodeConsoleBuffer(stdoutBuf);
        const gw = parseDefaultGatewayOutput(text);
        if (gw || (err && !text)) {
          if (gw) {
            resolve(gw);
            return;
          }
        }
        execFile(
          'cmd.exe',
          ['/d', '/s', '/c', 'chcp 65001 >nul && ipconfig'],
          { encoding: 'buffer', timeout: 2500, windowsHide: true },
          (_err2, ipBuf) => {
            resolve(parseDefaultGatewayOutput(decodeConsoleBuffer(ipBuf)));
          },
        );
      },
    );
  });
}

async function queryNativeIcmpPing(target, count = 5, fast = false, signal = null) {
  if (signal?.aborted) {
    return {
      ok: false,
      aborted: true,
      protocol: 'ICMP',
      target,
      sent: count,
      received: 0,
      lossPct: 100,
      rttMs: null,
      minRttMs: null,
      maxRttMs: null,
      jitterMs: null,
    };
  }
  if (fast && count > 1) {
    let combined = '';
    for (let i = 0; i < count; i++) {
      if (signal?.aborted) {
        return {
          ok: false,
          aborted: true,
          protocol: 'ICMP',
          target,
          sent: count,
          received: 0,
          lossPct: 100,
          rttMs: null,
          minRttMs: null,
          maxRttMs: null,
          jitterMs: null,
        };
      }
      const out = await new Promise((resolve) => {
        let settled = false;
        let child = null;
        const onAbort = () => {
          if (settled) return;
          settled = true;
          try {
            child?.kill();
          } catch {
            // ignore
          }
          resolve('');
        };
        signal?.addEventListener('abort', onAbort, { once: true });
        child = execFile(
          'ping',
          ['-n', '1', '-w', '800', target],
          { encoding: 'buffer', timeout: 1400, windowsHide: true },
          (_err, stdoutBuf) => {
            signal?.removeEventListener('abort', onAbort);
            if (settled) return;
            settled = true;
            resolve(decodeConsoleBuffer(stdoutBuf));
          },
        );
      });
      if (signal?.aborted) {
        return {
          ok: false,
          aborted: true,
          protocol: 'ICMP',
          target,
          sent: count,
          received: 0,
          lossPct: 100,
          rttMs: null,
          minRttMs: null,
          maxRttMs: null,
          jitterMs: null,
        };
      }
      combined += out + '\n';
      if (i < count - 1) {
        await new Promise((r) => {
          let done = false;
          let t = null;
          const onAbort = () => {
            if (done) return;
            done = true;
            if (t) clearTimeout(t);
            r();
          };
          signal?.addEventListener('abort', onAbort, { once: true });
          t = setTimeout(() => {
            signal?.removeEventListener('abort', onAbort);
            if (!done) {
              done = true;
              r();
            }
          }, 120);
        });
      }
    }
    const parsed = parseWindowsPingOutput(combined, count);
    return {
      ok: parsed.received > 0,
      protocol: 'ICMP',
      target,
      sent: parsed.sent,
      received: parsed.received,
      lossPct: parsed.lossPct,
      rttMs: parsed.rttMs,
      minRttMs: parsed.minRttMs,
      maxRttMs: parsed.maxRttMs,
      jitterMs: parsed.jitterMs,
      ...(parsed.received === 0 ? { error: 'ICMP request timed out' } : {}),
    };
  }
  return new Promise((resolve) => {
    let settled = false;
    let child = null;
    const onAbort = () => {
      if (settled) return;
      settled = true;
      try {
        child?.kill();
      } catch {
        // ignore
      }
      resolve({
        ok: false,
        aborted: true,
        protocol: 'ICMP',
        target,
        sent: count,
        received: 0,
        lossPct: 100,
        rttMs: null,
        minRttMs: null,
        maxRttMs: null,
        jitterMs: null,
      });
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    child = execFile(
      'ping',
      ['-n', String(count), '-w', '1500', target],
      { encoding: 'buffer', timeout: count * 1800 + 2500, windowsHide: true },
      (err, stdoutBuf, stderrBuf) => {
        signal?.removeEventListener('abort', onAbort);
        if (settled) return;
        settled = true;
        const stdoutText = decodeConsoleBuffer(stdoutBuf);
        const stderrText = decodeConsoleBuffer(stderrBuf);
        const parsed = parseWindowsPingOutput(stdoutText, count);
        resolve({
          ok: parsed.received > 0,
          protocol: 'ICMP',
          target,
          sent: parsed.sent,
          received: parsed.received,
          lossPct: parsed.lossPct,
          rttMs: parsed.rttMs,
          minRttMs: parsed.minRttMs,
          maxRttMs: parsed.maxRttMs,
          jitterMs: parsed.jitterMs,
          ...(parsed.received === 0 && (err || stderrText)
            ? { error: stderrText.trim() || 'ICMP request timed out' }
            : {}),
        });
      },
    );
  });
}

/**
 * Native UDP G.711 Echo Responder (caller binds to 127.0.0.1 by default,
 * or 0.0.0.0 only when LAN target mode is explicitly enabled).
 * Mirrors 160-byte APV1 probes back to the sender with receive timestamp.
 */
export function createUdpEchoServer(createSocketFn = dgram.createSocket) {
  const socket = createSocketFn('udp4');
  socket.on('message', (msg, rinfo) => {
    let reply = msg;
    if (msg.length >= 28 && msg.toString('ascii', 0, 4) === 'APV1') {
      reply = Buffer.from(msg);
      reply.writeBigUInt64BE(process.hrtime.bigint(), 20);
    }
    socket.send(reply, rinfo.port, rinfo.address, () => {});
  });
  return socket;
}

/**
 * Runs a real 160-byte / 20ms (50 pps) G.711 UDP voice probe stream against target:port
 * using nanosecond monotonic clock `process.hrtime.bigint()` to eliminate 15.6ms timer jitter.
 * @param {{ target: string; port?: number; durationMs?: number; createSocketFn?: (type: string) => any; signal?: AbortSignal | null }} opts
 */
export function runUdpVoipProbe({
  target,
  port = DEFAULT_UDP_PORT,
  durationMs = 2000,
  createSocketFn = dgram.createSocket,
  signal = null,
}) {
  const clampedDuration = Math.max(400, Math.min(5000, Math.floor(Number(durationMs) || 2000)));
  const clampedPort = Math.max(1, Math.min(65535, Math.floor(Number(port) || DEFAULT_UDP_PORT)));
  const totalPackets = Math.max(10, Math.min(250, Math.round(clampedDuration / G711_INTERVAL_MS)));
  const tailWaitMs = clampedDuration <= 600 ? 120 : 220;

  if (signal?.aborted) {
    return Promise.resolve({
      ok: false,
      aborted: true,
      protocol: 'UDP-G711',
      target,
      port: clampedPort,
      sent: totalPackets,
      received: 0,
      rttMs: null,
      jitterMs: null,
      lossPct: 100,
      voipRFactor: 0,
      voipMos: 1.0,
      meetingScore: 0,
    });
  }

  return new Promise((resolve) => {
    const client = createSocketFn('udp4');
    const receivedSamples = [];
    const seenSeq = new Set();
    const sentAtNsMap = new Map();
    let closed = false;
    let sendTimer = null;
    let tailTimer = null;
    let seq = 0;

    const finish = (errMsg, aborted = false) => {
      if (closed) return;
      closed = true;
      signal?.removeEventListener('abort', onAbort);
      if (sendTimer) clearInterval(sendTimer);
      if (tailTimer) clearTimeout(tailTimer);
      try {
        client.close();
      } catch {
        // Ignore close error
      }
      const stats = computeRfc3550UdpVoipStats(receivedSamples, totalPackets);
      resolve({
        ok: !aborted && stats.received > 0,
        ...(aborted ? { aborted: true } : {}),
        protocol: 'UDP-G711',
        target,
        port: clampedPort,
        sent: stats.sent,
        received: stats.received,
        rttMs: stats.rttMs,
        jitterMs: stats.jitterMs,
        lossPct: stats.lossPct,
        voipRFactor: stats.voipRFactor,
        voipMos: stats.voipMos,
        meetingScore: stats.meetingScore,
        ...(stats.received === 0 && !aborted ? { error: errMsg || 'No UDP echo replies received' } : {}),
      });
    };

    const onAbort = () => finish('Aborted', true);
    signal?.addEventListener('abort', onAbort, { once: true });

    client.on('error', (err) => {
      finish(err instanceof Error ? err.message : 'UDP probe socket error');
    });

    client.on('message', (msg) => {
      if (closed) return;
      if (msg.length < 20 || msg.toString('ascii', 0, 4) !== 'APV1') return;
      const pktSeq = msg.readUInt32BE(8);
      if (pktSeq < 0 || pktSeq >= totalPackets || seenSeq.has(pktSeq)) return;
      seenSeq.add(pktSeq);
      const recvNs = process.hrtime.bigint();
      const sendNs = sentAtNsMap.get(pktSeq) ?? msg.readBigUInt64BE(12);
      const rttMs = Math.max(0.01, Number(recvNs - sendNs) / 1e6);
      receivedSamples.push({ seq: pktSeq, sendNs, recvNs, rttMs });
      if (seq >= totalPackets && seenSeq.size >= totalPackets) {
        finish();
      }
    });

    const sendNext = () => {
      if (closed) return;
      if (seq >= totalPackets) {
        if (sendTimer) {
          clearInterval(sendTimer);
          sendTimer = null;
        }
        if (seenSeq.size >= totalPackets) {
          finish();
        } else {
          tailTimer = setTimeout(() => finish(), tailWaitMs);
        }
        return;
      }
      const curSeq = seq;
      const sendNs = process.hrtime.bigint();
      sentAtNsMap.set(curSeq, sendNs);
      const pkt = Buffer.alloc(G711_PACKET_BYTES, 0x7f); // G.711 mu-law silence fill
      pkt.write('APV1', 0, 4, 'ascii');
      pkt.writeUInt32BE(curSeq, 8);
      pkt.writeBigUInt64BE(sendNs, 12);
      pkt.writeBigUInt64BE(0n, 20);
      seq += 1;
      client.send(pkt, clampedPort, target, (err) => {
        if (err && seq === 1) {
          finish(err.message);
        }
      });
    };

    client.bind(0, () => {
      if (closed) return;
      sendNext();
      sendTimer = setInterval(sendNext, G711_INTERVAL_MS);
    });
  });
}

function buildMockInterfaces() {
  const phase = Math.floor(Date.now() / 1500) % 4;
  const pct = 82 + phase;
  return [
    {
      name: 'Wi-Fi',
      description: 'Intel(R) Wi-Fi 6E AX211 160MHz (Simulated)',
      state: 'connected',
      connected: true,
      ssid: 'AirPulse-Corp-5G',
      bssid: 'a4:2b:8c:10:44:9a',
      signalPct: pct,
      rssiDbm: Math.round(pct / 2 - 100),
      rssiSource: 'wlanapi',
      radioType: '802.11ax',
      band: '5GHz',
      channel: 36,
      centerFreqKhz: 5180000,
      interfaceGuid: '11111111-2222-3333-4444-555555555551',
      macAddress: '00:11:22:33:44:51',
      pnpDeviceId: 'PCI\\VEN_8086&DEV_2725',
      driverVersion: '23.60.1.2',
      driverProvider: 'Intel Corporation',
      driverDate: '05-14-2025',
      supportedBands: ['2.4GHz', '5GHz', '6GHz'],
    },
    {
      name: 'Wi-Fi 2',
      description: 'MediaTek Wi-Fi 6E MT7902 Wireless LAN Card (Simulated)',
      state: 'connected',
      connected: true,
      ssid: 'AirPulse-Lab-6G',
      bssid: 'c8:3a:35:88:11:99',
      signalPct: 74,
      rssiDbm: -63,
      rssiSource: 'wlanapi',
      radioType: '802.11ax',
      band: '6GHz',
      channel: 37,
      centerFreqKhz: 6135000,
      interfaceGuid: '11111111-2222-3333-4444-555555555552',
      macAddress: '00:11:22:33:44:52',
      pnpDeviceId: 'PCI\\VEN_14C3&DEV_7902',
      driverVersion: '3.3.0.1045',
      driverProvider: 'MediaTek, Inc.',
      driverDate: '11-15-2024',
      supportedBands: ['2.4GHz', '5GHz', '6GHz'],
    },
  ];
}

function buildMockWifiStatus(selectedInterfaceName = null) {
  const nowMs = Date.now();
  const phase = Math.floor(nowMs / 1500) % 4;
  const pct = 82 + phase; // 82..85% -> -59..-57 dBm
  const mockHostTs = String(BigInt(Math.floor(nowMs)) * 10000n + FILETIME_EPOCH_OFFSET_100NS);
  const nearbyAps = [
    {
      ssid: 'AirPulse-Corp-5G',
      bssid: 'a4:2b:8c:10:44:9a',
      channel: 36,
      band: '5GHz',
      signalPct: pct,
      rssiDbm: Math.round(pct / 2 - 100),
    },
    {
      ssid: 'Neighbor-Guest-5G',
      bssid: 'c8:3a:35:88:11:02',
      channel: 36,
      band: '5GHz',
      signalPct: 58,
      rssiDbm: -71,
    },
    {
      ssid: 'Suite1802-Office',
      bssid: 'd4:68:4d:21:9c:40',
      channel: 36,
      band: '5GHz',
      signalPct: 46,
      rssiDbm: -77,
    },
    {
      ssid: 'Floor17-Upstairs',
      bssid: 'b0:95:75:44:12:ee',
      channel: 149,
      band: '5GHz',
      signalPct: 64,
      rssiDbm: -68,
    },
    {
      ssid: 'IoT-Legacy-24G',
      bssid: '90:9a:4a:77:01:3f',
      channel: 1,
      band: '2.4GHz',
      signalPct: 70,
      rssiDbm: -65,
    },
  ];
  const wanted = String(selectedInterfaceName || '').trim().toLowerCase();
  if (wanted === 'wi-fi 2') {
    return {
      connected: true,
      adapterName: 'MediaTek Wi-Fi 6E MT7902 Wireless LAN Card (Simulated)',
      driverVersion: '3.3.0.1045',
      driverProvider: 'MediaTek, Inc.',
      driverDate: '11-15-2024',
      interfaceGuid: '11111111-2222-3333-4444-555555555552',
      macAddress: '00:11:22:33:44:52',
      pnpDeviceId: 'PCI\\VEN_14C3&DEV_7902',
      supportedBands: ['2.4GHz', '5GHz', '6GHz'],
      ssid: 'AirPulse-Lab-6G',
      bssid: 'c8:3a:35:88:11:99',
      signalPct: 74,
      rssiDbm: -63,
      rssiSource: 'wlanapi',
      band: '6GHz',
      channel: 37,
      centerFreqKhz: 6135000,
      channelWidthMhz: 160,
      radioType: '802.11ax',
      phyType: '802.11ax',
      rxRateMbps: 2402,
      txRateMbps: 1921,
      scanHostTimestamp: mockHostTs,
      scanAgeMs: 420,
      nativeFallbackReason: null,
      defaultGateway: '192.168.1.1',
      nearbyAps,
    };
  }
  return {
    connected: true,
    adapterName: 'Intel(R) Wi-Fi 6E AX211 160MHz (Simulated)',
    driverVersion: '23.60.1.2',
    driverProvider: 'Intel Corporation',
    driverDate: '05-14-2025',
    interfaceGuid: '11111111-2222-3333-4444-555555555551',
    macAddress: '00:11:22:33:44:51',
    pnpDeviceId: 'PCI\\VEN_8086&DEV_2725',
    supportedBands: ['2.4GHz', '5GHz', '6GHz'],
    ssid: 'AirPulse-Corp-5G',
    bssid: 'a4:2b:8c:10:44:9a',
    signalPct: pct,
    rssiDbm: Math.round(pct / 2 - 100),
    rssiSource: 'wlanapi',
    band: '5GHz',
    channel: 36,
    centerFreqKhz: 5180000,
    channelWidthMhz: 80,
    radioType: '802.11ax',
    phyType: '802.11ax',
    rxRateMbps: 866 + phase * 40,
    txRateMbps: 720 + phase * 30,
    scanHostTimestamp: mockHostTs,
    scanAgeMs: 420,
    nativeFallbackReason: null,
    defaultGateway: '192.168.1.1',
    nearbyAps,
  };
}

export function getLanIpv4Addresses() {
  const nets = networkInterfaces();
  const addrs = [];
  for (const entries of Object.values(nets)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (entry.family === 'IPv4' && !entry.internal && entry.address) {
        addrs.push(entry.address);
      }
    }
  }
  return addrs;
}

export function isSelfOrLoopbackTarget(target, lanIps = getLanIpv4Addresses()) {
  const h = String(target || '')
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '');
  if (!h) return false;
  if (
    h === 'localhost' ||
    h === '127.0.0.1' ||
    h === '0.0.0.0' ||
    h === '::1' ||
    /^127\./.test(h)
  ) {
    return true;
  }
  return Array.isArray(lanIps) && lanIps.some((ip) => ip.toLowerCase() === h);
}

export function probeTargetTcpPing({
  target,
  port = DEFAULT_BRIDGE_PORT,
  timeoutMs = 1500,
  httpRequestFn = http.request,
}) {
  const clampedTimeout = Math.max(200, Math.min(5000, Math.floor(Number(timeoutMs) || 1500)));
  return new Promise((resolve) => {
    let settled = false;
    const t0 = performance.now();
    let timer = null;
    let req = null;

    const finish = (ok, rttMs = null) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (req && !req.destroyed) {
        try {
          req.destroy();
        } catch {
          // ignore
        }
      }
      resolve({ ok, rttMs });
    };

    timer = setTimeout(() => finish(false, null), clampedTimeout);

    try {
      req = httpRequestFn(
        {
          hostname: target,
          port,
          path: `/health?_t=${Date.now()}`,
          method: 'GET',
          timeout: clampedTimeout,
        },
        (res) => {
          res.resume();
          res.on('end', () => {
            const ok = res.statusCode === 200;
            const rttMs = ok ? Math.max(1, Math.round(performance.now() - t0)) : null;
            finish(ok, rttMs);
          });
        },
      );
      req.on('timeout', () => finish(false, null));
      req.on('error', () => finish(false, null));
      req.end();
    } catch {
      finish(false, null);
    }
  });
}

export function probeTargetUdpHealth({
  target,
  port = DEFAULT_UDP_PORT,
  count = 3,
  timeoutMs = 1500,
  createSocketFn = dgram.createSocket,
}) {
  const totalPackets = Math.max(1, Math.min(5, Math.floor(Number(count) || 3)));
  const clampedTimeout = Math.max(250, Math.min(5000, Math.floor(Number(timeoutMs) || 1500)));
  const clampedPort = Math.max(1, Math.min(65535, Math.floor(Number(port) || DEFAULT_UDP_PORT)));

  return new Promise((resolve) => {
    let client;
    try {
      client = createSocketFn('udp4');
    } catch {
      resolve({ ok: false, udpReachable: false, rttMs: null, sent: totalPackets, received: 0 });
      return;
    }

    const rtts = [];
    const seenSeq = new Set();
    let closed = false;
    let overallTimer = null;
    let sendTimer = null;
    let seq = 0;

    const finish = () => {
      if (closed) return;
      closed = true;
      if (overallTimer) clearTimeout(overallTimer);
      if (sendTimer) clearInterval(sendTimer);
      try {
        client.close();
      } catch {
        // ignore
      }
      const received = rtts.length;
      const ok = received > 0;
      const rttMs = ok
        ? Math.max(1, Math.round(rtts.reduce((s, v) => s + v, 0) / received))
        : null;
      resolve({
        ok,
        udpReachable: ok,
        rttMs,
        sent: totalPackets,
        received,
      });
    };

    overallTimer = setTimeout(finish, clampedTimeout);

    client.on('error', () => {
      finish();
    });

    client.on('message', (msg) => {
      if (msg.length < 20 || msg.toString('ascii', 0, 4) !== 'APV1') return;
      const pktSeq = msg.readUInt32BE(8);
      if (seenSeq.has(pktSeq)) return;
      seenSeq.add(pktSeq);
      const sentTs = msg.readDoubleBE(12);
      const rtt = Math.max(0.1, performance.now() - sentTs);
      rtts.push(rtt);
      if (rtts.length >= totalPackets) {
        finish();
      }
    });

    const sendOne = () => {
      if (closed) return;
      if (seq >= totalPackets) {
        if (sendTimer) {
          clearInterval(sendTimer);
          sendTimer = null;
        }
        return;
      }
      const pkt = Buffer.alloc(G711_PACKET_BYTES, 0x7f);
      pkt.write('APV1', 0, 4, 'ascii');
      pkt.writeUInt32BE(seq, 8);
      pkt.writeDoubleBE(performance.now(), 12);
      pkt.writeDoubleBE(0, 20);
      seq += 1;
      client.send(pkt, clampedPort, target, (err) => {
        if (err && seq === 1) {
          finish();
        }
      });
    };

    client.bind(0, () => {
      sendOne();
      if (totalPackets > 1) {
        sendTimer = setInterval(sendOne, 35);
      }
    });
  });
}

export async function probeTargetHealth({
  target,
  tcpPort = DEFAULT_BRIDGE_PORT,
  udpPort = DEFAULT_UDP_PORT,
  timeoutMs = 1500,
  lanIps = getLanIpv4Addresses(),
  tcpProbeFn = probeTargetTcpPing,
  udpProbeFn = probeTargetUdpHealth,
}) {
  const cleanTarget = String(target || '').trim();
  const isLoopback = isSelfOrLoopbackTarget(cleanTarget, lanIps);

  const [tcpRes, udpRes] = await Promise.all([
    tcpProbeFn({ target: cleanTarget, port: tcpPort, timeoutMs }),
    udpProbeFn({ target: cleanTarget, port: udpPort, count: 3, timeoutMs }),
  ]);

  return {
    ok: true,
    target: cleanTarget,
    isLoopback,
    tcpOk: Boolean(tcpRes?.ok),
    tcpRttMs: tcpRes?.ok && typeof tcpRes.rttMs === 'number' ? tcpRes.rttMs : null,
    udpOk: Boolean(udpRes?.ok),
    udpReachable: Boolean(udpRes?.ok),
    udpRttMs: udpRes?.ok && typeof udpRes.rttMs === 'number' ? udpRes.rttMs : null,
    checkedAt: Date.now(),
  };
}

function attachRequestAbortController(req, res) {
  const controller = new AbortController();
  let responseSent = false;
  const abortIfPending = () => {
    if (responseSent || res.writableEnded || controller.signal.aborted) return;
    controller.abort();
  };
  req.on('close', () => {
    if (req.method === 'GET' && !req.complete) {
      abortIfPending();
    } else if (!responseSent && !res.writableEnded && req.socket?.destroyed) {
      abortIfPending();
    }
  });
  req.on('aborted', abortIfPending);
  res.on('close', () => {
    if (!responseSent && !res.writableEnded) {
      abortIfPending();
    }
  });
  return {
    signal: controller.signal,
    markResponseSent: () => {
      responseSent = true;
    },
  };
}

/**
 * @param {{ mock?: boolean; token?: string; allowedOrigins?: string[]; probeTargetHealthFn?: (input: { target: string }) => any; nativeQueryFn?: (preferredInterface?: string) => Promise<any>; nativeScanFn?: (interfaceGuid?: string) => Promise<any>; nowFn?: () => number; listenMode?: 'lan-target' | 'loopback'; runtimeMode?: 'exe' | 'node'; instanceId?: string; port?: number; udpPort?: number }} [opts]
 */
export function createBridgeServer({
  mock = false,
  token = '',
  allowedOrigins = [],
  probeTargetHealthFn,
  nativeQueryFn,
  nativeScanFn,
  nowFn = () => Date.now(),
  listenMode = 'loopback',
  runtimeMode = detectRuntimeMode(),
  instanceId = BRIDGE_INSTANCE_ID,
  port = DEFAULT_BRIDGE_PORT,
  udpPort = DEFAULT_UDP_PORT,
} = {}) {
  const activeToken = token
    ? normalizePairingToken(token)
    : normalizePairingToken(generatePairingCode());
  const formattedToken = formatPairingToken(activeToken);
  const effectiveAllowedOrigins = [
    ...allowedOrigins,
    ...parseAllowedOriginsFromArgsAndEnv([], process.env),
  ];
  const rateLimitBuckets = new Map();
  let inFlightWifiStatus = null;
  let wifiStatusCache = { fetchedAt: 0, payload: null };
  let gatewayCache = { fetchedAt: 0, fingerprint: '', value: '' };
  let sampleSeq = 0;
  let activeInterfaceOverride = (process.env.BRIDGE_INTERFACE || '').trim() || null;

  // Active-probe / WlanScan mutual exclusion & cooldown state
  let activeLocalProbeCount = 0;
  let lastLocalProbeEndedAt = 0;
  let clientProbeLeaseUntil = 0;
  let lastWlanScanTriggeredAt = 0;

  const beginLocalProbe = () => {
    activeLocalProbeCount += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      activeLocalProbeCount = Math.max(0, activeLocalProbeCount - 1);
      lastLocalProbeEndedAt = nowFn();
    };
  };

  const evaluateScanSuppression = () => {
    const now = nowFn();
    if (activeLocalProbeCount > 0) return 'active_probe_mutex';
    if (lastLocalProbeEndedAt > 0 && now - lastLocalProbeEndedAt < LOCAL_PROBE_COOLDOWN_MS) {
      return 'active_probe_mutex';
    }
    if (now < clientProbeLeaseUntil) return 'active_probe_mutex';
    if (lastWlanScanTriggeredAt > 0 && now - lastWlanScanTriggeredAt < MIN_WLAN_SCAN_INTERVAL_MS) {
      return 'scan_cooldown';
    }
    return null;
  };

  const resolveCachedGateway = async (fingerprint) => {
    const now = nowFn();
    if (
      gatewayCache.value &&
      gatewayCache.fingerprint === fingerprint &&
      now - gatewayCache.fetchedAt < 10_000
    ) {
      return gatewayCache.value;
    }
    const gw = await queryWindowsDefaultGateway();
    gatewayCache = { fetchedAt: nowFn(), fingerprint, value: gw };
    return gw;
  };

  const readAvailableInterfaces = async () => {
    if (mock && !nativeQueryFn) {
      const interfaces = buildMockInterfaces();
      const autoSelectedName = interfaces[0]?.name || 'Wi-Fi';
      return { interfaces, autoSelectedName };
    }
    if (nativeQueryFn || (process.platform === 'win32' && !mock)) {
      try {
        const qFn = nativeQueryFn || queryNativeWlan;
        const nativeRes = await qFn('');
        if (nativeRes && Array.isArray(nativeRes.interfaces)) {
          return {
            interfaces: nativeRes.interfaces,
            autoSelectedName: nativeRes.selectedInterfaceName || nativeRes.interfaces[0]?.name || '',
          };
        }
      } catch {
        // Fallback to netsh below
      }
    }
    try {
      const stdout = await queryWindowsNetshRaw();
      const rawBlocks = extractRawWlanInterfaceBlocks(stdout);
      const autoChosen = chooseWlanInterfaceBlock(rawBlocks, '');
      const interfaces = parseNetshWlanInterfaces(stdout);
      const autoSelectedName =
        autoChosen?.interfaceName || interfaces[0]?.name || '';
      return { interfaces, autoSelectedName };
    } catch {
      return { interfaces: [], autoSelectedName: '' };
    }
  };

  const readJsonBody = (req, maxBytes = 4096) =>
    new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      let done = false;
      req.on('data', (chunk) => {
        if (done) return;
        total += chunk.length;
        if (total > maxBytes) {
          done = true;
          reject(new Error('BODY_TOO_LARGE'));
          try {
            req.destroy();
          } catch {
            // ignore
          }
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        if (done) return;
        done = true;
        const text = Buffer.concat(chunks).toString('utf8').trim();
        if (!text) {
          resolve({});
          return;
        }
        try {
          const parsed = JSON.parse(text);
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            reject(new Error('INVALID_JSON'));
            return;
          }
          resolve(parsed);
        } catch {
          reject(new Error('INVALID_JSON'));
        }
      });
      req.on('error', (err) => {
        if (done) return;
        done = true;
        reject(err);
      });
    });

  const getCachedWifiStatusPayload = async ({ forceFresh = false } = {}) => {
    const now = nowFn();
    if (!forceFresh && wifiStatusCache.payload && now - wifiStatusCache.fetchedAt < 350) {
      return wifiStatusCache.payload;
    }
    if (!forceFresh && inFlightWifiStatus) {
      return inFlightWifiStatus;
    }
    const fetchPromise = (async () => {
      const lanIps = getLanIpv4Addresses();
      const capturedAt = new Date(nowFn()).toISOString();
      const nextSeq = (sampleSeq += 1);
      if (mock && !nativeQueryFn) {
        const mockInterfaces = buildMockInterfaces();
        const selectedInterfaceName = activeInterfaceOverride || mockInterfaces[0]?.name || 'Wi-Fi';
        const status = buildMockWifiStatus(selectedInterfaceName);
        const payload = {
          ok: true,
          mock: true,
          bridgeVersion: BRIDGE_VERSION,
          runtimeMode,
          instanceId,
          sampleSeq: nextSeq,
          capturedAt,
          timestamp: nowFn(),
          lanIps,
          ...status,
          diagnostics: {
            locationPermissionLikelyBlocked: isLocationPermissionLikelyBlocked(status),
            interfaceCount: mockInterfaces.length,
            selectedInterfaceName,
          },
        };
        wifiStatusCache = { fetchedAt: nowFn(), payload };
        return payload;
      }

      // Primary path: Windows Native Wi-Fi (wlanapi.dll) persistent worker
      let nativeFallbackReason = null;
      let locationDeniedFromNative = false;
      if (nativeQueryFn || (process.platform === 'win32' && !mock)) {
        try {
          const qFn = nativeQueryFn || queryNativeWlan;
          const nativeRes = await qFn(activeInterfaceOverride || '');
          if (nativeRes && nativeRes.status) {
            const {
              status,
              nearbyAps,
              interfaces,
              selectedInterfaceName,
              locationPermissionDenied,
            } = nativeRes;
            locationDeniedFromNative = Boolean(locationPermissionDenied);
            const fingerprint = `${selectedInterfaceName}:${status.connected ? 1 : 0}:${status.ssid || ''}:${status.bssid || ''}`;
            const defaultGateway = await resolveCachedGateway(fingerprint);
            const needsFallbackReason =
              locationDeniedFromNative
                ? 'location_permission_denied'
                : status.rssiSource !== 'wlanapi'
                  ? 'bss_entry_unmatched'
                  : null;
            const payload = {
              ok: true,
              mock: Boolean(mock),
              bridgeVersion: BRIDGE_VERSION,
              runtimeMode,
              instanceId,
              sampleSeq: nextSeq,
              capturedAt,
              timestamp: nowFn(),
              lanIps,
              defaultGateway,
              ...status,
              adapterName: status.adapterName || 'Unknown',
              driverVersion: status.driverVersion || 'Unknown',
              phyType: status.phyType || status.radioType || '',
              nativeFallbackReason: needsFallbackReason,
              nearbyAps: Array.isArray(nearbyAps) ? nearbyAps : [],
              diagnostics: {
                locationPermissionLikelyBlocked:
                  locationDeniedFromNative || isLocationPermissionLikelyBlocked(status),
                interfaceCount: Array.isArray(interfaces) ? interfaces.length : 0,
                selectedInterfaceName: selectedInterfaceName || status.adapterName || '',
              },
            };
            wifiStatusCache = { fetchedAt: nowFn(), payload };
            return payload;
          }
          nativeFallbackReason = 'native_empty_result';
        } catch (err) {
          locationDeniedFromNative = Boolean(err && err.locationPermissionDenied);
          nativeFallbackReason = locationDeniedFromNative
            ? 'location_permission_denied'
            : (err instanceof Error && err.message) ||
              nativeWlanState.fallbackReason ||
              'native_worker_error';
        }
      } else {
        nativeFallbackReason = 'non_windows';
      }

      // Seamless fallback path: Windows netsh CLI parser
      const [netshResult, nearbyAps] = await Promise.all([
        queryWindowsNetsh(activeInterfaceOverride || ''),
        queryWindowsNearbyAps(),
      ]);
      const { status, interfaces, selectedInterfaceName } = netshResult;
      const fingerprint = `${selectedInterfaceName}:${status.connected ? 1 : 0}:${status.ssid || ''}:${status.bssid || ''}`;
      const [defaultGateway, driverInfo] = await Promise.all([
        resolveCachedGateway(fingerprint),
        queryWindowsDriverInfo(status.adapterName).catch(() => ({
          driverVersion: 'Unknown',
          driverDescription: '',
          driverProvider: null,
          driverDate: null,
          supportedBands: [],
        })),
      ]);
      const payload = {
        ok: true,
        mock: false,
        bridgeVersion: BRIDGE_VERSION,
        runtimeMode,
        instanceId,
        sampleSeq: nextSeq,
        capturedAt,
        timestamp: nowFn(),
        lanIps,
        defaultGateway,
        ...status,
        rssiSource: 'netsh',
        centerFreqKhz: null,
        scanHostTimestamp: null,
        scanAgeMs: null,
        pnpDeviceId: null,
        adapterName: status.adapterName || driverInfo.driverDescription || 'Unknown',
        driverVersion: driverInfo.driverVersion || 'Unknown',
        driverProvider: driverInfo.driverProvider || null,
        driverDate: driverInfo.driverDate || null,
        supportedBands: Array.isArray(driverInfo.supportedBands) ? driverInfo.supportedBands : [],
        nativeFallbackReason,
        phyType: status.phyType || status.radioType || '',
        nearbyAps,
        diagnostics: {
          locationPermissionLikelyBlocked:
            locationDeniedFromNative || isLocationPermissionLikelyBlocked(status),
          interfaceCount: interfaces.length,
          selectedInterfaceName: selectedInterfaceName || status.adapterName || '',
        },
      };
      wifiStatusCache = { fetchedAt: nowFn(), payload };
      return payload;
    })();

    if (!forceFresh) {
      inFlightWifiStatus = fetchPromise;
    }
    try {
      return await fetchPromise;
    } finally {
      if (inFlightWifiStatus === fetchPromise) {
        inFlightWifiStatus = null;
      }
    }
  };

  const handleScanAwareStatus = async ({ requestScan = false, waitFreshMs = DEFAULT_SCAN_WAIT_FRESH_MS } = {}) => {
    if (!requestScan) {
      const payload = await getCachedWifiStatusPayload();
      return {
        ...payload,
        scanTriggered: false,
        scanSuppressedReason: null,
      };
    }

    const suppression = evaluateScanSuppression();
    if (suppression) {
      const payload = await getCachedWifiStatusPayload();
      return {
        ...payload,
        scanTriggered: false,
        scanSuppressedReason: suppression,
      };
    }

    const baseline = await getCachedWifiStatusPayload();
    const prevHostTs = baseline?.scanHostTimestamp || null;
    lastWlanScanTriggeredAt = nowFn();

    let scanTriggered = false;
    let scanSuppressedReason = null;
    try {
      if (nativeScanFn) {
        const sr = await nativeScanFn(baseline?.interfaceGuid || '');
        scanTriggered = sr === undefined ? true : Boolean(sr?.ok !== false);
        if (sr?.locationPermissionDenied) {
          scanSuppressedReason = 'location_permission_denied';
        }
      } else if (mock) {
        scanTriggered = true;
      } else if (process.platform === 'win32') {
        const sr = await triggerNativeWlanScan(baseline?.interfaceGuid || '');
        scanTriggered = Boolean(sr?.ok);
        if (sr?.locationPermissionDenied) {
          scanSuppressedReason = 'location_permission_denied';
        } else if (!scanTriggered) {
          scanSuppressedReason = 'scan_failed';
        }
      } else {
        scanTriggered = false;
        scanSuppressedReason = 'scan_unsupported';
      }
    } catch {
      scanTriggered = false;
      scanSuppressedReason = 'scan_failed';
    }

    let latest = baseline;
    if (scanTriggered && !mock) {
      const clampedWait = Math.max(0, Math.min(DEFAULT_SCAN_WAIT_FRESH_MS, Math.floor(Number(waitFreshMs) || 0)));
      const deadline = nowFn() + clampedWait;
      while (clampedWait > 0 && nowFn() < deadline) {
        await new Promise((r) => setTimeout(r, 200));
        latest = await getCachedWifiStatusPayload({ forceFresh: true });
        if (latest?.scanHostTimestamp && latest.scanHostTimestamp !== prevHostTs) {
          break;
        }
      }
    } else if (scanTriggered && mock) {
      latest = await getCachedWifiStatusPayload({ forceFresh: true });
    }

    return {
      ...latest,
      scanTriggered,
      scanSuppressedReason,
    };
  };

  const consumeRateLimit = (sourceIp, authorized) => {
    const now = Date.now();
    if (rateLimitBuckets.size > 1000) {
      for (const [key, bucket] of rateLimitBuckets) {
        if (bucket.resetAt <= now) rateLimitBuckets.delete(key);
      }
    }
    const maxPerMinute = authorized
      ? BRIDGE_AUTH_RATE_LIMIT_PER_MINUTE
      : BRIDGE_UNAUTH_RATE_LIMIT_PER_MINUTE;
    const key = `${authorized ? 'auth' : 'unauth'}:${sourceIp || 'unknown'}`;
    let bucket = rateLimitBuckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      bucket = { count: 0, resetAt: now + BRIDGE_RATE_LIMIT_WINDOW_MS };
      rateLimitBuckets.set(key, bucket);
    }
    bucket.count += 1;
    if (bucket.count > maxPerMinute) {
      return {
        allowed: false,
        retryAfterSeconds: Math.max(1, Math.ceil((bucket.resetAt - now) / 1000)),
      };
    }
    return { allowed: true, retryAfterSeconds: 0 };
  };

  const server = http.createServer(async (req, res) => {
    const cors = buildCorsHeaders(req, { allowedOrigins: effectiveAllowedOrigins });
    const corsHeaders = cors.headers;
    const jsonHeaders = {
      ...corsHeaders,
      'Content-Type': 'application/json; charset=utf-8',
    };

    if (!cors.allowed) {
      res.writeHead(403, jsonHeaders);
      res.end(
        JSON.stringify({
          ok: false,
          error: 'Origin not allowed',
          code: 'ORIGIN_FORBIDDEN',
        }),
      );
      return;
    }

    // Handle CORS & Chrome 142+ Private/Local Network Access (PNA/LNA) preflight cleanly
    if (req.method === 'OPTIONS') {
      res.writeHead(204, corsHeaders);
      res.end();
      return;
    }

    const reqUrl = new URL(req.url || '/', `http://127.0.0.1:${DEFAULT_BRIDGE_PORT}`);
    const rawHeaderToken = req.headers[BRIDGE_TOKEN_HEADER];
    const providedToken = Array.isArray(rawHeaderToken)
      ? rawHeaderToken[0]
      : rawHeaderToken || '';
    const isAuthorizedRequest = verifyPairingToken(providedToken, activeToken);

    if (
      reqUrl.pathname === '/api/wifi-status' ||
      reqUrl.pathname === '/api/wifi-scan' ||
      reqUrl.pathname === '/api/interfaces' ||
      reqUrl.pathname === '/api/interface' ||
      reqUrl.pathname.startsWith('/api/probe/')
    ) {
      const rawIp =
        req.socket?.remoteAddress ||
        req.connection?.remoteAddress ||
        'unknown';
      const sourceIp = String(rawIp).replace(/^::ffff:/, '');
      const limit = consumeRateLimit(sourceIp, isAuthorizedRequest);
      if (!limit.allowed) {
        res.writeHead(429, {
          ...jsonHeaders,
          'Retry-After': String(limit.retryAfterSeconds),
        });
        res.end(
          JSON.stringify({
            ok: false,
            error: 'Too many requests from this IP. Please retry later.',
            code: 'RATE_LIMITED',
            retryAfterSeconds: limit.retryAfterSeconds,
          }),
        );
        return;
      }
    }

    // Public lightweight liveness & version probe (never leaks SSID/BSSID/adapter/LAN info)
    if (req.method === 'GET' && reqUrl.pathname === '/health') {
      res.writeHead(200, jsonHeaders);
      res.end(
        JSON.stringify({
          ok: true,
          service: 'airpulse-wifi-bridge',
          bridgeVersion: BRIDGE_VERSION,
          minWebSupportedVersion: MIN_WEB_SUPPORTED_VERSION,
          runtimeMode,
          listenMode,
          instanceId,
          platform: process.platform,
          authRequired: true,
          port,
          udpPort,
          mock,
          timestamp: Date.now(),
        }),
      );
      return;
    }

    // Stateless LAN throughput & liveness probe endpoints (Origin-gated, no pairing token required)
    // so cross-machine LAN targets work out-of-the-box without manually syncing 6-digit tokens.
    if (req.method === 'GET' && reqUrl.pathname === '/api/probe/ping') {
      res.writeHead(200, jsonHeaders);
      res.end(JSON.stringify({ ok: true, ts: Date.now() }));
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname === '/api/probe/down') {
      const endProbe = beginLocalProbe();
      const requested = Number(reqUrl.searchParams.get('bytes'));
      const totalBytes = Number.isFinite(requested)
        ? Math.max(64, Math.min(MAX_DOWN_BYTES, Math.floor(requested)))
        : DEFAULT_DOWN_BYTES;

      res.writeHead(200, {
        ...corsHeaders,
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(totalBytes),
      });

      let remaining = totalBytes;
      let aborted = false;
      const onClose = () => {
        endProbe();
        if (aborted) return;
        aborted = true;
        res.removeListener('drain', writeMore);
        if (!res.writableEnded && typeof res.destroy === 'function') {
          try {
            res.destroy();
          } catch {
            // ignore
          }
        }
      };
      req.on('close', onClose);
      res.on('close', onClose);

      const writeMore = () => {
        while (remaining > 0 && !aborted) {
          const sliceSize = Math.min(STREAM_CHUNK.length, remaining);
          const slice =
            sliceSize === STREAM_CHUNK.length
              ? STREAM_CHUNK
              : STREAM_CHUNK.subarray(0, sliceSize);
          remaining -= sliceSize;
          const canContinue = res.write(slice);
          if (!canContinue) {
            res.once('drain', writeMore);
            return;
          }
        }
        if (!aborted && remaining <= 0) {
          endProbe();
          res.end();
        }
      };

      writeMore();
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/api/probe/up') {
      const contentLenHeader = Number(req.headers['content-length']);
      if (Number.isFinite(contentLenHeader) && contentLenHeader > MAX_PROBE_UP_BYTES) {
        res.writeHead(413, jsonHeaders);
        res.end(
          JSON.stringify({
            ok: false,
            error: `Upload payload exceeds ${MAX_PROBE_UP_BYTES} byte limit.`,
            code: 'PAYLOAD_TOO_LARGE',
            maxBytes: MAX_PROBE_UP_BYTES,
          }),
        );
        try {
          req.destroy();
        } catch {
          // ignore
        }
        return;
      }

      const endProbe = beginLocalProbe();
      const t0 = performance.now();
      let receivedBytes = 0;
      let aborted = false;
      const onAbort = () => {
        endProbe();
        if (aborted || res.writableEnded) return;
        aborted = true;
        if (typeof res.destroy === 'function') {
          try {
            res.destroy();
          } catch {
            // ignore
          }
        }
      };
      req.on('aborted', onAbort);
      req.on('close', () => {
        if (!req.complete) onAbort();
      });
      req.on('data', (chunk) => {
        if (aborted) return;
        receivedBytes += chunk.length;
        if (receivedBytes > MAX_PROBE_UP_BYTES) {
          aborted = true;
          endProbe();
          if (!res.writableEnded) {
            res.writeHead(413, jsonHeaders);
            res.end(
              JSON.stringify({
                ok: false,
                error: `Upload payload exceeds ${MAX_PROBE_UP_BYTES} byte limit.`,
                code: 'PAYLOAD_TOO_LARGE',
                receivedBytes,
                maxBytes: MAX_PROBE_UP_BYTES,
              }),
            );
          }
          try {
            req.destroy();
          } catch {
            // ignore
          }
        }
      });
      req.on('end', () => {
        endProbe();
        if (aborted || res.writableEnded) return;
        const durationMs = Math.max(1, Math.round(performance.now() - t0));
        res.writeHead(200, jsonHeaders);
        res.end(JSON.stringify({ ok: true, receivedBytes, durationMs }));
      });
      req.on('error', () => {
        endProbe();
        if (!aborted && !res.writableEnded) {
          res.writeHead(400, jsonHeaders);
          res.end(JSON.stringify({ ok: false, receivedBytes }));
        }
      });
      return;
    }

    // Enforce 6-digit device pairing token on all sensitive scan & active OS probe endpoints
    if (!isAuthorizedRequest) {
      res.writeHead(401, jsonHeaders);
      res.end(
        JSON.stringify({
          ok: false,
          error: 'Unauthorized: missing or invalid X-AirPulse-Token',
          code: 'UNAUTHORIZED',
          bridgeVersion: BRIDGE_VERSION,
          minWebSupportedVersion: MIN_WEB_SUPPORTED_VERSION,
        }),
      );
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname === '/api/probe/target-health') {
      const rawTarget = (reqUrl.searchParams.get('target') || '').trim();
      if (!rawTarget || !isValidIcmpTarget(rawTarget)) {
        res.writeHead(400, jsonHeaders);
        res.end(JSON.stringify({ ok: false, error: 'Invalid or missing target host' }));
        return;
      }
      const healthFn = probeTargetHealthFn || probeTargetHealth;
      const result = await healthFn({
        target: rawTarget,
        tcpPort: DEFAULT_BRIDGE_PORT,
        udpPort: DEFAULT_UDP_PORT,
        timeoutMs: 1500,
      });
      res.writeHead(200, jsonHeaders);
      res.end(JSON.stringify(result));
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/api/probe/lease') {
      let body;
      try {
        body = await readJsonBody(req, 4096);
      } catch (err) {
        const tooLarge = err instanceof Error && err.message === 'BODY_TOO_LARGE';
        res.writeHead(tooLarge ? 413 : 400, jsonHeaders);
        res.end(
          JSON.stringify({
            ok: false,
            code: tooLarge ? 'PAYLOAD_TOO_LARGE' : 'INVALID_LEASE_BODY',
            error: tooLarge ? 'Request body too large' : 'Invalid JSON request body',
          }),
        );
        return;
      }
      const rawDur =
        body && typeof body.durationMs === 'number' && Number.isFinite(body.durationMs)
          ? Math.floor(body.durationMs)
          : 5000;
      const clampedDurationMs = Math.max(0, Math.min(MAX_PROBE_LEASE_DURATION_MS, rawDur));
      const now = nowFn();
      clientProbeLeaseUntil =
        clampedDurationMs === 0 ? 0 : Math.max(clientProbeLeaseUntil, now + clampedDurationMs);
      if (clampedDurationMs === 0) {
        clientProbeLeaseUntil = 0;
      }
      res.writeHead(200, jsonHeaders);
      res.end(
        JSON.stringify({
          ok: true,
          leaseDurationMs: clampedDurationMs,
          leaseActiveUntil: clientProbeLeaseUntil > now ? clientProbeLeaseUntil : null,
          reason: typeof body?.reason === 'string' ? body.reason.slice(0, 64) : '',
        }),
      );
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname === '/api/probe/icmp') {
      const reqAbort = attachRequestAbortController(req, res);
      const rawTarget = reqUrl.searchParams.get('target');
      if (rawTarget !== null && rawTarget.trim() !== '' && !isValidIcmpTarget(rawTarget.trim())) {
        reqAbort.markResponseSent();
        res.writeHead(400, jsonHeaders);
        res.end(JSON.stringify({ ok: false, error: 'Invalid ICMP target host' }));
        return;
      }

      let target = rawTarget ? rawTarget.trim() : '';
      if (!target) {
        target = mock ? '127.0.0.1' : await queryWindowsDefaultGateway();
      }
      if (reqAbort.signal.aborted || res.writableEnded) return;
      if (!target || !isValidIcmpTarget(target)) {
        reqAbort.markResponseSent();
        res.writeHead(400, jsonHeaders);
        res.end(JSON.stringify({ ok: false, error: 'No valid target or default gateway available' }));
        return;
      }

      const rawCount = Number(reqUrl.searchParams.get('count'));
      const count = Number.isFinite(rawCount)
        ? Math.max(1, Math.min(10, Math.floor(rawCount)))
        : 5;
      const fast = reqUrl.searchParams.get('fast') === '1';

      const pingHost = mock && target === '192.168.1.1' ? '127.0.0.1' : target;
      const endProbe = beginLocalProbe();
      let result;
      try {
        result = await queryNativeIcmpPing(pingHost, count, fast, reqAbort.signal);
      } finally {
        endProbe();
      }
      if (reqAbort.signal.aborted || res.writableEnded) return;
      reqAbort.markResponseSent();
      res.writeHead(200, jsonHeaders);
      res.end(JSON.stringify({ ...result, target }));
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname === '/api/probe/udp-voip') {
      const reqAbort = attachRequestAbortController(req, res);
      const rawTarget = (reqUrl.searchParams.get('target') || '').trim();
      if (!rawTarget || !isValidIcmpTarget(rawTarget)) {
        reqAbort.markResponseSent();
        res.writeHead(400, jsonHeaders);
        res.end(JSON.stringify({ ok: false, error: 'Invalid or missing UDP VoIP target' }));
        return;
      }
      const rawPort = Number(reqUrl.searchParams.get('port'));
      const port = Number.isFinite(rawPort)
        ? Math.max(1, Math.min(65535, Math.floor(rawPort)))
        : DEFAULT_UDP_PORT;
      const rawDur = Number(reqUrl.searchParams.get('durationMs'));
      const durationMs = Number.isFinite(rawDur)
        ? Math.max(400, Math.min(5000, Math.floor(rawDur)))
        : 2000;

      const endProbe = beginLocalProbe();
      let result;
      try {
        result = await runUdpVoipProbe({
          target: rawTarget,
          port,
          durationMs,
          signal: reqAbort.signal,
        });
      } finally {
        endProbe();
      }
      if (reqAbort.signal.aborted || res.writableEnded) return;
      reqAbort.markResponseSent();
      res.writeHead(200, jsonHeaders);
      res.end(JSON.stringify(result));
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname === '/api/interfaces') {
      const { interfaces, autoSelectedName } = await readAvailableInterfaces();
      res.writeHead(200, jsonHeaders);
      res.end(
        JSON.stringify({
          ok: true,
          selectedInterface: activeInterfaceOverride || autoSelectedName || '',
          autoMode: !activeInterfaceOverride,
          interfaces,
        }),
      );
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/api/interface') {
      let body;
      try {
        body = await readJsonBody(req, 4096);
      } catch (err) {
        const tooLarge = err instanceof Error && err.message === 'BODY_TOO_LARGE';
        res.writeHead(tooLarge ? 413 : 400, jsonHeaders);
        res.end(
          JSON.stringify({
            ok: false,
            code: tooLarge ? 'PAYLOAD_TOO_LARGE' : 'INVALID_INTERFACE_NAME',
            error: tooLarge
              ? 'Request body too large'
              : 'Invalid JSON request body',
          }),
        );
        return;
      }

      const rawName = body && 'interfaceName' in body ? body.interfaceName : null;
      if (!isValidInterfaceName(rawName)) {
        res.writeHead(400, jsonHeaders);
        res.end(
          JSON.stringify({
            ok: false,
            code: 'INVALID_INTERFACE_NAME',
            error: 'Invalid wireless interface name',
          }),
        );
        return;
      }

      const normalizedName =
        typeof rawName === 'string' ? rawName.trim() : '';
      activeInterfaceOverride = normalizedName || null;
      wifiStatusCache = { fetchedAt: 0, payload: null };
      gatewayCache = { fetchedAt: 0, fingerprint: '', value: '' };

      const { autoSelectedName } = await readAvailableInterfaces();
      res.writeHead(200, jsonHeaders);
      res.end(
        JSON.stringify({
          ok: true,
          selectedInterface: activeInterfaceOverride || autoSelectedName || '',
          autoMode: !activeInterfaceOverride,
        }),
      );
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/api/wifi-scan') {
      let waitFreshMs = DEFAULT_SCAN_WAIT_FRESH_MS;
      try {
        const body = await readJsonBody(req, 2048);
        if (body && typeof body.waitFreshMs === 'number' && Number.isFinite(body.waitFreshMs)) {
          waitFreshMs = Math.max(0, Math.min(DEFAULT_SCAN_WAIT_FRESH_MS, Math.floor(body.waitFreshMs)));
        }
      } catch {
        // Optional body; proceed with defaults
      }
      try {
        const payload = await handleScanAwareStatus({ requestScan: true, waitFreshMs });
        res.writeHead(200, jsonHeaders);
        res.end(JSON.stringify(payload));
      } catch (err) {
        res.writeHead(200, jsonHeaders);
        res.end(
          JSON.stringify({
            ok: false,
            scanTriggered: false,
            scanSuppressedReason: 'scan_failed',
            bridgeVersion: BRIDGE_VERSION,
            error: err instanceof Error ? err.message : 'Unable to trigger Wi-Fi scan',
          }),
        );
      }
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname === '/api/wifi-status') {
      const passive = reqUrl.searchParams.get('passive') === '1';
      const requestScan = !passive && reqUrl.searchParams.get('scan') === '1';
      const rawWait = Number(reqUrl.searchParams.get('waitFreshMs'));
      const waitFreshMs = Number.isFinite(rawWait)
        ? Math.max(0, Math.min(DEFAULT_SCAN_WAIT_FRESH_MS, Math.floor(rawWait)))
        : DEFAULT_SCAN_WAIT_FRESH_MS;
      try {
        const payload = await handleScanAwareStatus({ requestScan, waitFreshMs });
        res.writeHead(200, jsonHeaders);
        res.end(JSON.stringify(payload));
      } catch (err) {
        res.writeHead(200, jsonHeaders);
        res.end(
          JSON.stringify({
            ok: false,
            connected: false,
            bridgeVersion: BRIDGE_VERSION,
            runtimeMode,
            instanceId,
            sampleSeq,
            capturedAt: new Date(nowFn()).toISOString(),
            adapterName: 'Unknown',
            driverVersion: 'Unknown',
            ssid: '',
            bssid: '',
            signalPct: 0,
            rssiDbm: -100,
            rssiSource: 'netsh',
            band: '5GHz',
            channel: 36,
            channelWidthMhz: null,
            radioType: '',
            phyType: '',
            rxRateMbps: 0,
            txRateMbps: 0,
            defaultGateway: '',
            lanIps: getLanIpv4Addresses(),
            nearbyAps: [],
            scanTriggered: false,
            scanSuppressedReason: null,
            diagnostics: {
              locationPermissionLikelyBlocked: false,
              interfaceCount: 0,
              selectedInterfaceName: '',
            },
            timestamp: nowFn(),
            error: err instanceof Error ? err.message : 'Unable to query Wi-Fi interface',
          }),
        );
      }
      return;
    }

    res.writeHead(404, jsonHeaders);
    res.end(JSON.stringify({ ok: false, error: 'Not Found' }));
  });

  if (!mock && !nativeQueryFn) {
    server.on('close', () => {
      void shutdownNativeWlanWorker();
    });
  }

  server.bridgeToken = activeToken;
  server.formattedToken = formattedToken;
  return server;
}

const runtimeModeAtLoad = detectRuntimeMode();
let isDirectNodeEntry = false;
try {
  isDirectNodeEntry =
    typeof process !== 'undefined' &&
    Boolean(process.argv[1]) &&
    typeof import.meta !== 'undefined' &&
    Boolean(import.meta.url) &&
    import.meta.url === pathToFileURL(process.argv[1]).href;
} catch {
  isDirectNodeEntry = false;
}

const isMain = runtimeModeAtLoad === 'exe' || isDirectNodeEntry;

if (isMain) {
  const argv = process.argv.slice(2);
  if (argv.includes('--version') || argv.includes('-v')) {
    console.log(
      JSON.stringify({
        ok: true,
        service: 'airpulse-wifi-bridge',
        bridgeVersion: BRIDGE_VERSION,
        runtimeMode: runtimeModeAtLoad,
        platform: process.platform,
      }),
    );
    process.exit(0);
  }

  const mockMode =
    argv.includes('--mock') || process.env.WIFI_BRIDGE_MOCK === '1';
  const persistFlag =
    argv.includes('--persist-token') || process.env.AIRPULSE_PERSIST_TOKEN === '1';
  const lanTargetMode =
    argv.includes('--lan-target') || process.env.AIRPULSE_LAN_TARGET === '1';
  const listenMode = lanTargetMode ? 'lan-target' : 'loopback';
  const bridgeBindHost = lanTargetMode ? LAN_TARGET_BIND_HOST : DEFAULT_BRIDGE_HOST;
  const udpBindHost = lanTargetMode ? LAN_TARGET_BIND_HOST : DEFAULT_BRIDGE_HOST;

  let cliToken = '';
  let cliPort = null;
  let cliUdpPort = null;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith('--token=')) {
      cliToken = argv[i].slice('--token='.length);
    } else if (argv[i] === '--token' && typeof argv[i + 1] === 'string') {
      cliToken = argv[i + 1];
      i += 1;
    } else if (argv[i].startsWith('--port=')) {
      cliPort = Number(argv[i].slice('--port='.length));
    } else if (argv[i] === '--port' && typeof argv[i + 1] === 'string') {
      cliPort = Number(argv[i + 1]);
      i += 1;
    } else if (argv[i].startsWith('--udp-port=')) {
      cliUdpPort = Number(argv[i].slice('--udp-port='.length));
    } else if (argv[i] === '--udp-port' && typeof argv[i + 1] === 'string') {
      cliUdpPort = Number(argv[i + 1]);
      i += 1;
    }
  }

  const fileCfg = loadBridgeConfig();
  const extraOrigins = [
    ...fileCfg.allowedOrigins,
    ...parseAllowedOriginsFromArgsAndEnv(argv, process.env),
  ];
  const resolvedAuth = resolveBridgeToken({
    cliToken,
    envToken: process.env.AIRPULSE_BRIDGE_TOKEN || '',
    configToken: fileCfg.token,
    persistToken: persistFlag || fileCfg.persistToken,
  });

  const hasValidCliPort = Number.isInteger(cliPort) && cliPort > 0 && cliPort <= 65535;
  const hasValidCliUdpPort = Number.isInteger(cliUdpPort) && cliUdpPort >= 0 && cliUdpPort <= 65535;
  const port = hasValidCliPort
    ? cliPort
    : Number(process.env.WIFI_BRIDGE_PORT || DEFAULT_BRIDGE_PORT);
  const udpPort = hasValidCliUdpPort
    ? cliUdpPort
    : process.env.WIFI_BRIDGE_UDP_PORT
      ? Number(process.env.WIFI_BRIDGE_UDP_PORT)
      : hasValidCliPort
        ? (port < 65535 ? port + 1 : 0)
        : DEFAULT_UDP_PORT;

  const server = createBridgeServer({
    mock: mockMode,
    token: resolvedAuth.token,
    allowedOrigins: extraOrigins,
    listenMode,
    runtimeMode: runtimeModeAtLoad,
    instanceId: BRIDGE_INSTANCE_ID,
    port,
    udpPort,
  });
  const udpServer = createUdpEchoServer();

  const cleanupAndExit = (code = 0) => {
    void shutdownNativeWlanWorker().finally(() => {
      try {
        server.close();
      } catch {
        // ignore
      }
      try {
        udpServer.close();
      } catch {
        // ignore
      }
      process.exit(code);
    });
  };
  process.once('SIGINT', () => cleanupAndExit(0));
  process.once('SIGTERM', () => cleanupAndExit(0));
  process.once('exit', () => {
    if (nativeWlanState.proc && !nativeWlanState.proc.killed) {
      try {
        nativeWlanState.proc.kill();
      } catch {
        // ignore
      }
    }
  });

  udpServer.on('error', (err) => {
    console.warn(`[WARN] UDP VoIP Echo Server (port ${udpPort}) error:`, err?.message || err);
  });

  udpServer.bind(udpPort, udpBindHost, () => {
    server.listen(port, bridgeBindHost, async () => {
      const lanIps = getLanIpv4Addresses();
      const gw = mockMode ? '192.168.1.1' : await queryWindowsDefaultGateway().catch(() => '');
      console.log('==================================================================');
      console.log(` AirPulse Protocol Probe Bridge${lanTargetMode ? ' + LAN Target' : ''} (v${BRIDGE_VERSION}, ${runtimeModeAtLoad.toUpperCase()})`);
      console.log('------------------------------------------------------------------');
      console.log(`  INSTANCE ID  : ${BRIDGE_INSTANCE_ID}`);
      console.log(`  PAIRING CODE : ${resolvedAuth.formattedToken}   (${resolvedAuth.source})`);
      console.log('  Enter this 6-digit code in AirPulse (https://airpulserf.com/app) -> NIC Bridge Panel');
      console.log('------------------------------------------------------------------');
      console.log(` Bind Address: ${bridgeBindHost}:${port} (HTTP) / ${udpBindHost}:${udpPort} (UDP)`);
      console.log(` Local NIC   : http://127.0.0.1:${port}/api/wifi-status`);
      console.log(` Health      : http://127.0.0.1:${port}/health`);
      console.log(` Gateway     : ${gw || '(Not detected)'}`);
      if (lanTargetMode) {
        if (lanIps.length > 0) {
          for (const ip of lanIps) {
            console.log(` LAN HTTP    : http://${ip}:${port}   (Throughput & Ping Target)`);
            console.log(` LAN UDP     : ${ip}:${udpPort}           (G.711 VoIP Echo Target)`);
          }
        } else {
          console.log(` LAN HTTP    : http://0.0.0.0:${port}`);
          console.log(` LAN UDP     : 0.0.0.0:${udpPort}`);
        }
        console.log(' LAN Target  : ENABLED (0.0.0.0). Run setup-firewall.bat as Admin to allow TCP 19283 / UDP 19284.');
      } else {
        console.log(' LAN Target  : DISABLED (loopback 127.0.0.1 only for single-PC walk test).');
        console.log('               For dual-PC wired target, start with --lan-target (or start-lan-target.bat)');
        console.log('               as Admin after running setup-firewall.bat.');
        console.log(' Firewall    : Not required in default loopback mode.');
      }
      console.log(` Mode        : ${mockMode ? 'MOCK DEMO TELEMETRY' : 'WINDOWS NATIVE WLANAPI.DLL (+NETSH FALLBACK) + ICMP + UDP'}`);
      console.log(` Origins     : localhost, 127.0.0.1, https://airpulserf.com, https://www.airpulserf.com, *.airpulserf.com${extraOrigins.length ? `, +${extraOrigins.length} custom` : ''}`);
      if (lanTargetMode) {
        console.log(' Wired LAN Target Tip : Pass --token ' + resolvedAuth.token + ' on the Wired LAN Target PC if needed.');
      }
      console.log(' Press Ctrl+C to stop.');
      console.log('==================================================================');
    });
  });
}
