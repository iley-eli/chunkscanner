import { extractLazyChunkPaths, isSafeChunkPath } from '../client/src/utils/chunkScanner.js';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { Readable } from 'node:stream';
import http from 'node:http';
import https from 'node:https';

const MAX_FILE_BYTES = 10 * 1024 * 1024;
const MAX_DISCOVERED_CHUNKS = 500;
const FILE_TIMEOUT_MS = 15_000;

const escapeRegex = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function keywordMatches(source, keywords, { wholeWord = true, caseSensitive = false } = {}) {
  const flags = caseSensitive ? 'g' : 'gi';
  const output = [];
  for (const keyword of keywords) {
    const clean = String(keyword || '').trim();
    if (!clean) continue;
    const core = escapeRegex(clean);
    const pattern = wholeWord ? `\\b${core}\\b` : core;
    for (const match of source.matchAll(new RegExp(pattern, flags))) {
      output.push({
        start: match.index,
        end: match.index + match[0].length,
        label: clean,
        severity: 'Medium',
      });
    }
  }
  return output;
}

export function detectFindings(source, keywords, options = {}, chunkPath = '') {
  if (typeof source !== 'string' || !source) return [];
  const matches = keywordMatches(source, Array.isArray(keywords) ? keywords : [], options);
  const addPattern = (pattern, label, severity, predicate = () => true) => {
    for (const match of source.matchAll(pattern)) {
      if (predicate(match)) {
        matches.push({
          start: match.index,
          end: match.index + match[0].length,
          label,
          severity,
        });
      }
    }
  };

  addPattern(/\bBasic\s+[A-Za-z0-9+/]{8,}={0,2}(?![A-Za-z0-9+/=])/g, 'Basic Auth credential', 'High');
  addPattern(/\bBearer\s+[A-Za-z0-9._~+/-]{8,}={0,2}/gi, 'Bearer token', 'High');
  addPattern(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, 'JWT', 'High');
  addPattern(/-----BEGIN(?: [A-Z]+)* PRIVATE KEY-----[\s\S]*?-----END(?: [A-Z]+)* PRIVATE KEY-----/g, 'Private key block', 'High');
  addPattern(/\bAKIA[0-9A-Z]{16}\b/g, 'AWS access key', 'High');
  addPattern(/(?:["']?(?:key|iv|secret|password|token|apiKey)["']?)\s*[:=]\s*(["'`])([^"'`]{1,256})\1/gi,
    'Hardcoded credential assignment', 'High', (match) => Boolean(match[2]));
  addPattern(/\b(?:[a-f0-9]{32}|[a-f0-9]{64})\b/gi, '32/64-character hex value', 'Medium');
  addPattern(/\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s"'`:@]+:[^\s"'`@]+@[^\s"'`]+/gi,
    'Database connection string', 'High');
  addPattern(/\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.(?:\d{1,3}\.)\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.(?:\d{1,3}\.)\d{1,3}|169\.254\.(?:\d{1,3}\.)\d{1,3})\b/g,
    'Internal IP address', 'Low');
  addPattern(/\bhttps?:\/\/[^\s"'`<>]+/gi, 'URL', 'Low');

  const contextualBase64 = /\b[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])/g;
  addPattern(contextualBase64, 'Long base64 near crypto operation', 'Medium', (match) => {
    const context = source.slice(Math.max(0, match.index - 200), Math.min(source.length, match.index + match[0].length + 200));
    return /\b(?:AES|encrypt|decrypt)\b/i.test(context);
  });

  const seen = new Set();
  const uniqueMatches = [];
  for (const match of matches.sort((a, b) => a.start - b.start || a.end - b.end)) {
    const key = `${match.start}:${match.end}:${match.label}`;
    if (seen.has(key)) continue;
    seen.add(key);
    uniqueMatches.push(match);
  }
  return uniqueMatches.map((match) => {
    const snippetStart = Math.max(0, match.start - 80);
    const snippetEnd = Math.min(source.length, match.end + 80);
    const redactions = uniqueMatches
      .filter((other) => other.start < snippetEnd && other.end > snippetStart)
      .map((other) => [
        Math.max(0, other.start - snippetStart),
        Math.min(snippetEnd, other.end) - snippetStart,
      ]);
    return {
      severity: match.severity,
      chunk: chunkPath,
      pattern: match.label,
      position: match.start,
      value: source.slice(match.start, match.end),
      snippet: source.slice(snippetStart, snippetEnd),
      snippetStart,
      redactions,
    };
  });
}

export function normalizeScannerHost(input) {
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new Error('Enter a valid host URL, such as http://10.200.56.80:8091/.');
  }
  if (!['http:', 'https:'].includes(url.protocol)
    || !url.hostname
    || url.username
    || url.password
    || (url.pathname !== '/' && url.pathname !== '')
    || url.search
    || url.hash) {
    throw new Error('Enter a valid HTTP(S) host URL without credentials, a path, or query parameters.');
  }
  return url.origin;
}

export function normalizeScannerPageUrl(input) {
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new Error('Enter a valid HTTP(S) page URL.');
  }
  if (!['http:', 'https:'].includes(url.protocol) || !url.hostname
    || url.username || url.password || url.hash) {
    throw new Error('Enter a valid HTTP(S) page URL without credentials or a fragment.');
  }
  return url.href;
}

function readHtmlAttribute(tag, name) {
  const match = tag.match(new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i'));
  return match?.[1] ?? match?.[2] ?? match?.[3] ?? '';
}

export function extractPageChunkPaths(source, pageUrl) {
  if (typeof source !== 'string' || !source) return [];
  const baseUrl = new URL(pageUrl);
  const found = new Set();
  const addAsset = (rawUrl) => {
    const cleanUrl = rawUrl.replace(/&amp;/gi, '&');
    const rawUrlPath = cleanUrl.split(/[?#]/, 1)[0];
    let rawPath = rawUrlPath;
    if (/^(?:https?:)?\/\//i.test(rawUrlPath)) {
      const authorityEnd = rawUrlPath.indexOf('//') + 2;
      const pathStart = rawUrlPath.indexOf('/', authorityEnd);
      rawPath = pathStart < 0 ? '/' : rawUrlPath.slice(pathStart);
    }
    let decodedPath;
    try {
      decodedPath = decodeURIComponent(rawPath);
    } catch {
      return;
    }
    if (decodedPath.includes('\\') || decodedPath.includes('//')
      || decodedPath.split('/').some((segment) => segment === '.' || segment === '..')) {
      return;
    }
    let assetUrl;
    try {
      assetUrl = new URL(cleanUrl, baseUrl);
    } catch {
      return;
    }
    if (assetUrl.origin === baseUrl.origin && isSafeChunkPath(assetUrl.pathname)) {
      found.add(assetUrl.pathname);
    }
  };
  const referencedAssets = source.matchAll(/(?:https?:\/\/[^/"'\\\s<>]+)?\/_next\/static\/[^"'\\\s<>]*?\.js(?=$|[?#"'\\\s<>])/g);
  for (const [assetUrl] of referencedAssets) addAsset(assetUrl);
  const tags = source.matchAll(/<(script|link)\b[^>]*>/gi);
  for (const [tag] of tags) {
    const isScript = /^<script\b/i.test(tag);
    const rawUrl = readHtmlAttribute(tag, isScript ? 'src' : 'href').replace(/&amp;/gi, '&');
    if (!rawUrl) continue;
    if (!isScript) {
      const rel = readHtmlAttribute(tag, 'rel').toLowerCase().split(/\s+/);
      const preloadScript = rel.includes('modulepreload')
        || (rel.includes('preload') && readHtmlAttribute(tag, 'as').toLowerCase() === 'script');
      if (!preloadScript) continue;
    }
    addAsset(rawUrl);
  }
  return [...found];
}

export function isAllowedScannerHost(origin, allowedHosts) {
  if (!String(allowedHosts || '').trim()) return true;
  const host = new URL(origin).host.toLowerCase();
  const allowlist = String(allowedHosts || '')
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean)
    .map((item) => {
      try {
        return new URL(item.includes('://') ? item : `http://${item}`).host.toLowerCase();
      } catch {
        return '';
      }
    });
  return allowlist.includes(host);
}

export function isPublicScannerAddress(address) {
  const family = isIP(address);
  if (family === 4) {
    const octets = address.split('.').map(Number);
    const [a, b] = octets;
    return !(a === 0 || a === 10 || a === 127
      || (a === 100 && b >= 64 && b <= 127)
      || (a === 169 && b === 254)
      || (a === 172 && b >= 16 && b <= 31)
      || (a === 192 && b === 0)
      || (a === 192 && b === 168)
      || (a === 192 && b === 88 && octets[2] === 99)
      || (a === 198 && (b === 18 || b === 19))
      || (a === 198 && b === 51 && octets[2] === 100)
      || (a === 203 && b === 0 && octets[2] === 113)
      || a >= 224);
  }
  if (family === 6) {
    const first = Number.parseInt(address.split(':')[0] || '0', 16);
    const parts = address.split(':');
    const third = Number.parseInt(parts[1] || '0', 16);
    return first >= 0x2000 && first <= 0x3fff
      && !(first === 0x2001 && third <= 0x01ff)
      && first !== 0x2002;
  }
  return false;
}

async function resolveScannerHost(hostname, publicOnly) {
  const addresses = isIP(hostname)
    ? [{ address: hostname, family: isIP(hostname) }]
    : await lookup(hostname, { all: true, verbatim: true });
  if (!addresses.length || (publicOnly && addresses.some(({ address }) => !isPublicScannerAddress(address)))) {
    throw new Error('Only publicly reachable hosts can be scanned from this deployment.');
  }
  return addresses;
}

async function readLimitedBody(response, controller) {
  const declaredLength = Number(response.headers.get('content-length'));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_FILE_BYTES) {
    controller.abort();
    throw new Error('File exceeds the 10 MB limit.');
  }
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_FILE_BYTES) {
        controller.abort();
        await reader.cancel();
        throw new Error('File exceeds the 10 MB limit.');
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function timedFetch(url, options = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), FILE_TIMEOUT_MS);
  const abortParent = () => controller.abort();
  options.parentSignal?.addEventListener('abort', abortParent, { once: true });
  const release = () => {
    clearTimeout(timeout);
    options.parentSignal?.removeEventListener('abort', abortParent);
  };
  try {
    const parsedUrl = new URL(url);
    const addresses = await resolveScannerHost(parsedUrl.hostname, Boolean(process.env.VERCEL));
    const transport = parsedUrl.protocol === 'https:' ? https : http;
    const incoming = await new Promise((resolve, reject) => {
      const request = transport.request(parsedUrl, {
        method: options.method || 'GET',
        headers: options.headers,
        signal: controller.signal,
        lookup: (_hostname, lookupOptions, callback) => {
          if (lookupOptions.all) callback(null, addresses);
          else {
            const match = addresses.find(({ family }) => !lookupOptions.family || family === lookupOptions.family);
            if (match) callback(null, match.address, match.family);
            else callback(new Error('No compatible address found for host.'));
          }
        },
      }, resolve);
      request.on('error', reject);
      request.end();
    });
    const headers = new Headers();
    for (const [name, value] of Object.entries(incoming.headers)) {
      if (Array.isArray(value)) value.forEach((item) => headers.append(name, item));
      else if (value !== undefined) headers.set(name, value);
    }
    const hasBody = !['HEAD'].includes(options.method || 'GET')
      && ![204, 205, 304].includes(incoming.statusCode);
    if (!hasBody) incoming.resume();
    const response = new Response(hasBody ? Readable.toWeb(incoming) : null, {
      status: incoming.statusCode,
      headers,
    });
    return { response, controller, release };
  } catch (error) {
    release();
    if (controller.signal.aborted) {
      throw new Error(options.parentSignal?.aborted ? 'Scan stopped.' : 'Request timed out after 15 seconds.');
    }
    throw new Error(`Unable to reach host: ${error.message}`);
  }
}

export async function discoverPageChunks(pageUrl, signal) {
  let request;
  try {
    request = await timedFetch(pageUrl, {
      parentSignal: signal,
      headers: { accept: 'text/html,application/xhtml+xml,text/x-component;q=0.9,*/*;q=0.8' },
    });
    if (request.response.status >= 300 && request.response.status < 400) {
      await request.response.body?.cancel();
      throw new Error('Page redirects are not followed. Use the final page URL.');
    }
    if (!request.response.ok) {
      await request.response.body?.cancel();
      throw new Error(`Page fetch failed with HTTP ${request.response.status}.`);
    }
    const source = await readLimitedBody(request.response, request.controller);
    const paths = extractPageChunkPaths(source, pageUrl);
    return {
      origin: new URL(pageUrl).origin,
      paths: paths.slice(0, MAX_DISCOVERED_CHUNKS),
      limitReached: paths.length > MAX_DISCOVERED_CHUNKS,
    };
  } finally {
    request?.release();
  }
}

async function sourceMapIsAccessible(url, signal) {
  let request = await timedFetch(url, { method: 'HEAD', parentSignal: signal });
  if (request.response.status === 405 || request.response.status === 501) {
    request.release();
    request = await timedFetch(url, { method: 'GET', parentSignal: signal });
  }
  try {
    if (request.response.status >= 300 && request.response.status < 400) {
      await request.response.body?.cancel();
      return false;
    }
    if (!request.response.ok) {
      await request.response.body?.cancel();
      return false;
    }
    await request.response.body?.cancel();
    return true;
  } finally {
    request.release();
  }
}

export async function scanChunkBatch({ origin, paths, keywords, options, signal }) {
  return Promise.all(paths.map(async (path) => {
    const result = { path, findings: [], lazyPaths: [], error: null, mapAccessible: false };
    if (!isSafeChunkPath(path)) {
      result.error = 'Invalid chunk path.';
      return result;
    }
    const url = `${origin.replace(/\/+$/, '')}/${path.replace(/^\/+/, '')}`;
    let response;
    let controller;
    let releaseFetch;
    try {
      ({ response, controller, release: releaseFetch } = await timedFetch(url, { parentSignal: signal }));
      if (response.status >= 300 && response.status < 400) {
        result.error = 'Redirects are not followed.';
        await response.body?.cancel();
      } else if (!response.ok) {
        result.error = `Fetch failed with HTTP ${response.status}.`;
        await response.body?.cancel();
      } else {
        const source = await readLimitedBody(response, controller);
        releaseFetch();
        result.findings = detectFindings(source, keywords, options, path);
        result.lazyPaths = extractLazyChunkPaths(source);
        try {
          result.mapAccessible = await sourceMapIsAccessible(`${url}.map`, signal);
        } catch {
          result.mapAccessible = false;
        }
        if (result.mapAccessible) {
          result.findings.push({
            severity: 'Medium',
            chunk: `${path}.map`,
            pattern: 'Public source map accessible',
            position: 0,
            value: 'Source map is publicly accessible',
            snippet: 'Source map is publicly accessible',
            snippetStart: 0,
          });
        }
      }
    } catch (error) {
      result.error = error.message === 'File exceeds the 10 MB limit.'
        ? error.message
        : signal?.aborted
          ? 'Scan stopped.'
          : controller?.signal.aborted
            ? 'Request timed out after 15 seconds.'
            : error.message || 'Unable to fetch chunk.';
      if (controller) controller.abort();
      releaseFetch?.();
    } finally {
      releaseFetch?.();
    }
    return result;
  }));
}

export { MAX_FILE_BYTES, FILE_TIMEOUT_MS };
