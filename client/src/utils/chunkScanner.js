export const DEFAULT_SCANNER_KEYWORDS = [
  'AES', 'IV', 'Basic Auth', 'Authorization', 'Bearer', 'secret', 'password',
  'apiKey', 'token', 'private key', 'CryptoJS',
];

export function maskFindingSnippet(finding) {
  const ranges = (finding.redactions?.length
    ? finding.redactions
    : [[finding.position - finding.snippetStart, finding.position - finding.snippetStart + finding.value.length]])
    .map(([start, end]) => [Math.max(0, start), Math.min(finding.snippet.length, end)])
    .filter(([start, end]) => end > start)
    .sort((a, b) => a[0] - b[0]);
  const merged = [];
  for (const [start, end] of ranges) {
    const last = merged[merged.length - 1];
    if (last && start <= last[1]) last[1] = Math.max(last[1], end);
    else merged.push([start, end]);
  }
  let output = finding.snippet;
  for (const [start, end] of merged.reverse()) {
    const mask = '•'.repeat(Math.min(12, Math.max(4, end - start)));
    output = `${output.slice(0, start)}${mask}${output.slice(end)}`;
  }
  return output;
}

const SAFE_CHUNK_PATH = /^\/_next\/static\/[A-Za-z0-9._~!$&'()*+,;=@%/-]+\.js$/;

export function isSafeChunkPath(path) {
  if (typeof path !== 'string' || !SAFE_CHUNK_PATH.test(path)) return false;
  let decoded;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    return false;
  }
  return decoded.startsWith('/_next/static/')
    && !decoded.includes('..')
    && !decoded.includes('\\')
    && !decoded.includes('//')
    && !decoded.includes('?')
    && !decoded.includes('#');
}

export function extractChunkPaths(payload) {
  if (typeof payload !== 'string' || !payload) return [];
  const found = new Set();
  const pattern = /\/_next\/static\/chunks\/[^"'\\\s<>]*?\.js(?=$|[?#"'\\\s<>])/g;
  for (const match of payload.matchAll(pattern)) {
    const path = match[0].split(/[?#]/, 1)[0];
    if (isSafeChunkPath(path)) found.add(path);
  }
  return [...found];
} 

export function extractLazyChunkPaths(source) {
  if (typeof source !== 'string' || !source) return [];
  const found = new Set();
  const pattern = /(?:\/_next\/)?static\/chunks\/[A-Za-z0-9._~!$&'()*+,;=@%/-]*?\.js(?=$|[?#"'\\\s<>])/g;
  for (const match of source.matchAll(pattern)) {
    const path = match[0].startsWith('/') ? match[0] : `/${match[0]}`;
    const normalized = path.startsWith('/_next/')
      ? path
      : `/_next${path}`;
    if (isSafeChunkPath(normalized)) found.add(normalized);
  }
  return [...found];
}
``