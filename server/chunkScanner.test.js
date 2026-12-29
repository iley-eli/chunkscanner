import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import {
  detectFindings,
  discoverPageChunks,
  extractPageChunkPaths,
  isAllowedScannerHost,
  isPublicScannerAddress,
  normalizeScannerPageUrl,
  normalizeScannerHost,
  scanChunkBatch,
} from './chunkScanner.js';
import { extractChunkPaths, extractLazyChunkPaths, maskFindingSnippet } from '../client/src/utils/chunkScanner.js';

test('extracts unique JavaScript chunk paths from non-JSON RSC payload text', () => {
  const payload = '1:I["/_next/static/chunks/app/page-a.js",{}]\n2:I["/_next/static/chunks/app/page-a.js",{}] 3:I["/_next/static/chunks/other-b.js?x=1",{}]';
  assert.deepEqual(extractChunkPaths(payload), [
    '/_next/static/chunks/app/page-a.js',
    '/_next/static/chunks/other-b.js',
  ]);
});

test('extracts thirteen unique chunk paths from representative RSC output', () => {
  const payload = Array.from({ length: 13 }, (_, index) =>
    `I["/_next/static/chunks/app/chunk-${index}.js",{}]`).join('\n')
    + '\nI["/_next/static/chunks/app/chunk-0.js",{}]';
  assert.equal(extractChunkPaths(payload).length, 13);
});

test('extracts lazy chunk references and rejects unsafe traversal paths', () => {
  assert.deepEqual(extractLazyChunkPaths('import("static/chunks/next.js");"/_next/static/chunks/lazy.js"'), [
    '/_next/static/chunks/next.js',
    '/_next/static/chunks/lazy.js',
  ]);
  assert.deepEqual(extractChunkPaths('"/_next/static/chunks/../secret.js"'), []);
  assert.deepEqual(extractChunkPaths('"/_next/static/chunks/%2e%2e/secret.js"'), []);
});

test('whole-word keyword matching excludes IV inside div and supports options', () => {
  assert.equal(detectFindings('div', ['IV']).length, 0);
  assert.equal(detectFindings('iv', ['IV']).length, 1);
  assert.equal(detectFindings('iv', ['IV'], { caseSensitive: true }).length, 0);
  assert.equal(detectFindings('div', ['IV'], { wholeWord: false }).length, 1);
});

test('detects credential patterns and emits bounded contextual snippets', () => {
  const source = `x${'a'.repeat(100)} password="value123" ${'b'.repeat(100)} AKIA1234567890ABCDEF`;
  const findings = detectFindings(source, []);
  assert.deepEqual(findings.map(({ pattern }) => pattern), [
    'Hardcoded credential assignment',
    'AWS access key',
  ]);
  assert.ok(findings.every((finding) => finding.snippet.length <= 160 + finding.value.length));
});

test('detects basic credentials with padded base64 values', () => {
  const findings = detectFindings('Authorization: Basic dXNlcjpwYXNz==', []);
  assert.ok(findings.some((finding) => finding.pattern === 'Basic Auth credential'));
});

test('detects the built-in credential, crypto, database, network, and URL patterns', () => {
  const cases = [
    ['Bearer abcdefghijklmnop', 'Bearer token'],
    ['eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature123', 'JWT'],
    ['-----BEGIN RSA PRIVATE KEY-----private-data-----END RSA PRIVATE KEY-----', 'Private key block'],
    ['AKIA1234567890ABCDEF', 'AWS access key'],
    ["apiKey:'example-secret'", 'Hardcoded credential assignment'],
    ['a'.repeat(32), '32/64-character hex value'],
    [`AES.encrypt("${'A'.repeat(48)}")`, 'Long base64 near crypto operation'],
    ['postgres://app:secret@db.internal:5432/app', 'Database connection string'],
    ['connect("10.20.30.40")', 'Internal IP address'],
    ['fetch("https://internal.example/api")', 'URL'],
  ];
  for (const [source, pattern] of cases) {
    assert.ok(detectFindings(source, []).some((finding) => finding.pattern === pattern), `expected ${pattern}`);
  }
});

test('marks every nearby detected value for default snippet masking', () => {
  const findings = detectFindings('password="hunter2";token="longtokenvalue"', []);
  assert.ok(findings.length >= 2);
  for (const finding of findings) {
    const masked = maskFindingSnippet(finding);
    assert.ok(!masked.includes('hunter2'));
    assert.ok(!masked.includes('longtokenvalue'));
  }
});

test('validates host syntax and allows any host unless an exact allowlist is configured', () => {
  assert.equal(normalizeScannerHost('http://10.200.56.80:8091/'), 'http://10.200.56.80:8091');
  assert.throws(() => normalizeScannerHost('file:///etc/passwd'), /valid HTTP/);
  assert.equal(isAllowedScannerHost('https://example.com', ''), true);
  assert.equal(isAllowedScannerHost('http://10.200.56.80:8091', '10.200.56.80:8091'), true);
  assert.equal(isAllowedScannerHost('http://10.200.56.80:8091', '10.200.56.80:80'), false);
});

test('validates page URLs and extracts safe same-origin Next.js script chunks', () => {
  const pageUrl = 'https://example.com/account?page=1';
  assert.equal(normalizeScannerPageUrl(pageUrl), pageUrl);
  assert.throws(() => normalizeScannerPageUrl('ftp://example.com/page'), /valid HTTP/);
  assert.throws(() => normalizeScannerPageUrl('https://user:pass@example.com/page'), /without credentials/);
  assert.deepEqual(extractPageChunkPaths([
    '<script src="/_next/static/chunks/main.js"></script>',
    '<link rel="modulepreload" href="/_next/static/chunks/app/page.js">',
    '<script src="https://cdn.example.net/_next/static/chunks/vendor.js"></script>',
    '<script>self.__next_f.push(["/_next/static/chunks/rsc.js"])</script>',
    '<script src="/_next/static/chunks/%2e%2e/secret.js"></script>',
  ].join(''), pageUrl), [
    '/_next/static/chunks/main.js',
    '/_next/static/chunks/app/page.js',
    '/_next/static/chunks/rsc.js',
  ]);
});

test('only permits globally routable addresses for hosted scans', () => {
  for (const address of ['127.0.0.1', '10.0.0.1', '172.16.0.1', '192.168.1.1', '169.254.169.254', '::1', 'fc00::1']) {
    assert.equal(isPublicScannerAddress(address), false, `${address} should be blocked`);
  }
  for (const address of ['8.8.8.8', '2606:4700:4700::1111']) {
    assert.equal(isPublicScannerAddress(address), true, `${address} should be allowed`);
  }
});

test('fetches a page and discovers its exposed chunks', async () => {
  const server = createServer((request, response) => {
    if (request.url === '/dashboard') {
      response.writeHead(200, { 'content-type': 'text/html' });
      response.end('<script src="/_next/static/chunks/main.js"></script>');
    } else {
      response.writeHead(404);
      response.end();
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const pageUrl = `http://127.0.0.1:${server.address().port}/dashboard`;
    assert.deepEqual(await discoverPageChunks(pageUrl), {
      origin: `http://127.0.0.1:${server.address().port}`,
      paths: ['/_next/static/chunks/main.js'],
      limitReached: false,
    });
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});

test('scans a chunk, discovers lazy chunks, and reports a public source map', async () => {
  const server = createServer((request, response) => {
    if (request.url === '/_next/static/chunks/main.js') {
      response.end('const password="exampleSecret"; import("static/chunks/lazy.js");');
    } else if (request.url === '/_next/static/chunks/main.js.map' && request.method === 'HEAD') {
      response.writeHead(200);
      response.end();
    } else {
      response.writeHead(404);
      response.end();
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const origin = `http://127.0.0.1:${server.address().port}`;
    const [result] = await scanChunkBatch({
      origin,
      paths: ['/_next/static/chunks/main.js'],
      keywords: [],
      options: { wholeWord: true, caseSensitive: false },
    });
    assert.equal(result.error, null);
    assert.deepEqual(result.lazyPaths, ['/_next/static/chunks/lazy.js']);
    assert.ok(result.findings.some((finding) => finding.pattern === 'Hardcoded credential assignment'));
    assert.ok(result.findings.some((finding) => finding.pattern === 'Public source map accessible'));
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});
