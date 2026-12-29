import { useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api.js';
import { DEFAULT_SCANNER_KEYWORDS, extractChunkPaths, maskFindingSnippet } from '../utils/chunkScanner.js';
import { loadToolState, saveToolState } from '../utils/toolState.js';

const PAGE_SIZE = 25;

export default function ChunkScanner({ userId }) {
  const storageKey = `vapt:tool:chunk-scanner:${userId}`;
  const saved = useMemo(() => loadToolState(storageKey, {
    inputMode: 'automatic',
    pageUrl: '',
    payload: '',
    host: 'http://10.200.56.80:8091/',
    keywords: DEFAULT_SCANNER_KEYWORDS,
    keywordInput: '',
    wholeWord: true,
    caseSensitive: false,
    findings: [],
    errors: [],
    scanned: 0,
    failed: 0,
    discoveredCount: 0,
    progress: { done: 0, total: 0 },
    limitReached: false,
    message: '',
    revealed: [],
    keywordFilter: '',
    severityFilter: '',
    chunkFilter: '',
    search: '',
    page: 1,
  }), [storageKey]);
  const [inputMode, setInputMode] = useState(saved.inputMode === 'manual' ? 'manual' : 'automatic');
  const [pageUrl, setPageUrl] = useState(saved.pageUrl);
  const [payload, setPayload] = useState(saved.payload);
  const [host, setHost] = useState(saved.host);
  const [keywords, setKeywords] = useState(saved.keywords);
  const [keywordInput, setKeywordInput] = useState(saved.keywordInput);
  const [wholeWord, setWholeWord] = useState(saved.wholeWord);
  const [caseSensitive, setCaseSensitive] = useState(saved.caseSensitive);
  const [findings, setFindings] = useState(saved.findings);
  const [errors, setErrors] = useState(saved.errors);
  const [scanned, setScanned] = useState(saved.scanned);
  const [failed, setFailed] = useState(saved.failed);
  const [discoveredCount, setDiscoveredCount] = useState(saved.discoveredCount);
  const [progress, setProgress] = useState(saved.progress);
  const [discoveredPaths, setDiscoveredPaths] = useState([]);
  const [running, setRunning] = useState(false);
  const [limitReached, setLimitReached] = useState(saved.limitReached);
  const [message, setMessage] = useState(saved.message);
  const [revealed, setRevealed] = useState(() => new Set(saved.revealed));
  const [keywordFilter, setKeywordFilter] = useState(saved.keywordFilter);
  const [severityFilter, setSeverityFilter] = useState(saved.severityFilter);
  const [chunkFilter, setChunkFilter] = useState(saved.chunkFilter);
  const [search, setSearch] = useState(saved.search);
  const [page, setPage] = useState(saved.page);
  const stopRef = useRef(false);
  const abortRef = useRef(null);

  useEffect(() => () => {
    stopRef.current = true;
    abortRef.current?.abort();
  }, []);

  useEffect(() => {
    saveToolState(storageKey, {
      inputMode, pageUrl, payload, host, keywords, keywordInput, wholeWord, caseSensitive,
      findings, errors, scanned, failed, discoveredCount, progress,
      limitReached, message, revealed: [...revealed], keywordFilter,
      severityFilter, chunkFilter, search, page,
    });
  }, [
    storageKey, inputMode, pageUrl, payload, host, keywords, keywordInput, wholeWord, caseSensitive,
    findings, errors, scanned, failed, discoveredCount, progress,
    limitReached, message, revealed, keywordFilter, severityFilter, chunkFilter, search, page,
  ]);

  const pastedChunkPaths = useMemo(() => extractChunkPaths(payload), [payload]);
  const chunkPaths = inputMode === 'automatic' ? discoveredPaths : pastedChunkPaths;
  const displayOrigin = inputMode === 'automatic'
    ? (() => {
      try {
        return new URL(pageUrl).origin;
      } catch {
        return '';
      }
    })()
    : host.replace(/\/+$/, '');
  const allChunks = useMemo(() => [...new Set(findings.map((item) => item.chunk))].sort(), [findings]);
  const allPatterns = useMemo(() => [...new Set(findings.map((item) => item.pattern))].sort(), [findings]);
  const filteredFindings = useMemo(() => findings.filter((item) => {
    if (severityFilter && item.severity !== severityFilter) return false;
    if (keywordFilter && item.pattern !== keywordFilter) return false;
    if (chunkFilter && item.chunk !== chunkFilter) return false;
    const query = search.trim().toLowerCase();
    return !query || `${item.chunk} ${item.pattern} ${item.value} ${item.snippet}`.toLowerCase().includes(query);
  }), [findings, severityFilter, keywordFilter, chunkFilter, search]);
  const pageCount = Math.max(1, Math.ceil(filteredFindings.length / PAGE_SIZE));
  const visibleFindings = filteredFindings.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);
  const progressPercent = progress.total ? Math.min(100, Math.round(progress.done / progress.total * 100)) : 0;
  const summaryChunkCount = progress.done || running ? discoveredCount : chunkPaths.length;

  const addKeyword = (event) => {
    event.preventDefault();
    const keyword = keywordInput.trim();
    if (keyword && !keywords.some((item) => item.toLowerCase() === keyword.toLowerCase())) {
      setKeywords((items) => [...items, keyword]);
    }
    setKeywordInput('');
  };

  const uploadPayload = async (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      setPayload(await file.text());
      setMessage('');
    } catch {
      setMessage('Could not read the selected file. Try another text file.');
    } finally {
      event.target.value = '';
    }
  };

  const stopScan = () => {
    stopRef.current = true;
    abortRef.current?.abort();
    setRunning(false);
    setMessage('Scan stopped.');
  };

  const scanAll = async () => {
    let origin;
    let pageUrlToScan = '';
    let initialPaths = [];
    if (inputMode === 'automatic') {
      try {
        const parsed = new URL(pageUrl);
        if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.hash) {
          throw new Error();
        }
        pageUrlToScan = parsed.href;
        origin = parsed.origin;
      } catch {
        setMessage('Enter a valid HTTP(S) page URL without credentials or a fragment.');
        return;
      }
    } else {
      if (!payload.trim()) {
        setMessage('Paste or upload the page data or chunk links before scanning.');
        return;
      }
      initialPaths = pastedChunkPaths;
      if (!initialPaths.length) {
        setMessage('No /_next/static/chunks/*.js paths were found in the pasted data.');
        return;
      }
      try {
        const parsed = new URL(host);
        if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password
          || (parsed.pathname !== '/' && parsed.pathname) || parsed.search || parsed.hash) {
          throw new Error();
        }
        origin = parsed.origin;
      } catch {
        setMessage('Enter a valid HTTP(S) host URL without credentials, a path, or query parameters.');
        return;
      }
    }

    stopRef.current = false;
    abortRef.current = new AbortController();
    setRunning(true);
    setFindings([]);
    setErrors([]);
    setScanned(0);
    setFailed(0);
    setDiscoveredCount(0);
    setLimitReached(false);
    setProgress({ done: 0, total: 0 });
    setDiscoveredPaths(inputMode === 'manual' ? initialPaths : []);
    setRevealed(new Set());
    setMessage(inputMode === 'automatic' ? 'Discovering exposed chunk links…' : '');
    setPage(1);

    let discoveryLimitReached = false;
    if (inputMode === 'automatic') {
      try {
        const discovery = await api.discoverChunkPaths({
          url: pageUrlToScan,
          signal: abortRef.current.signal,
        });
        if (stopRef.current) {
          abortRef.current = null;
          return;
        }
        origin = discovery.origin;
        initialPaths = discovery.paths;
        discoveryLimitReached = discovery.limitReached;
        setDiscoveredPaths(initialPaths);
        setDiscoveredCount(initialPaths.length);
        if (!initialPaths.length) {
          setMessage('No exposed Next.js JavaScript chunks were found. Try paste mode if you have the page data.');
          setRunning(false);
          abortRef.current = null;
          return;
        }
      } catch (error) {
        if (!stopRef.current) {
          setMessage(error.message || 'Page chunk discovery failed.');
          setRunning(false);
        }
        abortRef.current = null;
        return;
      }
    }

    const pending = [];
    const scheduled = new Set();
    const discovered = new Set();
    let hitLimit = discoveryLimitReached;
    const addPath = (path) => {
      if (!path.startsWith('/_next/static/') || path.includes('..')) return;
      const url = `${origin.replace(/\/+$/, '')}/${path.replace(/^\/+/, '')}`;
      if (discovered.has(url)) return;
      discovered.add(url);
      if (scheduled.size >= 500) {
        hitLimit = true;
        return;
      }
      scheduled.add(url);
      pending.push(path);
    };
    initialPaths.forEach(addPath);
    setDiscoveredCount(discovered.size);
    setLimitReached(hitLimit);
    setProgress({ done: 0, total: scheduled.size });
    setMessage('');

    let done = 0;
    let successCount = 0;
    let failureCount = 0;
    let requestFailed = false;
    const found = [];
    const fileErrors = [];
    while (pending.length && !stopRef.current) {
      const batch = pending.splice(0, 5);
      try {
        const results = await api.chunkScannerBatch({
          host: origin,
          paths: batch,
          keywords,
          options: { wholeWord, caseSensitive },
          signal: abortRef.current.signal,
        });
        for (const result of results) {
          done += 1;
          if (result.error) {
            failureCount += 1;
            fileErrors.push({ path: result.path, error: result.error });
          } else {
            successCount += 1;
            found.push(...result.findings);
            result.lazyPaths.forEach(addPath);
          }
        }
        setFindings([...found]);
        setErrors([...fileErrors]);
        setScanned(successCount);
        setFailed(failureCount);
        setProgress({ done, total: scheduled.size });
        setDiscoveredCount(discovered.size);
        setLimitReached(hitLimit);
      } catch (error) {
        if (!stopRef.current) {
          setMessage(error.message || 'The scan request failed.');
          requestFailed = true;
        }
        break;
      }
    }
    if (!stopRef.current) {
      if (!requestFailed) setMessage(hitLimit ? 'Scan complete. The 500-file safety limit was reached.' : 'Scan complete.');
      setRunning(false);
    }
    abortRef.current = null;
  };

  const toggleReveal = (index) => {
    setRevealed((previous) => {
      const next = new Set(previous);
      if (next.has(index)) next.delete(index);
      else next.add(index);
      return next;
    });
  };

  return (
    <section className="chunk-scanner">
      <div className="card scanner-input-card">
        <div className="chunk-page-head">
          <div>
            <div className="eyebrow">Internal security tool</div>
            <h2>Chunk Scanner</h2>
            <p className="muted">Check your application’s JavaScript chunks for exposed secrets and internal references.</p>
          </div>
        </div>
        <div className="scanner-options scanner-mode-options" role="radiogroup" aria-label="Chunk discovery mode">
          <label>
            <input type="radio" name="chunk-discovery-mode" checked={inputMode === 'automatic'} onChange={() => setInputMode('automatic')} />
            Automatic discovery
          </label>
          <label>
            <input type="radio" name="chunk-discovery-mode" checked={inputMode === 'manual'} onChange={() => setInputMode('manual')} />
            Paste page data
          </label>
        </div>
        <div className={`scanner-fields${inputMode === 'automatic' ? ' scanner-fields-auto' : ''}`}>
          {inputMode === 'automatic' ? (
            <label className="field">
              <span>Page URL</span>
              <input className="input" value={pageUrl} onChange={(event) => { setPageUrl(event.target.value); setDiscoveredPaths([]); }} placeholder="https://example.com/page" />
              <small className="muted">The server fetches this page and discovers its exposed Next.js chunks. The page must be publicly accessible.</small>
            </label>
          ) : (
            <>
              <label className="field">
                <span>Host</span>
                <input className="input" value={host} onChange={(event) => setHost(event.target.value)} placeholder="https://example.com/" />
              </label>
              <div className="scanner-payload-field">
                <label className="field">
                  <span>Page data or chunk links <small>(Next.js RSC payload or URLs)</small></span>
                  <textarea className="input scanner-payload mono" value={payload} onChange={(event) => setPayload(event.target.value)} placeholder="Paste the captured page response or chunk links here." />
                </label>
                <div className="scanner-upload-row">
                  <label className="btn">
                    Upload payload
                    <input type="file" accept=".txt,.html,.json,text/plain,text/html,application/json" onChange={uploadPayload} hidden />
                  </label>
                </div>
              </div>
            </>
          )}
        </div>

        <div className="scanner-keywords">
          <div className="scanner-keyword-header">
            <div>
              <div className="scanner-section-title">Scan keywords</div>
              <p className="muted">Match these terms in the downloaded chunks.</p>
            </div>
            <form className="scanner-keyword-form" onSubmit={addKeyword}>
              <input className="input" aria-label="Add keyword" value={keywordInput} onChange={(event) => setKeywordInput(event.target.value)} placeholder="Add a keyword" />
              <button type="submit" className="btn" disabled={!keywordInput.trim()}>Add</button>
            </form>
          </div>
          <div className="scanner-keyword-footer">
            <div className="scanner-chips">
              {keywords.map((keyword) => (
                <span className="scanner-chip" key={keyword}>{keyword}
                  <button type="button" aria-label={`Remove ${keyword}`} onClick={() => setKeywords((items) => items.filter((item) => item !== keyword))}>×</button>
                </span>
              ))}
            </div>
            <div className="scanner-options">
              <label><input type="checkbox" checked={wholeWord} onChange={(event) => setWholeWord(event.target.checked)} /> Whole word</label>
              <label><input type="checkbox" checked={caseSensitive} onChange={(event) => setCaseSensitive(event.target.checked)} /> Case sensitive</label>
            </div>
          </div>
        </div>

        <div className="scanner-extracted">
          <div className="scanner-section-title">Extracted JavaScript chunks <span className="count">{chunkPaths.length}</span></div>
          {chunkPaths.length ? (
            <div className="scanner-chunk-list" aria-label="Extracted JavaScript chunk paths">
              {chunkPaths.map((path) => (
                <code key={path}>{`${displayOrigin}${path}`}</code>
              ))}
            </div>
          ) : <p className="muted">{inputMode === 'automatic' ? 'Chunk links will appear here after discovery.' : 'Paste page data or chunk links to extract paths.'}</p>}
        </div>

        <div className="scanner-actions">
          <button type="button" className="btn primary" onClick={scanAll} disabled={running}>Scan all chunks</button>
          {running && <button type="button" className="btn danger" onClick={stopScan}>Stop</button>}
          {message && <span className={running || message.startsWith('Scan complete') || message === 'Scan stopped.' ? 'muted' : 'scanner-error'} role="status">{message}</span>}
        </div>
        {(running || progress.done > 0) && (
          <div className="scanner-progress" aria-label="Scan progress">
            <div className="scanner-progress-track"><div style={{ width: `${progressPercent}%` }} /></div>
            <span className="muted">{progress.done} / {progress.total} files processed{running ? '…' : ''}</span>
          </div>
        )}
      </div>

      <div className="scanner-summary">
        <div className="card"><span>Chunks found</span><strong>{summaryChunkCount}</strong></div>
        <div className="card"><span>Scanned</span><strong>{scanned}</strong></div>
        <div className="card"><span>Failed</span><strong>{failed}</strong></div>
        <div className="card"><span>Total findings</span><strong>{findings.length}</strong></div>
      </div>

      {limitReached && <div className="scanner-notice">The scan reached its 500-file limit. Additional chunks were not queued.</div>}
      {errors.length > 0 && (
        <div className="card scanner-errors">
          <strong>Files that could not be scanned</strong>
          {errors.map((item) => <div key={item.path}><code>{item.path}</code><span>{item.error}</span></div>)}
        </div>
      )}

      <div className="card scanner-results">
        <div className="toolbar scanner-toolbar">
          <strong>Findings <span className="count">{filteredFindings.length}</span></strong>
          <div className="scanner-filter-grid">
            <input className="input" aria-label="Search findings" placeholder="Search findings" value={search} onChange={(event) => { setSearch(event.target.value); setPage(1); }} />
            <select className="input scanner-filter" aria-label="Filter by severity" value={severityFilter} onChange={(event) => { setSeverityFilter(event.target.value); setPage(1); }}>
              <option value="">All severities</option>
              {['High', 'Medium', 'Low'].map((severity) => <option key={severity}>{severity}</option>)}
            </select>
            <select className="input scanner-filter" aria-label="Filter by pattern" value={keywordFilter} onChange={(event) => { setKeywordFilter(event.target.value); setPage(1); }}>
              <option value="">All keywords / patterns</option>
              {allPatterns.map((pattern) => <option key={pattern}>{pattern}</option>)}
            </select>
            <select className="input scanner-filter" aria-label="Filter by chunk" value={chunkFilter} onChange={(event) => { setChunkFilter(event.target.value); setPage(1); }}>
              <option value="">All chunks</option>
              {allChunks.map((chunk) => <option key={chunk}>{chunk}</option>)}
            </select>
          </div>
        </div>
        <div className="table-wrap scanner-table-wrap">
          {visibleFindings.length ? (
            <table className="grid scanner-table">
              <thead><tr><th>Severity</th><th>Chunk</th><th>Matched keyword / pattern</th><th>Position</th><th>Value and context</th></tr></thead>
              <tbody>
                {visibleFindings.map((item, index) => {
                  const key = `${item.chunk}:${item.position}:${item.pattern}:${index}`;
                  const isRevealed = revealed.has(key);
                  return (
                    <tr key={key}>
                      <td><span className={`sev sev-${item.severity}`}>{item.severity}</span></td>
                      <td><code>{item.chunk}</code></td>
                      <td>{item.pattern}</td>
                      <td>{item.position}</td>
                      <td className="scanner-context">
                        <pre className="mono">{isRevealed ? item.snippet : maskFindingSnippet(item)}</pre>
                        <button type="button" className="btn ghost sm" onClick={() => toggleReveal(key)}>{isRevealed ? 'Hide' : 'Reveal'}</button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          ) : <div className="empty">{findings.length ? 'No findings match these filters.' : 'No findings yet. Enter a page URL or paste page data, then scan its chunks.'}</div>}
        </div>
        <div className="scanner-pagination">
          <span className="muted">Page {page} of {pageCount}</span>
          <div>
            <button type="button" className="btn sm" onClick={() => setPage((value) => Math.max(1, value - 1))} disabled={page <= 1}>Previous</button>
            <button type="button" className="btn sm" onClick={() => setPage((value) => Math.min(pageCount, value + 1))} disabled={page >= pageCount}>Next</button>
          </div>
        </div>
      </div>
    </section>
  );
}
