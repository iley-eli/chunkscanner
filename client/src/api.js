export const api = {
  async chunkScannerBatch({ host, paths, keywords, options, signal }) {
    const response = await fetch('/api/tools/chunk-scanner/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host, paths, keywords, options }),
      signal,
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(result.error || response.statusText || 'Chunk scan request failed.');
    }
    return result.results;
  },
};
