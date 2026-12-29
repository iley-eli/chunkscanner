export const api = {
  async discoverChunkPaths({ url, signal }) {
    const response = await fetch('/api/tools/chunk-scanner/discover', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
      signal,
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(result.error || response.statusText || 'Chunk discovery failed.');
    }
    return result;
  },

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
