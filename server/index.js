import 'dotenv/config';
import express from 'express';
import {
  discoverPageChunks,
  isAllowedScannerHost,
  normalizeScannerHost,
  normalizeScannerPageUrl,
  scanChunkBatch,
} from './chunkScanner.js';
import { isSafeChunkPath } from '../client/src/utils/chunkScanner.js';

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));

app.post('/api/tools/chunk-scanner/discover', async (req, res) => {
  let pageUrl;
  try {
    pageUrl = normalizeScannerPageUrl(req.body?.url);
  } catch (error) {
    return res.status(400).json({ error: error.message });
  }

  const origin = new URL(pageUrl).origin;
  const allowedHosts = process.env.CHUNK_SCANNER_ALLOWED_HOSTS;
  if (!isAllowedScannerHost(origin, allowedHosts)) {
    return res.status(403).json({ error: 'This host is not listed in CHUNK_SCANNER_ALLOWED_HOSTS.' });
  }

  const controller = new AbortController();
  const closeResponse = () => {
    if (!res.writableEnded) controller.abort();
  };
  res.on('close', closeResponse);
  try {
    const discovery = await discoverPageChunks(pageUrl, controller.signal);
    if (!res.destroyed) res.json(discovery);
  } catch (error) {
    if (!res.destroyed) {
      res.status(502).json({ error: error.message || 'Unable to discover page chunks.' });
    }
  } finally {
    res.off('close', closeResponse);
  }
});

app.post('/api/tools/chunk-scanner/scan', async (req, res, next) => {
  try {
    let origin;
    try {
      origin = normalizeScannerHost(req.body.host);
    } catch (error) {
      return res.status(400).json({ error: error.message });
    }

    const allowedHosts = process.env.CHUNK_SCANNER_ALLOWED_HOSTS;
    if (!isAllowedScannerHost(origin, allowedHosts)) {
      return res.status(403).json({
        error: 'This host is not listed in CHUNK_SCANNER_ALLOWED_HOSTS.',
      });
    }

    const { paths, keywords, options } = req.body;
    if (!Array.isArray(paths) || paths.length < 1 || paths.length > 5
      || paths.some((chunkPath) => !isSafeChunkPath(chunkPath))) {
      return res.status(400).json({ error: 'Provide between 1 and 5 safe JavaScript chunk paths per request.' });
    }
    if (!Array.isArray(keywords) || keywords.length > 100
      || keywords.some((keyword) => typeof keyword !== 'string' || keyword.length > 100)) {
      return res.status(400).json({ error: 'The keyword list is invalid.' });
    }
    if (!options || typeof options.wholeWord !== 'boolean' || typeof options.caseSensitive !== 'boolean') {
      return res.status(400).json({ error: 'Scanner matching options are invalid.' });
    }

    const controller = new AbortController();
    const closeResponse = () => {
      if (!res.writableEnded) controller.abort();
    };
    res.on('close', closeResponse);
    try {
      const results = await scanChunkBatch({
        origin,
        paths,
        keywords,
        options,
        signal: controller.signal,
      });
      if (!res.destroyed) res.json({ results });
    } finally {
      res.off('close', closeResponse);
    }
  } catch (error) {
    next(error);
  }
});

app.use((error, _req, res, _next) => {
  const status = error.status || error.statusCode || 500;
  res.status(status).json({
    error: status === 413 ? 'Request body exceeds the 1 MB limit.' : 'Chunk scan request failed.',
  });
});

export default app;

if (process.env.VERCEL !== '1') {
  const port = Number(process.env.PORT || 4000);
  app.listen(port, '127.0.0.1', () => {
    console.log(`Chunk Scanner API listening on http://127.0.0.1:${port}`);
  });
}
