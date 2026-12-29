# Standalone Chunk Scanner

This folder is a self-contained copy of the VAPT tracker’s Chunk Scanner. It does not need the tracker, its database, or its login system.

## Run it

1. Install Node.js 18 or newer.
2. Open a terminal in this folder and install dependencies:

   ```powershell
   npm install
   ```

3. Start the app:

   ```powershell
   npm run dev
   ```

4. Open the local URL printed by Vite (normally `http://localhost:5173`).

No `.env` file is required. By default, the scanner accepts any page URL or host you enter. To restrict it, optionally set `CHUNK_SCANNER_ALLOWED_HOSTS` to comma-separated exact host[:port] entries.

## Scan a page

Automatic discovery is the default: enter a page URL and choose **Scan all chunks**. The server fetches the page, extracts same-origin Next.js JavaScript links, then scans those chunks and any lazy chunks they reference. The page must be publicly accessible; redirects, login-protected pages, and chunks loaded only after browser interaction may not be discovered.

To discover chunks yourself, switch to **Paste page data** and paste a captured Next.js page payload or chunk links, then enter the site host. This mode keeps the original manual workflow.

## Deploy to Vercel

Import this repository into Vercel and deploy with the default project settings. `vercel.json` configures the Vite build output, and the API is served as a Vercel Function. No environment variables are required. Vercel deployments only scan publicly routable hosts; local/private network addresses are blocked.

The app stores its current form and results in this browser’s local storage. Use **Clear site data** in the browser to remove them.

## Included files

- `client/src/components/ChunkScanner.jsx` — scanner interface and scan workflow
- `client/src/utils/chunkScanner.js` — path extraction and safe-path validation
- `client/src/utils/toolState.js` — browser local-storage persistence
- `server/chunkScanner.js` — chunk fetching and finding detection
- `server/index.js` — small API with host allowlisting

Copy the whole `chunk-scanner` folder to another location. There is no dependency on files outside it.

Only scan systems you are authorized to assess.
