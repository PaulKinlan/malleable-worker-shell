# Malleable Worker Shell

A standalone prototype demonstrating capability-gated plugin execution inside Dedicated Web Workers (`worker-src 'self' blob:`) with strict typed JSON slot patching on the host document.

## Architecture

1. **Pure Slot Contract (`public/lib/slot-contract.js`)**:
   - Declares three host UI slots (`header-badge`, `sidebar-metrics`, `inspector-cards`) and three typed patch schemas (`badge`, `stat-list`, `note-cards`).
   - Validates plugin manifests via `validatePluginManifest(manifest)`.
   - Checks runtime capability requests via `authorizePluginCall({ manifest, capability })`, rejecting undeclared or restricted `host:*` capabilities such as `host:storage`.
   - Checks UI patches via `validateSlotPatch({ slotId, patch, manifest })`, rejecting raw HTML tags, `<script>` payloads, `javascript:` URIs, inline event handlers, and forbidden properties (`innerHTML`, `html`).

2. **Cloudflare Edge Worker (`src/worker.ts`)**:
   - Serves `GET /` with CSP `script-src 'self'; worker-src 'self' blob:; frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*;`.
   - Serves `GET /api/plugins` returning the active contract schema and built-in plugin manifest descriptors.
   - Serves isolated Dedicated Worker modules (`GET /plugins/word-metrics.js`, `GET /plugins/link-linter.js`) with Worker CSP `default-src 'none'; script-src 'self'; connect-src 'none';`.

3. **Host Shell (`public/index.html`, `public/styles.css`, `public/app.js`)**:
   - Renders validated patches using `document.createElement` and `.textContent` only (zero `innerHTML`).
   - Broadcasts `doc:updated` events over `postMessage` only to mounted plugins holding `read:doc`.
   - Includes a live Custom Plugin Editor that compiles user-edited ES modules into `Blob` URLs and mounts them via `new Worker(blobUrl, { type: "module" })`.
   - Includes a dark Wire & Capability Gate Inspector (`<details name="wire" open>`) displaying allowed/denied frames and live HTTP response headers.

## Development & Verification

```sh
npm install
npm run check
npm run dev
```

## Primary References

- [Extensible Web Apps (aifoc.us)](https://aifoc.us/extensible-web-apps/)
- [Embedding (aifoc.us)](https://aifoc.us/embedding/)
- [Elements (aifoc.us)](https://aifoc.us/elements/)
- [MDN: Web Workers API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Workers_API)
- [MDN: CSP worker-src](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/worker-src)
