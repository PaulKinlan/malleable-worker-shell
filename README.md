# Malleable Worker Shell

A standalone prototype demonstrating capability-gated plugin execution across three Worker hosting modes (Built-in HTTP Dedicated Workers, Same-Origin Blob Workers, and Opaque-Iframe Blob Workers) with host-enforced capability attenuation, typed JSON slot patching, interactive slot edit proposals, and flood/timeout watchdogs.

## Architecture

1. **Pure Slot Contract (`public/lib/slot-contract.js`)**:
   - Declares three host UI slots (`header-badge`, `sidebar-metrics`, `inspector-cards`) and three typed patch schemas (`badge`, `stat-list`, `note-cards` with optional typed `action` descriptors).
   - Validates plugin manifests via `validatePluginManifest(manifest)` and caches validated/attenuated frozen manifests to avoid redundant re-validation on every message.
   - Enforces host-side capability attenuation via `attenuateManifest(manifest, hostGrantedCapabilities)` and static pre-spawn inspection via `extractManifestPreview(source)`.
   - Validates runtime capability requests via `authorizePluginCall`, typed UI patches via `validateSlotPatch`, and round-trip edit proposals via `validateEditProposal`.
   - Rejects HTML tags, `<script>` payloads, comments/declarations (`<!--`, `<!`), `javascript:` URIs, inline event handlers, and forbidden properties while permitting plain technical prose and TypeScript generics such as `Array<string>`, `Map<string, number>`, and `a <b`.

2. **Worker Flood & Timeout Watchdog (`public/lib/worker-watchdog.js`)**:
   - Sliding-window message rate limiter (`40 frames / 1000ms` default) and cancelable execution timeout watchdog (`1500ms` command / `2000ms` startup) that automatically terminate runaway custom Workers.

3. **Cloudflare Edge Worker (`src/worker.ts`)**:
   - Serves `GET /` with `HOST_SHELL_CSP` (`script-src 'self'; worker-src 'self' blob:; frame-src 'self'; frame-ancestors ...`).
   - Serves `GET /api/plugins` with `API_RESPONSE_CSP` and `Referrer-Policy`.
   - Serves built-in Worker modules (`/plugins/word-metrics.js`, `/plugins/link-linter.js`) with `PLUGIN_WORKER_CSP` (`default-src 'none'; script-src 'self'; connect-src 'none';`).
   - Serves `/sandbox-worker-host` and `/sandbox-worker-host.js` to host custom Blob Workers inside an opaque `<iframe sandbox="allow-scripts">` (`origin === "null"`, `connect-src 'none'`, `worker-src blob:`) over a transferred `MessageChannel`, with zero inline `<script>` or `srcdoc`.

4. **Host Shell (`public/index.html`, `public/styles.css`, `public/app.js`)**:
   - Renders validated patches using `document.createElement` and `.textContent` only (zero `innerHTML`).
   - Includes a live **Worker Isolation Reality Matrix** probing `fetch("/api/plugins")`, `indexedDB.open()`, OPFS (`navigator.storage.getDirectory()`), and `BroadcastChannel` across all three hosting modes.
   - Includes a **Host Manifest Review & Capability Attenuation Card** with live capability toggles and isolation mode selector.
   - Supports interactive `slot:action` -> `plugin:propose-edit` round-trips with host confirmation and RTT/byte telemetry.
   - Supports `?embed=1` compact framing with a `ResizeObserver` `aifocus:lab-height` bridge, light/dark color tokens, and a responsive `@container arch-diagram`.

## Development & Verification

```sh
npm run check
npm run dev
```

## Primary References

- [Extensible Web Apps (aifoc.us)](https://aifoc.us/extensible-web-apps/)
- [Embedding (aifoc.us)](https://aifoc.us/embedding/)
- [Elements (aifoc.us)](https://aifoc.us/elements/)
- [MDN: Web Workers API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Workers_API)
- [MDN: CSP worker-src](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/worker-src)
