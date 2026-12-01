import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  BUILTIN_PLUGINS,
  DECLARED_SLOTS,
  PATCH_TYPES,
  authorizePluginCall,
  validatePluginManifest,
  validateSlotPatch,
} from "../public/lib/slot-contract.js";
import {
  LINK_LINTER_WORKER_SOURCE,
  WORD_METRICS_WORKER_SOURCE,
} from "../src/plugin-sources.ts";
import worker, { HOST_SHELL_CSP, PLUGIN_WORKER_CSP } from "../src/worker.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");

const wordMetricsManifest = BUILTIN_PLUGINS.find((p) => p.id === "word-metrics");
const linkLinterManifest = BUILTIN_PLUGINS.find((p) => p.id === "link-linter");

test("DECLARED_SLOTS and PATCH_TYPES match contract schema", () => {
  assert.deepEqual(Object.keys(DECLARED_SLOTS), [
    "header-badge",
    "sidebar-metrics",
    "inspector-cards",
  ]);
  assert.deepEqual(Object.keys(PATCH_TYPES), ["badge", "stat-list", "note-cards"]);
  assert.ok(wordMetricsManifest);
  assert.ok(linkLinterManifest);
});

test("validatePluginManifest accepts valid built-in manifests", () => {
  for (const plugin of BUILTIN_PLUGINS) {
    const res = validatePluginManifest(plugin);
    assert.equal(res.allowed, true);
    assert.equal(res.valid, true);
    assert.equal(res.errors.length, 0);
    assert.equal(res.normalizedManifest?.id, plugin.id);
  }
});

test("validatePluginManifest rejects restricted capabilities, HTML names, and slot mismatches", () => {
  const storageRes = validatePluginManifest({
    id: "bad-storage",
    name: "Storage Reader",
    version: "1.0.0",
    capabilities: ["host:storage", "read:doc"],
  });
  assert.equal(storageRes.allowed, false);
  assert.match(storageRes.reason, /host:storage/);

  const slotMismatchRes = validatePluginManifest({
    id: "missing-slot-cap",
    name: "Mismatch",
    version: "1.0.0",
    capabilities: ["read:doc"],
    slots: ["header-badge"],
  });
  assert.equal(slotMismatchRes.allowed, false);
  assert.match(slotMismatchRes.reason, /slot:header-badge/);

  const htmlNameRes = validatePluginManifest({
    id: "xss-name",
    name: "Plugin <script>alert(1)</script>",
    version: "1.0.0",
    capabilities: ["read:doc"],
  });
  assert.equal(htmlNameRes.allowed, false);
});

test("authorizePluginCall grants declared capabilities and denies undeclared or host:* calls", () => {
  const granted = authorizePluginCall({
    manifest: linkLinterManifest,
    capability: "emit:lint",
  });
  assert.equal(granted.allowed, true);

  const undeclaredSlot = authorizePluginCall({
    manifest: linkLinterManifest,
    capability: "slot:header-badge",
  });
  assert.equal(undeclaredSlot.allowed, false);
  assert.match(undeclaredSlot.reason, /undeclared capability/i);

  const storageDenied = authorizePluginCall({
    manifest: linkLinterManifest,
    capability: "host:storage",
  });
  assert.equal(storageDenied.allowed, false);
  assert.match(storageDenied.reason, /restricted capability/i);
});

test("validateSlotPatch normalizes valid patches for all 3 declared slots", () => {
  const badgeRes = validateSlotPatch({
    slotId: "header-badge",
    manifest: wordMetricsManifest,
    patch: {
      type: "badge",
      label: "  Word Metrics ",
      value: " 120 words ",
      tone: "ok",
    },
  });
  assert.equal(badgeRes.allowed, true);
  assert.deepEqual(badgeRes.sanitizedPatch, {
    type: "badge",
    label: "Word Metrics",
    value: "120 words",
    tone: "ok",
  });

  const statsRes = validateSlotPatch({
    slotId: "sidebar-metrics",
    manifest: wordMetricsManifest,
    patch: {
      type: "stat-list",
      title: "Telemetry",
      items: [{ label: "Words", value: "120", detail: "220 wpm" }],
    },
  });
  assert.equal(statsRes.allowed, true);
  assert.equal(statsRes.sanitizedPatch?.type, "stat-list");

  const cardsRes = validateSlotPatch({
    slotId: "inspector-cards",
    manifest: linkLinterManifest,
    patch: {
      type: "note-cards",
      title: "Link Lint",
      cards: [
        {
          severity: "warn",
          heading: "Line 4: Insecure HTTP URL",
          body: "Use https:// instead of http://",
          meta: "rule:transport-https",
        },
      ],
    },
  });
  assert.equal(cardsRes.allowed, true);
  assert.equal(cardsRes.sanitizedPatch?.type, "note-cards");
});

test("validateSlotPatch rejects undeclared slots, wrong patch types, forbidden keys, and HTML/script payloads", () => {
  const badSlot = validateSlotPatch({
    slotId: "footer-banner",
    manifest: wordMetricsManifest,
    patch: { type: "badge", label: "X", value: "Y" },
  });
  assert.equal(badSlot.allowed, false);

  const unauthorizedSlot = validateSlotPatch({
    slotId: "header-badge",
    manifest: linkLinterManifest,
    patch: { type: "badge", label: "Hijack", value: "1" },
  });
  assert.equal(unauthorizedSlot.allowed, false);

  const wrongType = validateSlotPatch({
    slotId: "header-badge",
    manifest: wordMetricsManifest,
    patch: {
      type: "stat-list",
      title: "Wrong",
      items: [{ label: "A", value: "1" }],
    },
  });
  assert.equal(wrongType.allowed, false);

  const xssScript = validateSlotPatch({
    slotId: "inspector-cards",
    manifest: linkLinterManifest,
    patch: {
      type: "note-cards",
      title: "XSS",
      cards: [
        {
          severity: "danger",
          heading: "Probe <script>alert(1)</script>",
          body: "Payload",
        },
      ],
    },
  });
  assert.equal(xssScript.allowed, false);
  assert.match(xssScript.reason, /disallowed HTML|script/i);

  const xssImgOnError = validateSlotPatch({
    slotId: "inspector-cards",
    manifest: linkLinterManifest,
    patch: {
      type: "note-cards",
      title: "XSS",
      cards: [
        {
          severity: "danger",
          heading: "Image Tag",
          body: "<img src=x onerror=alert(1)>",
        },
      ],
    },
  });
  assert.equal(xssImgOnError.allowed, false);

  const javascriptUri = validateSlotPatch({
    slotId: "header-badge",
    manifest: wordMetricsManifest,
    patch: {
      type: "badge",
      label: "javascript:alert(1)",
      value: "bad",
    },
  });
  assert.equal(javascriptUri.allowed, false);

  const forbiddenInnerHtmlProp = validateSlotPatch({
    slotId: "header-badge",
    manifest: wordMetricsManifest,
    patch: {
      type: "badge",
      label: "Safe",
      value: "Ok",
      innerHTML: "<b>nope</b>",
    },
  });
  assert.equal(forbiddenInnerHtmlProp.allowed, false);
  assert.match(forbiddenInnerHtmlProp.reason, /forbidden property/i);
});

test("Edge Worker serves /, /api/plugins, and /plugins/*.js with strict CSP headers", async () => {
  const indexHtml = await fs.readFile(path.join(ROOT_DIR, "public/index.html"), "utf8");
  const mockEnv = {
    ASSETS: {
      async fetch() {
        return new Response(indexHtml, {
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      },
    },
  };

  const homeRes = await worker.fetch(new Request("https://malleable.example/"), mockEnv);
  assert.equal(homeRes.status, 200);
  const homeCsp = homeRes.headers.get("content-security-policy") || "";
  assert.equal(homeCsp, HOST_SHELL_CSP);
  assert.ok(homeCsp.includes("script-src 'self'"));
  assert.ok(homeCsp.includes("worker-src 'self' blob:"));
  assert.ok(
    homeCsp.includes(
      "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*"
    )
  );
  assert.equal(homeRes.headers.get("x-frame-options"), null);
  const bodyHtml = await homeRes.text();
  assert.ok(bodyHtml.includes("Malleable Worker Shell"));

  const apiRes = await worker.fetch(
    new Request("https://malleable.example/api/plugins"),
    mockEnv
  );
  assert.equal(apiRes.status, 200);
  const apiJson = await apiRes.json();
  assert.equal(apiJson.plugins.length, 2);
  assert.equal(apiJson.slots.length, 3);
  assert.equal(apiJson.policies.pluginWorkerCsp, PLUGIN_WORKER_CSP);

  for (const pluginPath of ["/plugins/word-metrics.js", "/plugins/link-linter.js"]) {
    const pluginRes = await worker.fetch(
      new Request(`https://malleable.example${pluginPath}`),
      mockEnv
    );
    assert.equal(pluginRes.status, 200);
    assert.equal(
      pluginRes.headers.get("content-security-policy"),
      "default-src 'none'; script-src 'self'; connect-src 'none';"
    );
    assert.match(pluginRes.headers.get("content-type") || "", /application\/javascript/);
    const jsSource = await pluginRes.text();
    assert.ok(jsSource.includes("export const MANIFEST"));
    // Verify JS source parses cleanly once top-level export keyword is stripped
    assert.doesNotThrow(() => {
      new Function(jsSource.replace("export const MANIFEST", "const MANIFEST"));
    });
  }

  const missingPlugin = await worker.fetch(
    new Request("https://malleable.example/plugins/unknown.js"),
    mockEnv
  );
  assert.equal(missingPlugin.status, 404);
  assert.equal(missingPlugin.headers.get("content-security-policy"), PLUGIN_WORKER_CSP);

  const methodDenied = await worker.fetch(
    new Request("https://malleable.example/plugins/word-metrics.js", { method: "POST" }),
    mockEnv
  );
  assert.equal(methodDenied.status, 405);

  const staticCss = await worker.fetch(
    new Request("https://malleable.example/styles.css"),
    {
      ASSETS: {
        async fetch() {
          return new Response("body {}", {
            status: 200,
            headers: { "Content-Type": "text/css; charset=utf-8" },
          });
        },
      },
    }
  );
  assert.equal(staticCss.status, 200);
  assert.equal(staticCss.headers.get("cache-control"), "no-cache");
  assert.equal(staticCss.headers.get("content-security-policy"), HOST_SHELL_CSP);
  assert.equal(staticCss.headers.get("x-frame-options"), null);
});

test("Client runtime files contain zero innerHTML or unsafe DOM HTML sinks", async () => {
  const clientFiles = ["public/app.js", "public/lib/slot-contract.js", "public/index.html"];
  for (const relPath of clientFiles) {
    const content = await fs.readFile(path.join(ROOT_DIR, relPath), "utf8");
    assert.equal(
      /\.innerHTML\b/.test(content),
      false,
      `${relPath} must not write or read .innerHTML`
    );
    assert.equal(
      /\.outerHTML\b/.test(content),
      false,
      `${relPath} must not write or read .outerHTML`
    );
    assert.equal(
      /\.insertAdjacentHTML\b/.test(content),
      false,
      `${relPath} must not call .insertAdjacentHTML`
    );
    assert.equal(
      /\bdocument\.write\s*\(/.test(content),
      false,
      `${relPath} must not call document.write()`
    );
  }
});

function bootPluginInHarness(source) {
  const listeners = new Map();
  const posted = [];
  const mockSelf = {
    location: { origin: "https://malleable.example" },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    postMessage(msg) {
      posted.push(msg);
    },
  };
  const body = source.replace("export const MANIFEST", "const MANIFEST");
  const fn = new Function("self", "fetch", body);
  fn(mockSelf, async () => {
    throw new Error("Refused to connect under CSP connect-src 'none'");
  });

  return {
    posted,
    async dispatch(data) {
      const handlers = listeners.get("message") || [];
      for (const h of handlers) {
        await h({ data });
      }
    },
  };
}

test("word-metrics and link-linter worker modules execute end-to-end against slot-contract", async () => {
  const wm = bootPluginInHarness(WORD_METRICS_WORKER_SOURCE);
  assert.equal(wm.posted.length, 1);
  assert.equal(wm.posted[0].type, "plugin:ready");
  const wmManifestCheck = validatePluginManifest(wm.posted[0].manifest);
  assert.equal(wmManifestCheck.valid, true);

  await wm.dispatch({
    type: "host:init",
    doc: {
      title: "Sample <script>Title</script>",
      text: "Hello world.\n\nThis draft has two short paragraphs.",
      updatedAt: "2026-12-01T00:00:00Z",
    },
  });

  const wmPatches = wm.posted.filter((m) => m.type === "plugin:patch");
  assert.equal(wmPatches.length, 2);
  for (const frame of wmPatches) {
    const res = validateSlotPatch({
      slotId: frame.slotId,
      patch: frame.patch,
      manifest: wm.posted[0].manifest,
    });
    assert.equal(res.allowed, true, res.reason);
  }

  const ll = bootPluginInHarness(LINK_LINTER_WORKER_SOURCE);
  assert.equal(ll.posted.length, 1);
  assert.equal(ll.posted[0].type, "plugin:ready");
  const llManifest = ll.posted[0].manifest;
  assert.equal(validatePluginManifest(llManifest).valid, true);

  await ll.dispatch({
    type: "host:init",
    doc: {
      title: "Lint Test",
      text: [
        "# Top Heading",
        "### Skipped Heading",
        "Insecure link http://example.com/feed and bare https://example.org/spec",
        "Bad anchor [click here](https://example.org) and TODO: fix",
      ].join("\n"),
      updatedAt: "2026-12-01T00:00:00Z",
    },
  });

  const lintCall = ll.posted.find((m) => m.type === "plugin:call");
  assert.ok(lintCall);
  assert.equal(
    authorizePluginCall({ manifest: llManifest, capability: lintCall.capability }).allowed,
    true
  );
  assert.ok(lintCall.payload.issueCount >= 4);

  const llPatch = ll.posted.find((m) => m.type === "plugin:patch");
  assert.ok(llPatch);
  const llPatchCheck = validateSlotPatch({
    slotId: llPatch.slotId,
    patch: llPatch.patch,
    manifest: llManifest,
  });
  assert.equal(llPatchCheck.allowed, true, llPatchCheck.reason);

  // Exercise the three adversarial probes
  const beforeProbeIdx = ll.posted.length;
  await ll.dispatch({ type: "host:command", command: "probe:undeclared-storage", requestId: "p1" });
  const storageProbe = ll.posted[beforeProbeIdx];
  assert.equal(storageProbe.capability, "host:storage");
  assert.equal(
    authorizePluginCall({ manifest: llManifest, capability: storageProbe.capability }).allowed,
    false
  );

  await ll.dispatch({ type: "host:command", command: "probe:xss-patch" });
  const xssProbe = ll.posted[beforeProbeIdx + 1];
  assert.equal(
    validateSlotPatch({
      slotId: xssProbe.slotId,
      patch: xssProbe.patch,
      manifest: llManifest,
    }).allowed,
    false
  );

  await ll.dispatch({ type: "host:command", command: "probe:undeclared-slot" });
  const slotProbe = ll.posted[beforeProbeIdx + 2];
  assert.equal(
    validateSlotPatch({
      slotId: slotProbe.slotId,
      patch: slotProbe.patch,
      manifest: llManifest,
    }).allowed,
    false
  );

  await ll.dispatch({ type: "host:command", command: "probe:network-fetch" });
  const netProbe = ll.posted[beforeProbeIdx + 3];
  assert.equal(netProbe.type, "plugin:telemetry");
  assert.equal(netProbe.blocked, true);
});
