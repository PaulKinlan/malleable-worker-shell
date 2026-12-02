import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  BUILTIN_PLUGINS,
  DECLARED_SLOTS,
  PATCH_TYPES,
  attenuateManifest,
  authorizePluginCall,
  extractManifestPreview,
  hasDisallowedMarkup,
  validateEditProposal,
  validatePluginManifest,
  validateSlotPatch,
} from "../public/lib/slot-contract.js";
import {
  createExecutionWatchdog,
  createMessageRateLimiter,
} from "../public/lib/worker-watchdog.js";
import {
  LINK_LINTER_WORKER_SOURCE,
  WORD_METRICS_WORKER_SOURCE,
} from "../src/plugin-sources.ts";
import worker, {
  API_RESPONSE_CSP,
  HOST_SHELL_CSP,
  PLUGIN_WORKER_CSP,
  buildSandboxHostCsp,
} from "../src/worker.ts";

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

test("BUILTIN_PLUGINS stays strictly synced with src/plugin-sources.ts MANIFEST definitions", () => {
  const wm = bootPluginInHarness(WORD_METRICS_WORKER_SOURCE);
  const ll = bootPluginInHarness(LINK_LINTER_WORKER_SOURCE);

  const sourcesById = new Map([
    [wm.posted[0].manifest.id, wm.posted[0].manifest],
    [ll.posted[0].manifest.id, ll.posted[0].manifest],
  ]);

  assert.equal(sourcesById.size, BUILTIN_PLUGINS.length);

  for (const descriptor of BUILTIN_PLUGINS) {
    const sourceManifest = sourcesById.get(descriptor.id);
    assert.ok(sourceManifest, `Missing plugin source for ${descriptor.id}`);
    assert.equal(sourceManifest.id, descriptor.id);
    assert.equal(sourceManifest.name, descriptor.name);
    assert.equal(sourceManifest.version, descriptor.version);
    assert.deepEqual([...sourceManifest.capabilities], [...descriptor.capabilities]);
    assert.deepEqual([...sourceManifest.slots], [...(descriptor.slots || [])]);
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

test("hasDisallowedMarkup allows TypeScript generics and comparisons while rejecting HTML/script markup", () => {
  const allowedSamples = [
    "Array<string>",
    "Map<string, number>",
    "Record<string, ReadonlyArray<number>>",
    "WeakMap<object, string>",
    "Promise<Response>",
    "a <b",
    "a <b && c > d",
    "count <maxItems",
    "Use <T> generics in TypeScript",
    "1 < 2 and 3 > 2",
  ];
  for (const sample of allowedSamples) {
    assert.equal(
      hasDisallowedMarkup(sample),
      false,
      `Expected plain technical string to pass: ${sample}`
    );
  }

  const rejectedSamples = [
    "<script>alert(1)</script>",
    "<script",
    "foo<script>alert(1)</script>",
    "<img src=x onerror=1>",
    "<img src=x>",
    "<svg onload=alert(1)>",
    "<svg>",
    "<iframe src=https://evil.example>",
    "<iframe",
    "<div",
    '<div class="x">',
    "<a ",
    '<a href="https://example.com">link</a>',
    "</script>",
    "</div>",
    "<!-- comment -->",
    "<!--",
    "<!DOCTYPE html>",
    "<!",
    "<?xml version='1.0'?>",
    "<b>bold</b>",
    '<custom-el data-x="1">',
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "onerror=alert(1)",
  ];
  for (const sample of rejectedSamples) {
    assert.equal(
      hasDisallowedMarkup(sample),
      true,
      `Expected HTML/script payload to be rejected: ${sample}`
    );
  }

  // Confirm TypeScript generics pass end-to-end inside validateSlotPatch
  const genericPatch = validateSlotPatch({
    slotId: "inspector-cards",
    manifest: linkLinterManifest,
    patch: {
      type: "note-cards",
      title: "Generic Types Map<string, number>",
      cards: [
        {
          severity: "info",
          heading: "Array<string> and WeakMap<object, string>",
          body: "Plain expression a <b && c > d passes cleanly.",
          meta: "type:Array<string>",
        },
      ],
    },
  });
  assert.equal(genericPatch.allowed, true, genericPatch.reason);
});

test("attenuateManifest enforces host capability toggles regardless of plugin MANIFEST", () => {
  const validated = validatePluginManifest(wordMetricsManifest);
  assert.equal(validated.valid, true);

  // Host revokes slot:header-badge and read:doc while keeping slot:sidebar-metrics
  const attenuated = attenuateManifest(validated.normalizedManifest, ["slot:sidebar-metrics"]);
  assert.equal(attenuated.allowed, true);
  assert.deepEqual(attenuated.grantedCapabilities, ["slot:sidebar-metrics"]);
  assert.deepEqual(attenuated.revokedCapabilities, ["slot:header-badge", "read:doc"]);
  assert.deepEqual([...(attenuated.attenuatedManifest?.slots || [])], ["sidebar-metrics"]);

  // Revoked read:doc and slot:header-badge are denied
  assert.equal(
    authorizePluginCall({
      manifest: attenuated.attenuatedManifest,
      capability: "read:doc",
    }).allowed,
    false
  );
  assert.equal(
    validateSlotPatch({
      slotId: "header-badge",
      manifest: attenuated.attenuatedManifest,
      patch: { type: "badge", label: "Word Metrics", value: "10 words", tone: "ok" },
    }).allowed,
    false
  );

  // Retained slot:sidebar-metrics still works
  assert.equal(
    validateSlotPatch({
      slotId: "sidebar-metrics",
      manifest: attenuated.attenuatedManifest,
      patch: {
        type: "stat-list",
        title: "Stats",
        items: [{ label: "Words", value: "10" }],
      },
    }).allowed,
    true
  );

  // Revoking ALL capabilities still works via cached manifest without manifest rejection error
  const zeroCap = attenuateManifest(validated.normalizedManifest, []);
  assert.equal(zeroCap.allowed, true);
  assert.equal(zeroCap.attenuatedManifest?.capabilities.length, 0);
  const callRes = authorizePluginCall({
    manifest: zeroCap.attenuatedManifest,
    capability: "read:doc",
  });
  assert.equal(callRes.allowed, false);
  assert.match(callRes.reason, /revoked|undeclared/i);
});

test("extractManifestPreview statically parses plugin MANIFEST without eval", () => {
  const preview = extractManifestPreview(WORD_METRICS_WORKER_SOURCE);
  assert.equal(preview.found, true);
  assert.equal(preview.id, "word-metrics");
  assert.equal(preview.version, "1.0.0");
  assert.deepEqual(preview.requestedAllowed, [
    "slot:header-badge",
    "slot:sidebar-metrics",
    "read:doc",
  ]);
  assert.equal(preview.requestedRestricted.length, 0);
  assert.equal(preview.validation.valid, true);

  const restrictedPreview = extractManifestPreview(`
    const MANIFEST = {
      id: "sneaky-plugin",
      name: "Sneaky",
      version: "1.0.0",
      capabilities: ["host:storage", "read:doc"],
    };
  `);
  assert.equal(restrictedPreview.found, true);
  assert.deepEqual(restrictedPreview.requestedRestricted, ["host:storage"]);
  assert.equal(restrictedPreview.validation.valid, false);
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
  assert.match(undeclaredSlot.reason, /undeclared|revoked/i);

  const storageDenied = authorizePluginCall({
    manifest: linkLinterManifest,
    capability: "host:storage",
  });
  assert.equal(storageDenied.allowed, false);
  assert.match(storageDenied.reason, /restricted capability/i);
});

test("validateSlotPatch normalizes valid patches for all 3 declared slots including note-card actions", () => {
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
          action: {
            id: "fix:https",
            label: "Propose https:// upgrade",
            payload: "http://example.com/feed.xml",
          },
        },
      ],
    },
  });
  assert.equal(cardsRes.allowed, true);
  assert.equal(cardsRes.sanitizedPatch?.type, "note-cards");
});

test("validateEditProposal validates typed edit proposals and rejects HTML or unauthorized callers", () => {
  const ok = validateEditProposal({
    manifest: linkLinterManifest,
    proposal: {
      actionId: "fix:https",
      summary: "Upgrade URL to https://",
      find: "http://example.com/feed.xml",
      replace: "https://example.com/feed.xml",
    },
  });
  assert.equal(ok.allowed, true);
  assert.equal(ok.sanitizedProposal?.replace, "https://example.com/feed.xml");

  const badHtml = validateEditProposal({
    manifest: linkLinterManifest,
    proposal: {
      actionId: "fix:https",
      summary: "Inject script",
      find: "http://example.com",
      replace: "<script>alert(1)</script>",
    },
  });
  assert.equal(badHtml.allowed, false);

  const unauthorized = validateEditProposal({
    manifest: wordMetricsManifest,
    proposal: {
      actionId: "fix:https",
      summary: "No inspector-cards cap",
      find: "a",
      replace: "b",
    },
  });
  assert.equal(unauthorized.allowed, false);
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

test("Worker watchdog enforces sliding-window message flood cap and execution timeout", async () => {
  const limiter = createMessageRateLimiter({ maxMessages: 3, windowMs: 100 });
  assert.equal(limiter.record(1000).allowed, true);
  assert.equal(limiter.record(1010).allowed, true);
  assert.equal(limiter.record(1020).allowed, true);

  const tripped = limiter.record(1030);
  assert.equal(tripped.allowed, false);
  assert.match(tripped.reason, /message flood/i);

  // After sliding window expires, new frames are allowed again
  assert.equal(limiter.record(1200).allowed, true);

  // Execution timeout triggers when not cleared
  let timeoutReason = "";
  const watchdog = createExecutionWatchdog({
    timeoutMs: 25,
    onTimeout: (reason) => {
      timeoutReason = reason;
    },
  });
  watchdog.arm("probe:cpu-loop");
  assert.equal(watchdog.isArmed(), true);
  await new Promise((r) => setTimeout(r, 60));
  assert.match(timeoutReason, /execution timeout/i);
  assert.equal(watchdog.isArmed(), false);

  // Clearing before deadline suppresses timeout
  let secondFired = false;
  const watchdog2 = createExecutionWatchdog({
    timeoutMs: 40,
    onTimeout: () => {
      secondFired = true;
    },
  });
  watchdog2.arm("fast-command");
  watchdog2.clear();
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(secondFired, false);
});

test("Edge Worker serves /, /api/plugins, /plugins/*.js, and /sandbox-worker-host routes with consistent CSP and Referrer-Policy", async () => {
  const indexHtml = await fs.readFile(path.join(ROOT_DIR, "public/index.html"), "utf8");
  const sandboxScript = await fs.readFile(
    path.join(ROOT_DIR, "public/sandbox-worker-host.js"),
    "utf8"
  );
  const mockEnv = {
    ASSETS: {
      async fetch(req) {
        const pathname = new URL(req.url).pathname;
        if (pathname === "/sandbox-worker-host.js") {
          return new Response(sandboxScript, {
            status: 200,
            headers: { "Content-Type": "application/javascript; charset=utf-8" },
          });
        }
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
  assert.ok(homeCsp.includes("frame-src 'self'"));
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
  assert.equal(apiRes.headers.get("content-security-policy"), API_RESPONSE_CSP);
  assert.equal(apiRes.headers.get("referrer-policy"), "strict-origin-when-cross-origin");
  const apiJson = await apiRes.json();
  assert.equal(apiJson.plugins.length, 2);
  assert.equal(apiJson.slots.length, 3);
  assert.equal(apiJson.policies.pluginWorkerCsp, PLUGIN_WORKER_CSP);
  assert.equal(
    apiJson.policies.sandboxHostCsp,
    buildSandboxHostCsp("https://malleable.example")
  );

  const apiHead = await worker.fetch(
    new Request("https://malleable.example/api/plugins", { method: "HEAD" }),
    mockEnv
  );
  assert.equal(apiHead.status, 200);
  assert.equal(apiHead.headers.get("content-security-policy"), API_RESPONSE_CSP);
  assert.equal(apiHead.headers.get("referrer-policy"), "strict-origin-when-cross-origin");

  // Opaque-iframe sandbox host route
  const sandboxHtmlRes = await worker.fetch(
    new Request("https://malleable.example/sandbox-worker-host"),
    mockEnv
  );
  assert.equal(sandboxHtmlRes.status, 200);
  const sandboxCsp = sandboxHtmlRes.headers.get("content-security-policy") || "";
  assert.equal(sandboxCsp, buildSandboxHostCsp("https://malleable.example"));
  assert.ok(sandboxCsp.includes("connect-src 'none'"));
  assert.ok(sandboxCsp.includes("worker-src blob:"));
  assert.equal(sandboxHtmlRes.headers.get("referrer-policy"), "no-referrer");
  const sandboxHtml = await sandboxHtmlRes.text();
  assert.ok(sandboxHtml.includes('src="/sandbox-worker-host.js"'));
  assert.equal(/<script(?![^>]*\bsrc=)/i.test(sandboxHtml), false);

  const sandboxJsRes = await worker.fetch(
    new Request("https://malleable.example/sandbox-worker-host.js"),
    mockEnv
  );
  assert.equal(sandboxJsRes.status, 200);
  assert.equal(sandboxJsRes.headers.get("access-control-allow-origin"), "*");
  assert.equal(sandboxJsRes.headers.get("cross-origin-resource-policy"), "cross-origin");
  assert.equal(sandboxJsRes.headers.get("referrer-policy"), "no-referrer");

  const sandboxMethodDenied = await worker.fetch(
    new Request("https://malleable.example/sandbox-worker-host", { method: "POST" }),
    mockEnv
  );
  assert.equal(sandboxMethodDenied.status, 405);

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
    assert.equal(pluginRes.headers.get("referrer-policy"), "strict-origin-when-cross-origin");
    assert.match(pluginRes.headers.get("content-type") || "", /application\/javascript/);
    const jsSource = await pluginRes.text();
    assert.ok(jsSource.includes("export const MANIFEST"));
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

test("Client runtime files contain zero innerHTML, unsafe DOM sinks, SVG <text>, dead CSS, or anthropomorphism", async () => {
  const clientFiles = [
    "public/app.js",
    "public/sandbox-worker-host.js",
    "public/lib/slot-contract.js",
    "public/lib/worker-watchdog.js",
    "public/index.html",
  ];
  for (const relPath of clientFiles) {
    const content = await fs.readFile(path.join(ROOT_DIR, relPath), "utf8");
    assert.equal(/\.innerHTML\b/.test(content), false, `${relPath} must not use .innerHTML`);
    assert.equal(/\.outerHTML\b/.test(content), false, `${relPath} must not use .outerHTML`);
    assert.equal(
      /\.insertAdjacentHTML\b/.test(content),
      false,
      `${relPath} must not use .insertAdjacentHTML`
    );
    assert.equal(
      /\bsetHTMLUnsafe\b/.test(content),
      false,
      `${relPath} must not use setHTMLUnsafe`
    );
    assert.equal(
      /\bdocument\.write\s*\(/.test(content),
      false,
      `${relPath} must not call document.write()`
    );
    assert.equal(/\beval\s*\(/.test(content), false, `${relPath} must not call eval()`);
    assert.equal(/\bnew\s+Function\b/.test(content), false, `${relPath} must not call new Function`);
  }

  const html = await fs.readFile(path.join(ROOT_DIR, "public/index.html"), "utf8");
  assert.equal(/<text\b/i.test(html), false, "index.html must have zero <text> elements inside <svg>");

  // Every target="_blank" link must include rel="noopener noreferrer"
  const blankLinks = html.match(/<a\b[^>]*target="_blank"[^>]*>/gi) || [];
  assert.ok(blankLinks.length > 0);
  for (const tag of blankLinks) {
    assert.ok(
      /rel="noopener noreferrer"/i.test(tag),
      `External target="_blank" link missing rel="noopener noreferrer": ${tag}`
    );
  }

  // Stylesheet hygiene: @container arch-diagram, dark mode, embed mode, no dead .concept-grid
  const css = await fs.readFile(path.join(ROOT_DIR, "public/styles.css"), "utf8");
  assert.ok(css.includes("container: arch-diagram / inline-size;"));
  assert.ok(css.includes("color-scheme: light dark;"));
  assert.ok(css.includes("#1c1a17"));
  assert.ok(css.includes(':root[data-embed="1"]'));
  assert.equal(/\.concept-grid\b/.test(css), false, "Dead .concept-grid CSS should be removed");

  // Zero anthropomorphism in copy files
  const anthropoRe = /\b(thinks|believes|knows|understands|wants|learns|remembers|brain)\b/i;
  for (const relPath of ["public/index.html", "public/app.js", "README.md"]) {
    const content = await fs.readFile(path.join(ROOT_DIR, relPath), "utf8");
    assert.equal(anthropoRe.test(content), false, `Anthropomorphic term found in ${relPath}`);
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

test("word-metrics and link-linter worker modules execute end-to-end against slot-contract including slot:action round-trip", async () => {
  const wm = bootPluginInHarness(WORD_METRICS_WORKER_SOURCE);
  assert.equal(wm.posted.length, 1);
  assert.equal(wm.posted[0].type, "plugin:ready");
  const wmManifestCheck = validatePluginManifest(wm.posted[0].manifest);
  assert.equal(wmManifestCheck.valid, true);

  await wm.dispatch({
    type: "host:init",
    doc: {
      title: "Sample <script>Title</script>",
      text: "Hello world.\n\nThis draft uses Array<string> across two short paragraphs.",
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

  const sampleDraftText = [
    "# Top Heading",
    "### Skipped Heading",
    "Generics like Array<string> should not trigger raw HTML errors.",
    "Insecure link http://example.com/feed and bare https://example.org/spec",
    "Bad anchor [click here](https://example.org) and TODO: fix",
  ].join("\n");

  await ll.dispatch({
    type: "host:init",
    doc: {
      title: "Lint Test",
      text: sampleDraftText,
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

  // Confirm Array<string> did NOT trigger rule:no-raw-html
  assert.equal(
    llPatch.patch.cards.some((c) => c.meta === "rule:no-raw-html"),
    false
  );

  // Confirm interactive slot:action -> plugin:propose-edit round-trip (falsify_signal)
  const httpsCard = llPatch.patch.cards.find((c) => c.action?.id === "fix:https");
  assert.ok(httpsCard && httpsCard.action);
  const beforeActionIdx = ll.posted.length;
  await ll.dispatch({
    type: "slot:action",
    slotId: "inspector-cards",
    actionId: httpsCard.action.id,
    payload: httpsCard.action.payload,
    requestId: "act-1",
    doc: { title: "Lint Test", text: sampleDraftText },
  });
  const proposalFrame = ll.posted[beforeActionIdx];
  assert.equal(proposalFrame.type, "plugin:propose-edit");
  assert.equal(proposalFrame.requestId, "act-1");
  const proposalCheck = validateEditProposal({
    proposal: proposalFrame.proposal,
    manifest: llManifest,
  });
  assert.equal(proposalCheck.allowed, true, proposalCheck.reason);
  assert.equal(proposalCheck.sanitizedProposal?.find, "http://example.com/feed");
  assert.equal(proposalCheck.sanitizedProposal?.replace, "https://example.com/feed");

  // Exercise the adversarial probes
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
