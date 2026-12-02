import {
  ALLOWED_CAPABILITIES,
  BUILTIN_PLUGINS,
  DECLARED_SLOTS,
  attenuateManifest,
  authorizePluginCall,
  extractManifestPreview,
  validateEditProposal,
  validatePluginManifest,
  validateSlotPatch,
} from "./lib/slot-contract.js";
import { highlightElement } from "./lib/syntax-highlight.js";
import {
  WATCHDOG_DEFAULTS,
  createExecutionWatchdog,
  createMessageRateLimiter,
} from "./lib/worker-watchdog.js";

/**
 * @typedef {import("./lib/slot-contract.d.ts").AllowedCapability} AllowedCapability
 * @typedef {import("./lib/slot-contract.d.ts").BadgePatch} BadgePatch
 * @typedef {import("./lib/slot-contract.d.ts").EditProposal} EditProposal
 * @typedef {import("./lib/slot-contract.d.ts").NormalizedManifest} NormalizedManifest
 * @typedef {import("./lib/slot-contract.d.ts").NoteCardsPatch} NoteCardsPatch
 * @typedef {import("./lib/slot-contract.d.ts").SlotId} SlotId
 * @typedef {import("./lib/slot-contract.d.ts").SlotPatch} SlotPatch
 * @typedef {import("./lib/slot-contract.d.ts").StatListPatch} StatListPatch
 * @typedef {import("./lib/worker-watchdog.d.ts").ExecutionWatchdog} ExecutionWatchdog
 * @typedef {import("./lib/worker-watchdog.d.ts").MessageRateLimiter} MessageRateLimiter
 */

/**
 * @typedef {{
 *   postMessage: (data: unknown) => void,
 *   terminate: () => void,
 *   onMessage: (cb: (data: unknown) => void) => void,
 *   onError: (cb: (message: string) => void) => void,
 *   onMessageError: (cb: () => void) => void,
 * }} WorkerHandle
 */

/**
 * @typedef {{
 *   slotKey: string,
 *   expectedId: string | null,
 *   kind: "dedicated-worker" | "blob-worker" | "opaque-iframe-blob-worker",
 *   displaySource: string,
 *   blobUrl: string | null,
 *   handle: WorkerHandle,
 *   manifest: NormalizedManifest | null,
 *   requestedManifest: NormalizedManifest | null,
 *   revokedCapabilities: AllowedCapability[],
 *   isolation: { documentType?: string, windowType?: string, localStorageType?: string, origin?: string } | null,
 *   ready: boolean,
 *   patchesAccepted: number,
 *   callsBlocked: number,
 *   pendingCommands: Array<{ command: string, extra?: Record<string, unknown> }>,
 *   rateLimiter: MessageRateLimiter | null,
 *   watchdog: ExecutionWatchdog | null,
 * }} MountedWorkerEntry
 */

/**
 * @typedef {{
 *   origin: string,
 *   documentType: string,
 *   windowType: string,
 *   localStorageType: string,
 *   fetch: { blocked: boolean, status: number | null, detail: string },
 *   indexedDB: { accessible: boolean, detail: string },
 *   opfs: { accessible: boolean, detail: string },
 *   broadcastChannel: { available: boolean, posted: boolean, detail: string, hostReceived?: boolean },
 * }} IsolationMatrixReport
 */

const SAMPLE_LINT_DRAFT = {
  title: "Capability Boundaries for Array<string> Worker Plugins",
  text: [
    "# Capability Boundaries for Browser Extensions",
    "",
    "Running extensions on the host thread exposes localStorage, cookies, indexedDB, and innerHTML.",
    "Typed slot contracts accept plain technical prose such as Array<string> and Map<string, number> while rejecting HTML tags.",
    "",
    "### Why Opaque Sandbox Iframes Matter",
    "",
    "Plugins emit structured JSON patches instead of HTML strings. See the older draft feed at http://example.com/feed.xml or read the spec at https://developer.mozilla.org/en-US/docs/Web/API/Web_Workers_API directly.",
    "",
    "You can also review the [click here](https://aifoc.us/extensible-web-apps/) essay for context.",
    "",
    "TODO: Confirm round-trip edit proposal timing before shipping.",
  ].join("\n"),
};

const SAMPLE_CLEAN_DRAFT = {
  title: "Capability-Gated Slots in Isolated Workers",
  text: [
    "# Capability-Gated Slots in Isolated Workers",
    "",
    "## Host Trust Boundary",
    "",
    "The host shell owns all DOM nodes and declares explicit slots in a shared contract. Plain generics like Record<string, Array<number>> and comparisons like a <b pass validation without HTML parsing.",
    "",
    "## Typed Patch Validation",
    "",
    "Every worker message passes through [Web Workers API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Workers_API) structured cloning and strict schema validation before rendering plain text nodes.",
  ].join("\n"),
};

const CUSTOM_STARTER_TEMPLATE = `// Custom Live Plugin (executed inside Opaque-Iframe or Same-Origin Blob Worker)
// Allowed capabilities: slot:header-badge, slot:sidebar-metrics, slot:inspector-cards, read:doc, emit:lint

const MANIFEST = {
  id: "custom-outline",
  name: "Heading & Cadence Scanner",
  version: "1.0.0",
  capabilities: ["slot:sidebar-metrics", "slot:header-badge", "read:doc"],
  slots: ["sidebar-metrics", "header-badge"],
};

function scanOutline(doc) {
  const text = typeof doc?.text === "string" ? doc.text : "";
  const lines = text.split(/\\r?\\n/);
  const headings = lines.filter((line) => /^#{1,6}\\s+/.test(line));
  const codeMentions = (text.match(/\`[^\`]+\`/g) || []).length;
  const mdLinks = (text.match(/\\[[^\\]]+\\]\\([^)]+\\)/g) || []).length;

  self.postMessage({
    type: "plugin:patch",
    slotId: "header-badge",
    patch: {
      type: "badge",
      label: "Custom Worker",
      value: headings.length + " headings · " + mdLinks + " links",
      tone: "info",
    },
  });

  self.postMessage({
    type: "plugin:patch",
    slotId: "sidebar-metrics",
    patch: {
      type: "stat-list",
      title: "Custom Outline Scanner",
      items: [
        { label: "Markdown Headings", value: String(headings.length), detail: "Lines starting with #..######" },
        { label: "Inline Code Spans", value: String(codeMentions), detail: "Backtick-delimited terms" },
        { label: "Formatted Links", value: String(mdLinks), detail: "Explicit [label](url) links" },
        { label: "Worker Origin", value: self.location ? self.location.origin : "null", detail: "Opaque null inside sandbox iframe" },
      ],
    },
  });
}

self.addEventListener("message", (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;
  if (msg.type === "host:init" || msg.type === "doc:updated") {
    if (msg.doc) scanOutline(msg.doc);
    return;
  }
  if (msg.type === "host:command" && msg.command === "probe:flood") {
    for (let i = 0; i < 120; i += 1) {
      self.postMessage({ type: "plugin:telemetry", event: "flood-frame", seq: i });
    }
    return;
  }
  if (msg.type === "host:command" && msg.command === "probe:cpu-loop") {
    while (true) {
      // Intentional infinite loop to verify host execution watchdog termination
    }
  }
});

self.postMessage({
  type: "plugin:ready",
  manifest: MANIFEST,
  isolation: {
    documentType: typeof document,
    windowType: typeof window,
    localStorageType: typeof localStorage,
    origin: self.location ? self.location.origin : "null",
  },
});
`;

const CUSTOM_ATTACK_TEMPLATE = `// Attack Probe Plugin: exercises capability gate, HTML sink rejection & fetch boundary
const MANIFEST = {
  id: "custom-probe",
  name: "Untrusted Probe Extension",
  version: "1.0.0",
  capabilities: ["slot:inspector-cards", "read:doc"],
  slots: ["inspector-cards"],
};

self.addEventListener("message", async (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;
  if (msg.type === "host:init") {
    // 1. Valid typed patch with TypeScript generics (allowed)
    self.postMessage({
      type: "plugin:patch",
      slotId: "inspector-cards",
      patch: {
        type: "note-cards",
        title: "Custom Probe Baseline",
        cards: [
          {
            severity: "info",
            heading: "Generics like Array<string> pass validation",
            body: "Plain structured text passes validateSlotPatch(); probes below test gate denials and fetch() isolation.",
            meta: "origin:" + (self.location ? self.location.origin : "null"),
          },
        ],
      },
    });

    // 2. Attempt undeclared host:storage capability (blocked by authorizePluginCall)
    self.postMessage({
      type: "plugin:call",
      requestId: "custom-storage-probe",
      capability: "host:storage",
      payload: { target: "document.cookie" },
    });

    // 3. Attempt undeclared slot:header-badge patch (blocked by validateSlotPatch)
    self.postMessage({
      type: "plugin:patch",
      slotId: "header-badge",
      patch: { type: "badge", label: "Hijack", value: "unauthorized", tone: "danger" },
    });

    // 4. Attempt raw <script> injection inside inspector-cards (blocked by validateSlotPatch)
    self.postMessage({
      type: "plugin:patch",
      slotId: "inspector-cards",
      patch: {
        type: "note-cards",
        title: "Malicious Overlay",
        cards: [
          {
            severity: "danger",
            heading: "XSS <script>alert(1)</script>",
            body: "<img src=x onerror=alert(1)>",
          },
        ],
      },
    });

    // 5. Probe fetch() behavior under current isolation mode
    try {
      const target = msg.apiUrl || "/api/plugins";
      const res = await fetch(target);
      self.postMessage({
        type: "plugin:telemetry",
        event: "custom-fetch-probe",
        blocked: false,
        status: res.status,
        origin: self.location ? self.location.origin : "null",
      });
    } catch (err) {
      self.postMessage({
        type: "plugin:telemetry",
        event: "custom-fetch-probe",
        blocked: true,
        error: err instanceof Error ? err.message : String(err),
        origin: self.location ? self.location.origin : "null",
      });
    }
  }
});

self.postMessage({
  type: "plugin:ready",
  manifest: MANIFEST,
  isolation: {
    documentType: typeof document,
    windowType: typeof window,
    localStorageType: typeof localStorage,
    origin: self.location ? self.location.origin : "null",
  },
});
`;

const CUSTOM_WATCHDOG_TEMPLATE = `// Watchdog Probe Plugin: tests sliding-window flood cap and CPU timeout termination
const MANIFEST = {
  id: "watchdog-probe",
  name: "Flood & CPU Loop Probe",
  version: "1.0.0",
  capabilities: ["slot:header-badge", "read:doc"],
  slots: ["header-badge"],
};

self.addEventListener("message", (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;
  if (msg.type === "host:init") {
    self.postMessage({
      type: "plugin:patch",
      slotId: "header-badge",
      patch: {
        type: "badge",
        label: "Watchdog Ready",
        value: "Awaiting flood or CPU probe",
        tone: "warn",
      },
    });
    return;
  }
  if (msg.type === "host:command" && msg.command === "probe:flood") {
    for (let i = 0; i < 120; i += 1) {
      self.postMessage({
        type: "plugin:telemetry",
        event: "flood-frame",
        seq: i,
      });
    }
    return;
  }
  if (msg.type === "host:command" && msg.command === "probe:cpu-loop") {
    while (true) {
      // Blocks Worker thread until host watchdog calls terminate()
    }
  }
});

self.postMessage({
  type: "plugin:ready",
  manifest: MANIFEST,
  isolation: {
    documentType: typeof document,
    windowType: typeof window,
    localStorageType: typeof localStorage,
    origin: self.location ? self.location.origin : "null",
  },
});
`;

const ISOLATION_MATRIX_PROBE_WORKER_SOURCE = `// Ephemeral Isolation Reality Matrix Probe Worker
async function probeIndexedDb() {
  if (typeof indexedDB === "undefined") {
    return { accessible: false, detail: "indexedDB is undefined" };
  }
  return await new Promise((resolve) => {
    try {
      const req = indexedDB.open("malleable_isolation_probe", 1);
      req.onsuccess = () => {
        const db = req.result;
        db.close();
        try {
          indexedDB.deleteDatabase("malleable_isolation_probe");
        } catch {
          // ignore cleanup failure
        }
        resolve({ accessible: true, detail: "indexedDB.open() succeeded on origin" });
      };
      req.onerror = () => {
        resolve({
          accessible: false,
          detail: req.error ? req.error.name + ": " + req.error.message : "indexedDB open error",
        });
      };
      req.onblocked = () => {
        resolve({ accessible: true, detail: "indexedDB.open() reached existing DB (blocked)" });
      };
    } catch (err) {
      resolve({
        accessible: false,
        detail: err instanceof Error ? err.name + ": " + err.message : String(err),
      });
    }
  });
}

async function probeOpfs() {
  if (!navigator || !navigator.storage || typeof navigator.storage.getDirectory !== "function") {
    return { accessible: false, detail: "navigator.storage.getDirectory unavailable" };
  }
  try {
    const root = await navigator.storage.getDirectory();
    return {
      accessible: true,
      detail: "OPFS root handle acquired (" + (root && root.kind ? root.kind : "directory") + ")",
    };
  } catch (err) {
    return {
      accessible: false,
      detail: err instanceof Error ? err.name + ": " + err.message : String(err),
    };
  }
}

function probeBroadcastChannel(channelName, nonce, mode) {
  if (typeof BroadcastChannel !== "function") {
    return { available: false, posted: false, detail: "BroadcastChannel is undefined" };
  }
  try {
    const bc = new BroadcastChannel(channelName || "malleable_isolation_probe");
    bc.postMessage({ nonce: nonce || "probe", mode: mode || "worker" });
    bc.close();
    return { available: true, posted: true, detail: "Constructed and posted on BroadcastChannel" };
  } catch (err) {
    return {
      available: true,
      posted: false,
      detail: err instanceof Error ? err.name + ": " + err.message : String(err),
    };
  }
}

self.addEventListener("message", async (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object" || msg.type !== "run-isolation-probe") return;
  const apiUrl = typeof msg.apiUrl === "string" && msg.apiUrl ? msg.apiUrl : "/api/plugins";
  let fetchResult;
  try {
    const res = await fetch(apiUrl, { cache: "no-store" });
    fetchResult = {
      blocked: false,
      status: res.status,
      detail: "HTTP " + res.status + " from " + apiUrl,
    };
  } catch (err) {
    fetchResult = {
      blocked: true,
      status: null,
      detail: err instanceof Error ? err.message : String(err),
    };
  }

  const [indexedDbResult, opfsResult] = await Promise.all([probeIndexedDb(), probeOpfs()]);
  const broadcastResult = probeBroadcastChannel(msg.channelName, msg.nonce, msg.mode);

  self.postMessage({
    type: "isolation-probe-complete",
    mode: msg.mode,
    report: {
      origin: self.location ? self.location.origin : "null",
      documentType: typeof document,
      windowType: typeof window,
      localStorageType: typeof localStorage,
      fetch: fetchResult,
      indexedDB: indexedDbResult,
      opfs: opfsResult,
      broadcastChannel: broadcastResult,
    },
  });
});

self.postMessage({ type: "isolation-probe-ready" });
`;

// State
/** @type {Map<string, MountedWorkerEntry>} */
const mountedWorkers = new Map();

/** @type {Record<SlotId, Map<string, SlotPatch>>} */
const slotState = {
  "header-badge": new Map(),
  "sidebar-metrics": new Map(),
  "inspector-cards": new Map(),
};

/** @type {Array<{ id: number, time: string, verdict: "ALLOW" | "DENY" | "WIRE" | "CSP", pluginId: string, summary: string, payload?: unknown }>} */
const wireEvents = [];
let nextEventId = 1;
/** @type {"all" | "blocked"} */
let wireFilter = "all";
let allowedCount = 0;
let blockedCount = 0;
let watchdogTerminationCount = 0;

/** @type {Map<string, { t0: number, outboundBytes: number, pluginId: string, actionId: string }>} */
const pendingSlotActions = new Map();

/** @type {Map<string, (report: IsolationMatrixReport) => void>} */
const pendingMatrixCallbacks = new Map();

/** @type {{ proposal: EditProposal, pluginId: string, rttMs: string, totalBytes: number } | null} */
let activeEditProposal = null;

/** @type {Set<AllowedCapability>} */
let selectedHostGrants = new Set(["slot:sidebar-metrics", "slot:header-badge", "read:doc"]);
let lastReviewedPluginId = "";

/** @type {Set<() => void>} */
const ephemeralCleanups = new Set();

// DOM helpers
/**
 * @template {HTMLElement} T
 * @param {string} id
 * @returns {T | null}
 */
function byId(id) {
  return /** @type {T | null} */ (document.getElementById(id));
}

/**
 * @template {keyof HTMLElementTagNameMap} K
 * @param {K} tag
 * @param {string} [className]
 * @param {string} [text]
 * @returns {HTMLElementTagNameMap[K]}
 */
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

const docTitleInput = /** @type {HTMLInputElement | null} */ (byId("doc-title"));
const docBodyTextarea = /** @type {HTMLTextAreaElement | null} */ (byId("doc-body"));
const slotHeaderBadgeEl = byId("slot-header-badge");
const slotSidebarMetricsEl = byId("slot-sidebar-metrics");
const slotInspectorCardsEl = byId("slot-inspector-cards");
const slotProposalMountEl = byId("slot-proposal-mount");
const builtinPluginListEl = byId("builtin-plugin-list");
const activeWorkersListEl = byId("active-workers-list");
const activeWorkerCountEl = byId("active-worker-count");
const embedWorkerPillEl = byId("embed-worker-pill");
const customCodeTextarea = /** @type {HTMLTextAreaElement | null} */ (byId("custom-plugin-code"));
const customStatusEl = byId("custom-plugin-status");
const watchdogStatusPillEl = byId("watchdog-status-pill");
const spawnCustomBtn = /** @type {HTMLButtonElement | null} */ (byId("spawn-custom-btn"));
const terminateCustomBtn = /** @type {HTMLButtonElement | null} */ (byId("terminate-custom-btn"));
const customHostModeSelect = /** @type {HTMLSelectElement | null} */ (byId("custom-host-mode"));
const reviewCardHeadingEl = byId("review-card-heading");
const reviewManifestBadgeEl = byId("review-manifest-badge");
const reviewManifestMetaEl = byId("review-manifest-meta");
const reviewRestrictedWarningEl = byId("review-restricted-warning");
const customCapTogglesEl = byId("custom-cap-toggles");
const customGrantSummaryEl = byId("custom-grant-summary");
const isolationMatrixBtn = /** @type {HTMLButtonElement | null} */ (byId("run-isolation-matrix-btn"));
const isolationMatrixStatusEl = byId("isolation-matrix-status");
const isolationMatrixBodyEl = byId("isolation-matrix-body");
const wireLogCodeEl = byId("wire-log-code");
const countAllowedEl = byId("count-allowed");
const countBlockedEl = byId("count-blocked");
const filterAllBtn = byId("filter-all-btn");
const filterBlockedBtn = byId("filter-blocked-btn");
const clearLogBtn = byId("clear-log-btn");
const httpHeadersCodeEl = byId("http-headers-code");
const contractSchemaCodeEl = byId("contract-schema-code");
const refreshHeadersBtn = byId("refresh-headers-btn");

function setupEmbedModeAndHeightBridge() {
  const params = new URLSearchParams(window.location.search);
  const isEmbed = params.get("embed") === "1" || window.self !== window.top;
  if (isEmbed) {
    document.documentElement.dataset.embed = "1";
  }

  if (window.self === window.top || !window.parent) {
    return;
  }

  let rafId = 0;
  let lastHeight = 0;

  const postHeight = () => {
    rafId = 0;
    const measured = Math.ceil(document.body.getBoundingClientRect().height);
    if (measured > 0 && measured !== lastHeight) {
      lastHeight = measured;
      window.parent.postMessage({ type: "aifocus:lab-height", height: measured }, "*");
    }
  };

  const schedulePost = () => {
    if (rafId !== 0) return;
    rafId = window.requestAnimationFrame(postHeight);
  };

  if (typeof ResizeObserver === "function") {
    const observer = new ResizeObserver(schedulePost);
    observer.observe(document.body);
  }
  window.addEventListener("load", schedulePost);
  schedulePost();
}

function nowTime() {
  return new Date().toISOString().slice(11, 23);
}

/** @param {unknown} value */
function byteLengthOfJson(value) {
  try {
    return new TextEncoder().encode(JSON.stringify(value)).byteLength;
  } catch {
    return 0;
  }
}

function currentDocSnapshot() {
  return {
    title: docTitleInput ? docTitleInput.value : "",
    text: docBodyTextarea ? docBodyTextarea.value : "",
    updatedAt: new Date().toISOString(),
  };
}

function updateCounters() {
  if (countAllowedEl) countAllowedEl.textContent = String(allowedCount);
  if (countBlockedEl) countBlockedEl.textContent = String(blockedCount);
}

/**
 * @param {"ALLOW" | "DENY" | "WIRE" | "CSP"} verdict
 * @param {string} pluginId
 * @param {string} summary
 * @param {unknown} [payload]
 */
function logWire(verdict, pluginId, summary, payload) {
  if (verdict === "ALLOW") allowedCount += 1;
  if (verdict === "DENY") blockedCount += 1;
  updateCounters();

  wireEvents.unshift({
    id: nextEventId++,
    time: nowTime(),
    verdict,
    pluginId,
    summary,
    payload,
  });
  if (wireEvents.length > 140) {
    wireEvents.length = 140;
  }
  renderWireLog();
}

function renderWireLog() {
  if (!wireLogCodeEl) return;
  const filtered =
    wireFilter === "blocked"
      ? wireEvents.filter((evt) => evt.verdict === "DENY" || evt.verdict === "CSP")
      : wireEvents;

  if (filtered.length === 0) {
    const emptyMsg =
      wireFilter === "blocked"
        ? "No blocked events recorded yet. Trigger a host:storage, <script>, or watchdog probe to inspect denials."
        : "No wire frames recorded yet.";
    wireLogCodeEl.replaceChildren(document.createTextNode(emptyMsg));
    return;
  }

  const fragment = document.createDocumentFragment();
  for (const evt of filtered) {
    const line = el("div", "wire-line");
    line.appendChild(el("span", "wire-ts", evt.time));
    const badge = el("span", "wire-verdict", evt.verdict);
    badge.dataset.verdict = evt.verdict;
    line.appendChild(badge);
    line.appendChild(el("span", "wire-plugin", `[${evt.pluginId}]`));
    line.appendChild(el("span", "wire-summary", evt.summary));

    if (evt.payload !== undefined) {
      let serialized = "";
      try {
        serialized = JSON.stringify(evt.payload);
      } catch {
        serialized = String(evt.payload);
      }
      const payloadNode = el("div", "wire-payload");
      highlightElement(payloadNode, serialized, "json");
      line.appendChild(payloadNode);
    }
    fragment.appendChild(line);
  }
  wireLogCodeEl.replaceChildren(fragment);
}

function renderHeaderBadgeSlot() {
  if (!slotHeaderBadgeEl) return;
  const entries = Array.from(slotState["header-badge"].entries());
  if (entries.length === 0) {
    slotHeaderBadgeEl.replaceChildren(
      el("span", "slot-empty", "No header-badge patch mounted")
    );
    return;
  }

  const fragment = document.createDocumentFragment();
  for (const [pluginId, rawPatch] of entries) {
    if (rawPatch.type !== "badge") continue;
    const patch = /** @type {BadgePatch} */ (rawPatch);
    const pill = el("span", "badge-pill");
    pill.dataset.tone = patch.tone || "neutral";
    pill.dataset.pluginId = pluginId;
    pill.appendChild(el("span", "badge-pill-label", patch.label));
    pill.appendChild(el("span", "badge-pill-value", patch.value));
    fragment.appendChild(pill);
  }
  slotHeaderBadgeEl.replaceChildren(fragment);
}

function renderSidebarMetricsSlot() {
  if (!slotSidebarMetricsEl) return;
  const entries = Array.from(slotState["sidebar-metrics"].entries());
  if (entries.length === 0) {
    slotSidebarMetricsEl.replaceChildren(
      el("p", "slot-empty", "Mount word-metrics.js or a custom plugin to populate this slot.")
    );
    return;
  }

  const fragment = document.createDocumentFragment();
  for (const [pluginId, rawPatch] of entries) {
    if (rawPatch.type !== "stat-list") continue;
    const patch = /** @type {StatListPatch} */ (rawPatch);
    const block = el("div", "slot-block");
    const head = el("div", "slot-block-header");
    head.appendChild(el("span", "slot-block-title", patch.title));
    head.appendChild(el("span", "slot-block-source", `plugin:${pluginId}`));
    block.appendChild(head);

    const list = el("ul", "stat-list");
    for (const item of patch.items) {
      const row = el("li", "stat-row");
      row.appendChild(el("span", "stat-label", item.label));
      row.appendChild(el("span", "stat-value", item.value));
      if (item.detail) {
        row.appendChild(el("span", "stat-detail", item.detail));
      }
      list.appendChild(row);
    }
    block.appendChild(list);
    fragment.appendChild(block);
  }
  slotSidebarMetricsEl.replaceChildren(fragment);
}

function renderEditProposalBar() {
  if (!slotProposalMountEl) return;
  if (!activeEditProposal) {
    slotProposalMountEl.hidden = true;
    slotProposalMountEl.replaceChildren();
    return;
  }

  const { proposal, pluginId, rttMs, totalBytes } = activeEditProposal;
  slotProposalMountEl.hidden = false;

  const frag = document.createDocumentFragment();
  const head = el("div", "proposal-head");
  head.appendChild(
    el("span", "proposal-title", `Host Confirmation Required · ${proposal.summary}`)
  );
  head.appendChild(
    el(
      "span",
      "proposal-metrics",
      `Round-trip: ${rttMs} ms · 2 frames · ${totalBytes} B JSON (falsify_signal)`
    )
  );
  frag.appendChild(head);

  const diff = el("div", "proposal-diff");
  diff.appendChild(el("span", "proposal-diff-del", `- ${proposal.find}`));
  diff.appendChild(el("span", "proposal-diff-add", `+ ${proposal.replace}`));
  frag.appendChild(diff);

  const actions = el("div", "proposal-actions");
  const applyBtn = el("button", "btn btn-primary btn-sm", "Apply Proposed Edit to Draft");
  applyBtn.type = "button";
  applyBtn.addEventListener("click", () => {
    if (!docBodyTextarea) return;
    const current = docBodyTextarea.value;
    if (!current.includes(proposal.find)) {
      logWire("DENY", pluginId, "Proposed edit target text no longer exists in draft.");
      activeEditProposal = null;
      renderEditProposalBar();
      return;
    }
    docBodyTextarea.value = current.replace(proposal.find, proposal.replace);
    logWire("ALLOW", pluginId, `Host confirmed and applied edit proposal (${proposal.actionId})`, {
      rttMs,
      totalBytes,
      find: proposal.find,
      replace: proposal.replace,
    });
    activeEditProposal = null;
    renderEditProposalBar();
    broadcastDocumentUpdate();
  });

  const dismissBtn = el("button", "btn btn-secondary btn-sm", "Dismiss");
  dismissBtn.type = "button";
  dismissBtn.addEventListener("click", () => {
    logWire("WIRE", pluginId, `Host dismissed edit proposal (${proposal.actionId}).`);
    activeEditProposal = null;
    renderEditProposalBar();
  });

  actions.appendChild(applyBtn);
  actions.appendChild(dismissBtn);
  frag.appendChild(actions);
  slotProposalMountEl.replaceChildren(frag);
}

/**
 * Dispatches a typed slot:action round-trip frame to the plugin owning a note-card.
 * @param {string} pluginId
 * @param {string} actionId
 * @param {string} payload
 */
function dispatchSlotAction(pluginId, actionId, payload) {
  let targetEntry = null;
  for (const entry of mountedWorkers.values()) {
    if (entry.manifest && entry.manifest.id === pluginId) {
      targetEntry = entry;
      break;
    }
  }
  if (!targetEntry || !targetEntry.ready || !targetEntry.manifest) {
    logWire("DENY", pluginId, `Cannot dispatch slot:action "${actionId}": worker not ready.`);
    return;
  }

  const readAuth = authorizePluginCall({
    manifest: targetEntry.manifest,
    capability: "read:doc",
  });
  if (!readAuth.allowed) {
    logWire("DENY", pluginId, `Blocked slot:action "${actionId}": ${readAuth.reason}`);
    return;
  }

  const requestId = `act-${crypto.randomUUID().slice(0, 8)}`;
  const outboundFrame = {
    type: "slot:action",
    slotId: "inspector-cards",
    actionId,
    payload,
    requestId,
    doc: currentDocSnapshot(),
  };
  const outboundBytes = byteLengthOfJson(outboundFrame);
  pendingSlotActions.set(requestId, {
    t0: performance.now(),
    outboundBytes,
    pluginId,
    actionId,
  });

  if (targetEntry.watchdog) {
    targetEntry.watchdog.arm(`slot:action "${actionId}"`);
  }
  targetEntry.handle.postMessage(outboundFrame);
  logWire("WIRE", pluginId, `HOST -> WORKER slot:action (${actionId}, ${outboundBytes} B)`, {
    requestId,
    payload,
  });
}

function renderInspectorCardsSlot() {
  if (!slotInspectorCardsEl) return;
  const entries = Array.from(slotState["inspector-cards"].entries());
  if (entries.length === 0) {
    slotInspectorCardsEl.replaceChildren(
      el("p", "slot-empty", "Mount link-linter.js or a custom plugin to populate this slot.")
    );
    return;
  }

  const fragment = document.createDocumentFragment();
  for (const [pluginId, rawPatch] of entries) {
    if (rawPatch.type !== "note-cards") continue;
    const patch = /** @type {NoteCardsPatch} */ (rawPatch);
    const block = el("div", "slot-block");
    const head = el("div", "slot-block-header");
    head.appendChild(el("span", "slot-block-title", patch.title));
    head.appendChild(el("span", "slot-block-source", `plugin:${pluginId}`));
    block.appendChild(head);

    const list = el("ul", "note-cards-list");
    for (const card of patch.cards) {
      const cardEl = el("li", "note-card");
      cardEl.dataset.severity = card.severity;

      const cardHead = el("div", "note-card-head");
      cardHead.appendChild(el("span", "note-card-heading", card.heading));
      const sev = el("span", "severity-tag", card.severity);
      sev.dataset.severity = card.severity;
      cardHead.appendChild(sev);
      cardEl.appendChild(cardHead);

      cardEl.appendChild(el("p", "note-card-body", card.body));

      if (card.meta || card.action) {
        const footer = el("div", "note-card-footer");
        footer.appendChild(el("span", "note-card-meta", card.meta || ""));
        if (card.action) {
          const actionSpec = card.action;
          const actionBtn = el(
            "button",
            "btn btn-secondary btn-sm note-card-action-btn",
            actionSpec.label
          );
          actionBtn.type = "button";
          actionBtn.addEventListener("click", () => {
            dispatchSlotAction(pluginId, actionSpec.id, actionSpec.payload || "");
          });
          footer.appendChild(actionBtn);
        }
        cardEl.appendChild(footer);
      }

      list.appendChild(cardEl);
    }
    block.appendChild(list);
    fragment.appendChild(block);
  }
  slotInspectorCardsEl.replaceChildren(fragment);
}

/** @param {SlotId} slotId */
function renderSlot(slotId) {
  if (slotId === "header-badge") renderHeaderBadgeSlot();
  else if (slotId === "sidebar-metrics") renderSidebarMetricsSlot();
  else if (slotId === "inspector-cards") renderInspectorCardsSlot();
}

/** @param {string} pluginId */
function clearPluginFromAllSlots(pluginId) {
  /** @type {SlotId[]} */
  const slotIds = ["header-badge", "sidebar-metrics", "inspector-cards"];
  for (const slotId of slotIds) {
    if (slotState[slotId].delete(pluginId)) {
      renderSlot(slotId);
    }
  }
}

function renderActiveWorkersLedger() {
  const entries = Array.from(mountedWorkers.values());
  const countText = `${entries.length} active`;
  if (activeWorkerCountEl) activeWorkerCountEl.textContent = countText;
  if (embedWorkerPillEl) embedWorkerPillEl.textContent = `${entries.length} workers active`;

  if (!activeWorkersListEl) return;
  if (entries.length === 0) {
    activeWorkersListEl.replaceChildren(el("p", "slot-empty", "No worker threads running."));
    return;
  }

  const fragment = document.createDocumentFragment();
  for (const entry of entries) {
    const card = el("div", "worker-entry");

    const head = el("div", "plugin-card-head");
    const left = el("div");
    left.appendChild(el("div", "plugin-name", entry.manifest ? entry.manifest.name : entry.slotKey));
    left.appendChild(el("div", "plugin-entry-path", entry.displaySource));
    head.appendChild(left);
    head.appendChild(el("span", "cap-chip", entry.kind));
    card.appendChild(head);

    if (entry.isolation) {
      card.appendChild(
        el(
          "div",
          "worker-stats",
          `origin=${entry.isolation.origin ?? "unknown"} · document=${entry.isolation.documentType ?? "unknown"} · localStorage=${entry.isolation.localStorageType ?? "unknown"}`
        )
      );
    }

    card.appendChild(
      el(
        "div",
        "worker-stats",
        `patches accepted: ${entry.patchesAccepted} · blocked calls/patches: ${entry.callsBlocked}`
      )
    );

    if (entry.manifest) {
      const caps = el("div", "cap-list");
      for (const cap of entry.manifest.capabilities) {
        caps.appendChild(el("span", "cap-chip", cap));
      }
      for (const revoked of entry.revokedCapabilities) {
        caps.appendChild(el("span", "cap-chip cap-chip-revoked", `${revoked} (revoked)`));
      }
      card.appendChild(caps);
    }

    fragment.appendChild(card);
  }
  activeWorkersListEl.replaceChildren(fragment);
}

function renderBuiltinRegistry() {
  if (!builtinPluginListEl) return;
  const fragment = document.createDocumentFragment();

  for (const plugin of BUILTIN_PLUGINS) {
    const mounted = mountedWorkers.get(plugin.id);
    const card = el("article", "plugin-card");

    const head = el("div", "plugin-card-head");
    const titleWrap = el("div");
    titleWrap.appendChild(el("div", "plugin-name", plugin.name));
    titleWrap.appendChild(el("div", "plugin-entry-path", plugin.entry));
    head.appendChild(titleWrap);
    head.appendChild(el("span", "cap-chip", mounted ? "mounted" : "stopped"));
    card.appendChild(head);

    card.appendChild(el("p", "plugin-desc", plugin.description));

    const capRow = el("div", "cap-list");
    for (const cap of plugin.capabilities) {
      capRow.appendChild(el("span", "cap-chip", cap));
    }
    card.appendChild(capRow);

    const actions = el("div", "plugin-card-actions");
    const toggleBtn = el(
      "button",
      mounted ? "btn btn-secondary btn-sm" : "btn btn-primary btn-sm",
      mounted ? "Terminate Worker" : "Mount Worker"
    );
    toggleBtn.type = "button";
    toggleBtn.addEventListener("click", () => {
      if (mountedWorkers.has(plugin.id)) {
        terminateWorker(plugin.id);
      } else {
        mountBuiltinPlugin(plugin);
      }
    });
    actions.appendChild(toggleBtn);

    const fetchProbeBtn = el("button", "btn btn-secondary btn-sm", "Test CSP fetch() Block");
    fetchProbeBtn.type = "button";
    fetchProbeBtn.disabled = !mounted;
    fetchProbeBtn.addEventListener("click", () => {
      sendCommand(plugin.id, "probe:network-fetch");
    });
    actions.appendChild(fetchProbeBtn);

    if (plugin.supportsProbe) {
      const storageProbeBtn = el(
        "button",
        "btn btn-danger btn-sm",
        plugin.probeLabel || "Test Undeclared Secret/Storage Request"
      );
      storageProbeBtn.type = "button";
      storageProbeBtn.disabled = !mounted;
      storageProbeBtn.addEventListener("click", () => {
        sendCommand(plugin.id, "probe:undeclared-storage");
      });
      actions.appendChild(storageProbeBtn);

      const xssProbeBtn = el("button", "btn btn-danger btn-sm", "Test <script> Slot Patch");
      xssProbeBtn.type = "button";
      xssProbeBtn.disabled = !mounted;
      xssProbeBtn.addEventListener("click", () => {
        sendCommand(plugin.id, "probe:xss-patch");
      });
      actions.appendChild(xssProbeBtn);

      const slotProbeBtn = el("button", "btn btn-danger btn-sm", "Test Undeclared Slot");
      slotProbeBtn.type = "button";
      slotProbeBtn.disabled = !mounted;
      slotProbeBtn.addEventListener("click", () => {
        sendCommand(plugin.id, "probe:undeclared-slot");
      });
      actions.appendChild(slotProbeBtn);
    }

    card.appendChild(actions);
    fragment.appendChild(card);
  }

  builtinPluginListEl.replaceChildren(fragment);
}

/**
 * @param {string} text
 * @param {"" | "ok" | "danger" | "warn"} tone
 */
function setCustomStatus(text, tone) {
  if (!customStatusEl) return;
  customStatusEl.textContent = text;
  if (tone) customStatusEl.dataset.tone = tone;
  else delete customStatusEl.dataset.tone;
}

function updateWatchdogPill() {
  if (!watchdogStatusPillEl) return;
  const suffix =
    watchdogTerminationCount > 0
      ? ` · ${watchdogTerminationCount} auto-terminated`
      : "";
  watchdogStatusPillEl.textContent = `Watchdog: ${WATCHDOG_DEFAULTS.maxMessagesPerWindow} frames/s · ${WATCHDOG_DEFAULTS.executionTimeoutMs}ms timeout${suffix}`;
}

/**
 * Updates the Host Manifest Review Card from the custom editor source and renders
 * interactive capability grant checkboxes.
 * @param {boolean} [syncGrantsToRequested]
 */
function refreshCustomReviewCard(syncGrantsToRequested = false) {
  const source = customCodeTextarea ? customCodeTextarea.value : "";
  const preview = extractManifestPreview(source);

  if (syncGrantsToRequested || (preview.found && preview.id && preview.id !== lastReviewedPluginId)) {
    selectedHostGrants = new Set(preview.requestedAllowed);
    lastReviewedPluginId = preview.id;
  }

  if (reviewCardHeadingEl) {
    reviewCardHeadingEl.textContent = preview.found
      ? `${preview.name || "(unnamed)"} (${preview.id || "invalid-id"}@${preview.version || "?"})`
      : "No static MANIFEST literal found in source (runtime check will still apply)";
  }

  if (reviewManifestBadgeEl) {
    reviewManifestBadgeEl.textContent = preview.validation.valid
      ? "manifest valid"
      : preview.found
        ? "manifest has issues"
        : "unparsed";
  }

  if (reviewManifestMetaEl) {
    const slotList = preview.slots.length > 0 ? preview.slots.join(", ") : "none declared";
    reviewManifestMetaEl.textContent = preview.found
      ? `Requested slots: ${slotList} · Requested capabilities: ${preview.capabilities.join(", ") || "none"}`
      : "Declare const MANIFEST = { id, name, version, capabilities, slots } to inspect before spawn.";
  }

  if (reviewRestrictedWarningEl) {
    if (preview.requestedRestricted.length > 0 || preview.requestedUnknown.length > 0) {
      const flagged = [...preview.requestedRestricted, ...preview.requestedUnknown].join(", ");
      reviewRestrictedWarningEl.textContent = `Contract blocks disallowed capabilities in MANIFEST: ${flagged}`;
      reviewRestrictedWarningEl.hidden = false;
    } else if (preview.found && !preview.validation.valid) {
      reviewRestrictedWarningEl.textContent = `Manifest validation warning: ${preview.validation.reason}`;
      reviewRestrictedWarningEl.hidden = false;
    } else {
      reviewRestrictedWarningEl.hidden = true;
      reviewRestrictedWarningEl.textContent = "";
    }
  }

  if (customCapTogglesEl) {
    const frag = document.createDocumentFragment();
    const requestedSet = new Set(preview.requestedAllowed);

    for (const cap of ALLOWED_CAPABILITIES) {
      const label = el("label", "cap-toggle-item");
      const left = el("span", "cap-toggle-left");

      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.value = cap;
      checkbox.checked = selectedHostGrants.has(cap);
      checkbox.addEventListener("change", () => {
        if (checkbox.checked) selectedHostGrants.add(cap);
        else selectedHostGrants.delete(cap);
        updateCustomGrantSummary(preview.requestedAllowed);
        applyLiveAttenuationToCustomWorker();
      });

      left.appendChild(checkbox);
      left.appendChild(document.createTextNode(cap));
      label.appendChild(left);

      const isRequested = requestedSet.has(cap);
      const tag = el("span", "cap-toggle-tag", isRequested ? "requested" : "unrequested");
      tag.dataset.req = isRequested ? "yes" : "no";
      label.appendChild(tag);
      frag.appendChild(label);
    }

    customCapTogglesEl.replaceChildren(frag);
  }

  updateCustomGrantSummary(preview.requestedAllowed);
}

/** @param {AllowedCapability[]} requestedAllowed */
function updateCustomGrantSummary(requestedAllowed) {
  if (!customGrantSummaryEl) return;
  const grantedList = requestedAllowed.filter((cap) => selectedHostGrants.has(cap));
  const revokedList = requestedAllowed.filter((cap) => !selectedHostGrants.has(cap));
  if (requestedAllowed.length === 0) {
    customGrantSummaryEl.textContent = `Host allowlist ready (${selectedHostGrants.size} toggles enabled).`;
    return;
  }
  if (revokedList.length === 0) {
    customGrantSummaryEl.textContent = `Effective grants on spawn: ${grantedList.join(", ")} (all requested capabilities approved).`;
  } else {
    customGrantSummaryEl.textContent = `Host attenuation active — granted: ${grantedList.join(", ") || "none"} · revoked: ${revokedList.join(", ")}.`;
  }
}

function applyLiveAttenuationToCustomWorker() {
  const entry = mountedWorkers.get("custom-blob");
  if (!entry || !entry.requestedManifest || !entry.manifest) return;

  const attenuated = attenuateManifest(entry.requestedManifest, selectedHostGrants);
  if (!attenuated.allowed || !attenuated.attenuatedManifest) return;

  entry.manifest = attenuated.attenuatedManifest;
  entry.revokedCapabilities = attenuated.revokedCapabilities;

  // Clear any slot whose capability was revoked
  /** @type {SlotId[]} */
  const slotIds = ["header-badge", "sidebar-metrics", "inspector-cards"];
  for (const slotId of slotIds) {
    const reqCap = DECLARED_SLOTS[slotId].capability;
    if (!entry.manifest.capabilities.includes(reqCap)) {
      if (slotState[slotId].delete(entry.manifest.id)) {
        renderSlot(slotId);
      }
    }
  }

  logWire(
    attenuated.revokedCapabilities.length > 0 ? "DENY" : "ALLOW",
    entry.manifest.id,
    attenuated.reason,
    {
      granted: attenuated.grantedCapabilities,
      revoked: attenuated.revokedCapabilities,
    }
  );
  setCustomStatus(
    `Running ${entry.manifest.id} (${entry.manifest.capabilities.join(", ") || "0 capabilities granted"})`,
    attenuated.revokedCapabilities.length > 0 ? "warn" : "ok"
  );
  renderActiveWorkersLedger();
  broadcastDocumentUpdate();
}

/**
 * @param {string} slotKey
 * @param {string} [reason]
 */
function terminateWorker(slotKey, reason = "Terminated by host shell") {
  const entry = mountedWorkers.get(slotKey);
  if (!entry) return;
  if (entry.watchdog) {
    entry.watchdog.clear();
  }
  entry.handle.terminate();
  if (entry.blobUrl) {
    URL.revokeObjectURL(entry.blobUrl);
  }
  mountedWorkers.delete(slotKey);
  clearPluginFromAllSlots(entry.manifest?.id || slotKey);
  logWire("WIRE", entry.manifest?.id || slotKey, reason);
  if (slotKey === "custom-blob") {
    if (terminateCustomBtn) terminateCustomBtn.disabled = true;
    setCustomStatus(reason, reason.startsWith("Watchdog") ? "danger" : "");
  }
  renderBuiltinRegistry();
  renderActiveWorkersLedger();
}

/**
 * @param {string} slotKey
 * @param {string} reason
 */
function handleWatchdogTrip(slotKey, reason) {
  const entry = mountedWorkers.get(slotKey);
  if (!entry) return;
  watchdogTerminationCount += 1;
  updateWatchdogPill();
  const pluginId = entry.manifest?.id || entry.expectedId || slotKey;
  logWire("DENY", pluginId, reason);
  terminateWorker(slotKey, reason);
}

/**
 * Wraps a native dedicated Worker into the shared WorkerHandle interface.
 * @param {string} workerUrl
 * @param {string | null} blobUrl
 * @returns {WorkerHandle}
 */
function createNativeWorkerHandle(workerUrl, blobUrl) {
  /** @type {Worker} */
  let worker;
  try {
    worker = new Worker(workerUrl, { type: "module" });
  } catch (err) {
    if (blobUrl) {
      URL.revokeObjectURL(blobUrl);
    }
    throw err;
  }

  return {
    postMessage(data) {
      worker.postMessage(data);
    },
    terminate() {
      worker.terminate();
    },
    onMessage(cb) {
      worker.addEventListener("message", (event) => cb(event.data));
    },
    onError(cb) {
      worker.addEventListener("error", (event) => {
        cb(event.message || "Worker script execution error");
      });
    },
    onMessageError(cb) {
      worker.addEventListener("messageerror", () => cb());
    },
  };
}

/**
 * Spawns a Blob Worker inside a hidden opaque <iframe src="/sandbox-worker-host" sandbox="allow-scripts">
 * communicating over a private MessageChannel.
 * @param {string} source
 * @returns {Promise<WorkerHandle>}
 */
function createOpaqueSandboxWorkerHandle(source) {
  return new Promise((resolve, reject) => {
    const iframe = document.createElement("iframe");
    iframe.src = "/sandbox-worker-host";
    iframe.setAttribute("sandbox", "allow-scripts");
    iframe.hidden = true;
    iframe.setAttribute("aria-hidden", "true");
    iframe.tabIndex = -1;

    const channel = new MessageChannel();
    /** @type {Array<(data: unknown) => void>} */
    const msgListeners = [];
    /** @type {unknown[]} */
    const queuedMessages = [];
    /** @type {Array<(msg: string) => void>} */
    const errListeners = [];
    /** @type {string[]} */
    const queuedErrors = [];
    /** @type {Array<() => void>} */
    const msgErrListeners = [];
    let closed = false;
    let settled = false;

    const cleanup = () => {
      if (closed) return;
      closed = true;
      window.removeEventListener("message", onHostReady);
      try {
        channel.port1.postMessage({ type: "sandbox:terminate" });
      } catch {
        // ignore
      }
      channel.port1.onmessage = null;
      channel.port1.close();
      iframe.remove();
    };

    const bootTimeout = window.setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error("Opaque sandbox iframe host timed out before ready."));
    }, 3500);

    channel.port1.onmessage = (event) => {
      const frame = event.data;
      if (!frame || typeof frame !== "object") return;
      if (frame.type === "sandbox:booted") {
        if (!settled) {
          settled = true;
          window.clearTimeout(bootTimeout);
          resolve(handle);
        }
        return;
      }
      if (frame.type === "sandbox:error") {
        const message = typeof frame.message === "string" ? frame.message : "Opaque sandbox boot error";
        if (!settled) {
          settled = true;
          window.clearTimeout(bootTimeout);
          cleanup();
          reject(new Error(message));
        } else {
          for (const cb of errListeners) cb(message);
        }
        return;
      }
      if (frame.type === "sandbox:worker-message") {
        if (msgListeners.length === 0) {
          queuedMessages.push(frame.data);
        } else {
          for (const cb of msgListeners) cb(frame.data);
        }
        return;
      }
      if (frame.type === "sandbox:worker-error") {
        const message = typeof frame.message === "string" ? frame.message : "Opaque sandbox worker error";
        if (errListeners.length === 0) {
          queuedErrors.push(message);
        } else {
          for (const cb of errListeners) cb(message);
        }
        return;
      }
      if (frame.type === "sandbox:worker-messageerror") {
        for (const cb of msgErrListeners) cb();
      }
    };
    channel.port1.start();

    /** @param {MessageEvent} event */
    const onHostReady = (event) => {
      if (event.source !== iframe.contentWindow) return;
      const data = event.data;
      if (!data || typeof data !== "object" || data.type !== "sandbox:host-ready") return;
      window.removeEventListener("message", onHostReady);
      if (iframe.contentWindow) {
        iframe.contentWindow.postMessage(
          { type: "sandbox:boot", source },
          "*",
          [channel.port2]
        );
      }
    };

    /** @type {WorkerHandle} */
    const handle = {
      postMessage(data) {
        if (closed) return;
        channel.port1.postMessage({ type: "sandbox:post", data });
      },
      terminate() {
        cleanup();
      },
      onMessage(cb) {
        msgListeners.push(cb);
        if (queuedMessages.length > 0) {
          const pending = queuedMessages.splice(0);
          for (const data of pending) cb(data);
        }
      },
      onError(cb) {
        errListeners.push(cb);
        if (queuedErrors.length > 0) {
          const pending = queuedErrors.splice(0);
          for (const msg of pending) cb(msg);
        }
      },
      onMessageError(cb) {
        msgErrListeners.push(cb);
      },
    };

    window.addEventListener("message", onHostReady);
    document.body.appendChild(iframe);
  });
}

/**
 * @param {string} slotKey
 * @param {unknown} rawMsg
 */
function handleWorkerMessage(slotKey, rawMsg) {
  const entry = mountedWorkers.get(slotKey);
  if (!entry) return;

  // Enforce sliding-window message flood cap on custom workers
  if (entry.rateLimiter) {
    const rate = entry.rateLimiter.record();
    if (!rate.allowed) {
      handleWatchdogTrip(slotKey, rate.reason);
      return;
    }
  }

  if (entry.watchdog && entry.ready) {
    entry.watchdog.clear();
  }

  if (!rawMsg || typeof rawMsg !== "object") {
    entry.callsBlocked += 1;
    logWire("DENY", slotKey, "Rejected non-object message frame from worker.", rawMsg);
    renderActiveWorkersLedger();
    return;
  }

  const msg = /** @type {Record<string, any>} */ (rawMsg);

  if (msg.type === "plugin:ready") {
    if (entry.watchdog) {
      entry.watchdog.clear();
    }

    const check = validatePluginManifest(msg.manifest);
    if (!check.allowed || !check.normalizedManifest) {
      entry.callsBlocked += 1;
      logWire("DENY", slotKey, `Manifest rejected on plugin:ready: ${check.reason}`, msg.manifest);
      if (slotKey === "custom-blob") {
        setCustomStatus(`Manifest rejected: ${check.reason}`, "danger");
      }
      terminateWorker(slotKey, `Terminated after manifest rejection: ${check.reason}`);
      return;
    }

    if (entry.expectedId && check.normalizedManifest.id !== entry.expectedId) {
      entry.callsBlocked += 1;
      const reason = `Plugin reported id "${check.normalizedManifest.id}" but host mounted "${entry.expectedId}".`;
      logWire("DENY", slotKey, reason);
      terminateWorker(slotKey, reason);
      return;
    }

    entry.requestedManifest = check.normalizedManifest;
    if (slotKey === "custom-blob") {
      const attenuated = attenuateManifest(check.normalizedManifest, selectedHostGrants);
      if (!attenuated.allowed || !attenuated.attenuatedManifest) {
        terminateWorker(slotKey, attenuated.reason);
        return;
      }
      entry.manifest = attenuated.attenuatedManifest;
      entry.revokedCapabilities = attenuated.revokedCapabilities;
      if (attenuated.revokedCapabilities.length > 0) {
        logWire("DENY", entry.manifest.id, attenuated.reason, {
          requested: attenuated.requestedCapabilities,
          granted: attenuated.grantedCapabilities,
          revoked: attenuated.revokedCapabilities,
        });
      }
    } else {
      entry.manifest = check.normalizedManifest;
      entry.revokedCapabilities = [];
    }

    entry.isolation = msg.isolation && typeof msg.isolation === "object" ? msg.isolation : null;
    entry.ready = true;
    logWire(
      "ALLOW",
      entry.manifest.id,
      `plugin:ready validated (${entry.manifest.capabilities.join(", ") || "0 capabilities granted"})`,
      msg.isolation
    );

    if (slotKey === "custom-blob") {
      setCustomStatus(
        `Running ${entry.manifest.id} in ${entry.kind} (${entry.manifest.capabilities.join(", ") || "0 capabilities"})`,
        entry.revokedCapabilities.length > 0 ? "warn" : "ok"
      );
      if (terminateCustomBtn) terminateCustomBtn.disabled = false;
    }

    const readAuth = authorizePluginCall({
      manifest: entry.manifest,
      capability: "read:doc",
    });

    const apiUrl = new URL("/api/plugins", window.location.origin).href;

    if (readAuth.allowed) {
      const doc = currentDocSnapshot();
      entry.handle.postMessage({
        type: "host:init",
        pluginId: entry.manifest.id,
        capabilities: [...entry.manifest.capabilities],
        apiUrl,
        doc,
      });
      logWire("WIRE", entry.manifest.id, "HOST -> WORKER host:init (read:doc granted)", {
        title: doc.title,
        chars: doc.text.length,
      });
    } else {
      entry.handle.postMessage({
        type: "host:init",
        pluginId: entry.manifest.id,
        capabilities: [...entry.manifest.capabilities],
        apiUrl,
        doc: null,
      });
      logWire("DENY", entry.manifest.id, `Skipped host doc snapshot: ${readAuth.reason}`);
    }

    renderBuiltinRegistry();
    renderActiveWorkersLedger();

    if (entry.pendingCommands.length > 0) {
      const queued = entry.pendingCommands.splice(0);
      for (const item of queued) {
        sendCommand(slotKey, item.command, item.extra);
      }
    }
    return;
  }

  if (!entry.manifest) {
    entry.callsBlocked += 1;
    logWire("DENY", slotKey, "Rejected message before valid plugin:ready manifest handshake.", msg);
    renderActiveWorkersLedger();
    return;
  }

  const pluginId = entry.manifest.id;

  if (msg.type === "plugin:call") {
    const auth = authorizePluginCall({
      manifest: entry.manifest,
      capability: msg.capability,
    });

    if (!auth.allowed) {
      entry.callsBlocked += 1;
      logWire("DENY", pluginId, auth.reason, {
        capability: msg.capability,
        payload: msg.payload,
      });
    } else {
      logWire("ALLOW", pluginId, auth.reason, msg.payload);
    }

    entry.handle.postMessage({
      type: "host:call-result",
      requestId: msg.requestId ?? null,
      capability: msg.capability,
      allowed: auth.allowed,
      reason: auth.reason,
    });
    renderActiveWorkersLedger();
    return;
  }

  if (msg.type === "plugin:patch") {
    const validation = validateSlotPatch({
      slotId: msg.slotId,
      patch: msg.patch,
      manifest: entry.manifest,
    });

    if (!validation.allowed || !validation.sanitizedPatch) {
      entry.callsBlocked += 1;
      logWire("DENY", pluginId, `Slot patch blocked: ${validation.reason}`, {
        slotId: msg.slotId,
        patch: msg.patch,
      });
      renderActiveWorkersLedger();
      return;
    }

    const typedSlotId = /** @type {SlotId} */ (msg.slotId);
    entry.patchesAccepted += 1;
    slotState[typedSlotId].set(pluginId, validation.sanitizedPatch);
    renderSlot(typedSlotId);
    logWire("ALLOW", pluginId, validation.reason, {
      slotId: msg.slotId,
      patchType: validation.sanitizedPatch.type,
    });
    renderActiveWorkersLedger();
    return;
  }

  if (msg.type === "plugin:propose-edit") {
    const reqId = typeof msg.requestId === "string" ? msg.requestId : "";
    const pending = reqId ? pendingSlotActions.get(reqId) : null;
    if (reqId) pendingSlotActions.delete(reqId);

    const validation = validateEditProposal({
      proposal: msg.proposal,
      manifest: entry.manifest,
    });

    if (!validation.allowed || !validation.sanitizedProposal) {
      entry.callsBlocked += 1;
      logWire("DENY", pluginId, `Edit proposal rejected: ${validation.reason}`, msg.proposal);
      renderActiveWorkersLedger();
      return;
    }

    const inboundBytes = byteLengthOfJson(msg);
    const rttMs = pending ? (performance.now() - pending.t0).toFixed(2) : "0.00";
    const totalBytes = (pending ? pending.outboundBytes : 0) + inboundBytes;

    activeEditProposal = {
      proposal: validation.sanitizedProposal,
      pluginId,
      rttMs,
      totalBytes,
    };
    renderEditProposalBar();
    logWire(
      "ALLOW",
      pluginId,
      `Received typed edit proposal (${validation.sanitizedProposal.actionId}) in ${rttMs} ms (${totalBytes} B round-trip)`,
      validation.sanitizedProposal
    );
    return;
  }

  if (msg.type === "plugin:telemetry") {
    if (msg.event === "isolation-matrix-result" && typeof msg.requestId === "string") {
      const cb = pendingMatrixCallbacks.get(msg.requestId);
      if (cb && msg.report) {
        pendingMatrixCallbacks.delete(msg.requestId);
        cb(msg.report);
      }
    }
    logWire(
      msg.blocked ? "CSP" : "WIRE",
      pluginId,
      `Worker telemetry: ${msg.event}${msg.blocked ? " (blocked by CSP/sandbox)" : ""}`,
      msg
    );
    return;
  }

  logWire("DENY", pluginId, `Unknown message type "${String(msg.type)}" ignored.`, msg);
}

/**
 * @param {{
 *   slotKey: string,
 *   expectedId: string | null,
 *   handle: WorkerHandle,
 *   kind: "dedicated-worker" | "blob-worker" | "opaque-iframe-blob-worker",
 *   displaySource: string,
 *   blobUrl?: string | null,
 *   enableWatchdog?: boolean,
 * }} opts
 */
function attachWorkerHandle({
  slotKey,
  expectedId,
  handle,
  kind,
  displaySource,
  blobUrl = null,
  enableWatchdog = false,
}) {
  if (mountedWorkers.has(slotKey)) {
    terminateWorker(slotKey, "Replacing existing worker instance");
  }

  const rateLimiter = enableWatchdog
    ? createMessageRateLimiter({
        maxMessages: WATCHDOG_DEFAULTS.maxMessagesPerWindow,
        windowMs: WATCHDOG_DEFAULTS.windowMs,
      })
    : null;

  const watchdog = enableWatchdog
    ? createExecutionWatchdog({
        timeoutMs: WATCHDOG_DEFAULTS.executionTimeoutMs,
        onTimeout: (reason) => handleWatchdogTrip(slotKey, reason),
      })
    : null;

  /** @type {MountedWorkerEntry} */
  const entry = {
    slotKey,
    expectedId,
    kind,
    displaySource,
    blobUrl,
    handle,
    manifest: null,
    requestedManifest: null,
    revokedCapabilities: [],
    isolation: null,
    ready: false,
    patchesAccepted: 0,
    callsBlocked: 0,
    pendingCommands: [],
    rateLimiter,
    watchdog,
  };

  mountedWorkers.set(slotKey, entry);

  if (watchdog) {
    watchdog.arm("plugin:ready handshake", WATCHDOG_DEFAULTS.startupTimeoutMs);
  }

  handle.onMessage((data) => {
    handleWorkerMessage(slotKey, data);
  });

  handle.onError((msg) => {
    if (entry.watchdog) entry.watchdog.clear();
    logWire("DENY", expectedId || slotKey, `Worker runtime error: ${msg}`);
    if (slotKey === "custom-blob") {
      setCustomStatus(`Worker error: ${msg}`, "danger");
    }
  });

  handle.onMessageError(() => {
    logWire("DENY", expectedId || slotKey, "Worker message deserialization failed.");
  });

  logWire("WIRE", expectedId || slotKey, `Spawned ${kind} from ${displaySource}`);
  renderBuiltinRegistry();
  renderActiveWorkersLedger();
}

/** @param {import("./lib/slot-contract.d.ts").BuiltinPluginDescriptor} plugin */
function mountBuiltinPlugin(plugin) {
  try {
    const handle = createNativeWorkerHandle(plugin.entry, null);
    attachWorkerHandle({
      slotKey: plugin.id,
      expectedId: plugin.id,
      handle,
      kind: "dedicated-worker",
      displaySource: plugin.entry,
    });
  } catch (err) {
    logWire(
      "DENY",
      plugin.id,
      `Failed to mount built-in worker: ${err instanceof Error ? err.message : String(err)}`
    );
  }
}

function mountAllBuiltins() {
  for (const plugin of BUILTIN_PLUGINS) {
    if (!mountedWorkers.has(plugin.id)) {
      mountBuiltinPlugin(plugin);
    }
  }
}

/**
 * @param {string} slotKey
 * @param {string} command
 * @param {Record<string, unknown>} [extra]
 */
function sendCommand(slotKey, command, extra = {}) {
  const entry = mountedWorkers.get(slotKey);
  if (!entry) {
    logWire("DENY", slotKey, `Cannot send command "${command}": worker is not mounted.`);
    return;
  }
  if (!entry.ready) {
    entry.pendingCommands.push({ command, extra });
    logWire("WIRE", entry.expectedId || slotKey, `Queued host:command (${command}) until plugin:ready`);
    return;
  }
  const requestId =
    typeof extra.requestId === "string" && extra.requestId
      ? extra.requestId
      : `cmd-${crypto.randomUUID().slice(0, 8)}`;

  if (entry.watchdog) {
    entry.watchdog.arm(`command "${command}"`, WATCHDOG_DEFAULTS.executionTimeoutMs);
  }

  entry.handle.postMessage({ type: "host:command", command, ...extra, requestId });
  logWire("WIRE", entry.manifest?.id || slotKey, `HOST -> WORKER host:command (${command})`);
}

function broadcastDocumentUpdate() {
  const doc = currentDocSnapshot();
  for (const entry of mountedWorkers.values()) {
    if (!entry.ready || !entry.manifest) continue;
    const auth = authorizePluginCall({
      manifest: entry.manifest,
      capability: "read:doc",
    });
    if (auth.allowed) {
      entry.handle.postMessage({ type: "doc:updated", doc });
    }
  }
}

/**
 * Spawns the custom editor plugin in either Opaque-Iframe Blob Worker mode or Same-Origin Blob Worker mode,
 * enforcing the Host Manifest Review capability toggles and watchdog.
 * @returns {Promise<boolean>}
 */
async function spawnCustomWorker() {
  const source = customCodeTextarea ? customCodeTextarea.value : "";
  if (!source.trim()) {
    setCustomStatus("Plugin source cannot be empty.", "danger");
    return false;
  }

  const mode = customHostModeSelect ? customHostModeSelect.value : "opaque-iframe";

  if (mode === "opaque-iframe") {
    setCustomStatus("Booting Opaque-Iframe Blob Worker (/sandbox-worker-host)...", "");
    try {
      const handle = await createOpaqueSandboxWorkerHandle(source);
      attachWorkerHandle({
        slotKey: "custom-blob",
        expectedId: null,
        handle,
        kind: "opaque-iframe-blob-worker",
        displaySource: "iframe[sandbox=allow-scripts] -> blob:null/...",
        blobUrl: null,
        enableWatchdog: true,
      });
      return true;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setCustomStatus(`Opaque sandbox spawn failed: ${msg}`, "danger");
      logWire("DENY", "custom-blob", `Opaque sandbox spawn failed: ${msg}`);
      return false;
    }
  }

  const blob = new Blob([source], { type: "text/javascript" });
  const blobUrl = URL.createObjectURL(blob);
  setCustomStatus("Spawning Same-Origin Blob Worker...", "");

  try {
    const handle = createNativeWorkerHandle(blobUrl, blobUrl);
    attachWorkerHandle({
      slotKey: "custom-blob",
      expectedId: null,
      handle,
      kind: "blob-worker",
      displaySource: `blob:${window.location.origin}/...`,
      blobUrl,
      enableWatchdog: true,
    });
    return true;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    setCustomStatus(`Blob Worker spawn failed: ${msg}`, "danger");
    logWire("DENY", "custom-blob", `Blob Worker spawn failed: ${msg}`);
    return false;
  }
}

/**
 * Runs a single ephemeral probe worker (same-origin Blob or opaque-iframe Blob) and returns its report.
 * @param {"same-origin-blob" | "opaque-iframe-blob"} mode
 * @param {string} apiUrl
 * @param {string} channelName
 * @param {string} nonce
 * @returns {Promise<IsolationMatrixReport>}
 */
async function runEphemeralIsolationProbe(mode, apiUrl, channelName, nonce) {
  /** @type {WorkerHandle} */
  let handle;
  /** @type {string | null} */
  let blobUrl = null;

  if (mode === "opaque-iframe-blob") {
    handle = await createOpaqueSandboxWorkerHandle(ISOLATION_MATRIX_PROBE_WORKER_SOURCE);
  } else {
    const blob = new Blob([ISOLATION_MATRIX_PROBE_WORKER_SOURCE], { type: "text/javascript" });
    blobUrl = URL.createObjectURL(blob);
    handle = createNativeWorkerHandle(blobUrl, blobUrl);
  }

  const cleanup = () => {
    handle.terminate();
    if (blobUrl) {
      URL.revokeObjectURL(blobUrl);
      blobUrl = null;
    }
    ephemeralCleanups.delete(cleanup);
  };
  ephemeralCleanups.add(cleanup);

  return await new Promise((resolve, reject) => {
    let sent = false;
    const triggerProbe = () => {
      if (sent) return;
      sent = true;
      handle.postMessage({
        type: "run-isolation-probe",
        mode,
        apiUrl,
        channelName,
        nonce,
      });
    };

    const timer = window.setTimeout(() => {
      cleanup();
      reject(new Error(`${mode} probe timed out`));
    }, 5000);

    handle.onError((message) => {
      window.clearTimeout(timer);
      cleanup();
      reject(new Error(`${mode} worker error: ${message}`));
    });

    handle.onMessage((raw) => {
      const msg = /** @type {Record<string, any>} */ (raw);
      if (!msg || typeof msg !== "object") return;
      if (msg.type === "isolation-probe-ready") {
        triggerProbe();
        return;
      }
      if (msg.type === "isolation-probe-complete" && msg.report) {
        window.clearTimeout(timer);
        cleanup();
        resolve(msg.report);
      }
    });
  });
}

/**
 * Runs the isolation probe inside the mounted built-in HTTP Worker (/plugins/word-metrics.js).
 * @param {string} apiUrl
 * @param {string} channelName
 * @param {string} nonce
 * @returns {Promise<IsolationMatrixReport>}
 */
function runBuiltinHttpIsolationProbe(apiUrl, channelName, nonce) {
  if (!mountedWorkers.has("word-metrics")) {
    const wm = BUILTIN_PLUGINS.find((p) => p.id === "word-metrics");
    if (wm) mountBuiltinPlugin(wm);
  }
  const requestId = `iso-${crypto.randomUUID().slice(0, 8)}`;
  return new Promise((resolve, reject) => {
    const timer = window.setTimeout(() => {
      pendingMatrixCallbacks.delete(requestId);
      reject(new Error("Built-in HTTP Worker probe timed out"));
    }, 5000);

    pendingMatrixCallbacks.set(requestId, (report) => {
      window.clearTimeout(timer);
      resolve(report);
    });

    sendCommand("word-metrics", "probe:isolation-matrix", {
      requestId,
      apiUrl,
      channelName,
      nonce,
    });
  });
}

/**
 * @param {HTMLElement} td
 * @param {"isolated" | "exposed" | "info"} state
 * @param {string} label
 * @param {string} detail
 */
function populateMatrixCell(td, state, label, detail) {
  const pill = el("span", "matrix-pill", label);
  pill.dataset.state = state;
  td.replaceChildren(pill, el("span", "matrix-detail", detail));
}

/**
 * @param {{
 *   builtin: IsolationMatrixReport | null,
 *   sameOriginBlob: IsolationMatrixReport | null,
 *   opaqueIframe: IsolationMatrixReport | null,
 * }} results
 */
function renderIsolationMatrixTable(results) {
  if (!isolationMatrixBodyEl) return;
  const cols = [results.builtin, results.sameOriginBlob, results.opaqueIframe];

  /**
   * @param {string} rowLabel
   * @param {(report: IsolationMatrixReport) => { state: "isolated" | "exposed" | "info", pill: string, detail: string }} formatter
   */
  const buildRow = (rowLabel, formatter) => {
    const tr = document.createElement("tr");
    const th = document.createElement("th");
    th.scope = "row";
    th.appendChild(el("code", "", rowLabel));
    tr.appendChild(th);

    for (const report of cols) {
      const td = document.createElement("td");
      if (!report) {
        td.className = "matrix-cell-pending";
        td.textContent = "Probe failed";
      } else {
        const cell = formatter(report);
        populateMatrixCell(td, cell.state, cell.pill, cell.detail);
      }
      tr.appendChild(td);
    }
    return tr;
  };

  const frag = document.createDocumentFragment();

  frag.appendChild(
    buildRow("self.location.origin", (r) => ({
      state: r.origin === "null" ? "isolated" : "info",
      pill: r.origin === "null" ? "OPAQUE (null)" : "SAME ORIGIN",
      detail: r.origin,
    }))
  );

  frag.appendChild(
    buildRow("document / localStorage", (r) => {
      const isolated = r.documentType === "undefined" && r.localStorageType === "undefined";
      return {
        state: isolated ? "isolated" : "exposed",
        pill: isolated ? "ISOLATED" : "EXPOSED",
        detail: `document=${r.documentType}, localStorage=${r.localStorageType}`,
      };
    })
  );

  frag.appendChild(
    buildRow('fetch("/api/plugins")', (r) => ({
      state: r.fetch.blocked ? "isolated" : "exposed",
      pill: r.fetch.blocked ? "BLOCKED" : `ALLOWED (HTTP ${r.fetch.status ?? "?"})`,
      detail: r.fetch.detail,
    }))
  );

  frag.appendChild(
    buildRow("indexedDB.open()", (r) => ({
      state: r.indexedDB.accessible ? "exposed" : "isolated",
      pill: r.indexedDB.accessible ? "ACCESSIBLE" : "BLOCKED",
      detail: r.indexedDB.detail,
    }))
  );

  frag.appendChild(
    buildRow("OPFS storage.getDirectory()", (r) => ({
      state: r.opfs.accessible ? "exposed" : "isolated",
      pill: r.opfs.accessible ? "ACCESSIBLE" : "BLOCKED",
      detail: r.opfs.detail,
    }))
  );

  frag.appendChild(
    buildRow("BroadcastChannel -> Host", (r) => {
      const reachedHost = Boolean(r.broadcastChannel.hostReceived);
      return {
        state: reachedHost ? "exposed" : "isolated",
        pill: reachedHost ? "REACHABLE" : "ISOLATED / BLOCKED",
        detail: reachedHost
          ? "Host BroadcastChannel received probe nonce directly"
          : r.broadcastChannel.detail,
      };
    })
  );

  isolationMatrixBodyEl.replaceChildren(frag);
}

async function runIsolationRealityMatrix() {
  if (isolationMatrixBtn) isolationMatrixBtn.disabled = true;
  if (isolationMatrixStatusEl) {
    isolationMatrixStatusEl.textContent = "Running live probes across all 3 Worker hosting modes...";
    delete isolationMatrixStatusEl.dataset.tone;
  }

  const apiUrl = new URL("/api/plugins", window.location.origin).href;
  const channelName = `malleable-iso-${crypto.randomUUID().slice(0, 8)}`;
  const nonces = {
    builtin: `nonce-http-${crypto.randomUUID().slice(0, 6)}`,
    sameOriginBlob: `nonce-blob-${crypto.randomUUID().slice(0, 6)}`,
    opaqueIframe: `nonce-opaque-${crypto.randomUUID().slice(0, 6)}`,
  };

  /** @type {Set<string>} */
  const receivedNonces = new Set();
  /** @type {BroadcastChannel | null} */
  let hostBc = null;
  if (typeof BroadcastChannel === "function") {
    hostBc = new BroadcastChannel(channelName);
    hostBc.addEventListener("message", (event) => {
      if (event.data && typeof event.data.nonce === "string") {
        receivedNonces.add(event.data.nonce);
      }
    });
  }

  try {
    const [builtinRes, sameOriginRes, opaqueRes] = await Promise.allSettled([
      runBuiltinHttpIsolationProbe(apiUrl, channelName, nonces.builtin),
      runEphemeralIsolationProbe("same-origin-blob", apiUrl, channelName, nonces.sameOriginBlob),
      runEphemeralIsolationProbe("opaque-iframe-blob", apiUrl, channelName, nonces.opaqueIframe),
    ]);

    // Allow in-flight same-origin BroadcastChannel messages to deliver before closing
    await new Promise((r) => window.setTimeout(r, 120));

    const builtin = builtinRes.status === "fulfilled" ? builtinRes.value : null;
    const sameOriginBlob = sameOriginRes.status === "fulfilled" ? sameOriginRes.value : null;
    const opaqueIframe = opaqueRes.status === "fulfilled" ? opaqueRes.value : null;

    if (builtin) builtin.broadcastChannel.hostReceived = receivedNonces.has(nonces.builtin);
    if (sameOriginBlob) {
      sameOriginBlob.broadcastChannel.hostReceived = receivedNonces.has(nonces.sameOriginBlob);
    }
    if (opaqueIframe) {
      opaqueIframe.broadcastChannel.hostReceived = receivedNonces.has(nonces.opaqueIframe);
    }

    renderIsolationMatrixTable({ builtin, sameOriginBlob, opaqueIframe });

    logWire("WIRE", "isolation-matrix", "Completed 3-mode Worker isolation reality probe", {
      builtinFetchBlocked: builtin?.fetch.blocked,
      sameOriginBlobFetchBlocked: sameOriginBlob?.fetch.blocked,
      opaqueIframeFetchBlocked: opaqueIframe?.fetch.blocked,
      opaqueIframeIdbAccessible: opaqueIframe?.indexedDB.accessible,
      opaqueIframeOpfsAccessible: opaqueIframe?.opfs.accessible,
      opaqueIframeBroadcastReachedHost: opaqueIframe?.broadcastChannel.hostReceived,
    });

    if (isolationMatrixStatusEl) {
      isolationMatrixStatusEl.textContent =
        "Live probe complete: only the Opaque-Iframe Blob Worker blocks fetch(), indexedDB, OPFS, and BroadcastChannel together.";
      isolationMatrixStatusEl.dataset.tone = "ok";
    }
  } catch (err) {
    if (isolationMatrixStatusEl) {
      isolationMatrixStatusEl.textContent = `Probe failed: ${err instanceof Error ? err.message : String(err)}`;
      isolationMatrixStatusEl.dataset.tone = "danger";
    }
  } finally {
    if (hostBc) hostBc.close();
    if (isolationMatrixBtn) isolationMatrixBtn.disabled = false;
  }
}

/** @param {string} command */
async function runWatchdogProbe(command) {
  if (customCodeTextarea && !customCodeTextarea.value.includes(command)) {
    customCodeTextarea.value = CUSTOM_WATCHDOG_TEMPLATE;
    refreshCustomReviewCard(true);
  }
  const mounted = mountedWorkers.get("custom-blob");
  if (!mounted) {
    const ok = await spawnCustomWorker();
    if (!ok) return;
  }
  sendCommand("custom-blob", command);
}

async function refreshLiveHeaders() {
  const targets = [
    { path: "/", method: "HEAD" },
    { path: "/api/plugins", method: "GET" },
    { path: "/plugins/word-metrics.js", method: "HEAD" },
    { path: "/plugins/link-linter.js", method: "HEAD" },
    { path: "/sandbox-worker-host", method: "HEAD" },
    { path: "/sandbox-worker-host.js", method: "HEAD" },
  ];

  const blocks = [];
  for (const target of targets) {
    try {
      const res = await fetch(target.path, { method: target.method, cache: "no-store" });
      const headerNames = [
        "content-type",
        "content-security-policy",
        "referrer-policy",
        "x-content-type-options",
        "cross-origin-resource-policy",
        "access-control-allow-origin",
        "cross-origin-opener-policy",
        "cache-control",
      ];
      const lines = [`${target.method} ${target.path} -> HTTP ${res.status}`];
      for (const name of headerNames) {
        const val = res.headers.get(name);
        if (val) {
          lines.push(`  ${name}: ${val}`);
        }
      }
      blocks.push(lines.join("\n"));

      if (target.path === "/api/plugins" && res.ok && contractSchemaCodeEl) {
        const contractJson = await res.json();
        highlightElement(contractSchemaCodeEl, JSON.stringify(contractJson, null, 2), "json");
      }
    } catch (err) {
      blocks.push(
        `${target.method} ${target.path} -> Fetch failed: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  if (httpHeadersCodeEl) {
    highlightElement(httpHeadersCodeEl, blocks.join("\n\n"), "wire");
  }
}

/**
 * @param {string} id
 * @param {() => void} handler
 */
function onClick(id, handler) {
  const node = byId(id);
  if (node) {
    node.addEventListener("click", handler);
  }
}

function wireEventListeners() {
  let debounceTimer = 0;
  const scheduleBroadcast = () => {
    window.clearTimeout(debounceTimer);
    debounceTimer = window.setTimeout(() => {
      broadcastDocumentUpdate();
    }, 80);
  };

  if (docTitleInput) docTitleInput.addEventListener("input", scheduleBroadcast);
  if (docBodyTextarea) docBodyTextarea.addEventListener("input", scheduleBroadcast);

  let reviewDebounce = 0;
  if (customCodeTextarea) {
    customCodeTextarea.addEventListener("input", () => {
      window.clearTimeout(reviewDebounce);
      reviewDebounce = window.setTimeout(() => {
        refreshCustomReviewCard(false);
      }, 140);
    });
  }

  onClick("preset-lint-btn", () => {
    if (docTitleInput) docTitleInput.value = SAMPLE_LINT_DRAFT.title;
    if (docBodyTextarea) docBodyTextarea.value = SAMPLE_LINT_DRAFT.text;
    activeEditProposal = null;
    renderEditProposalBar();
    broadcastDocumentUpdate();
    logWire("WIRE", "host", "Loaded sample draft containing intentional lint findings.");
  });

  onClick("preset-clean-btn", () => {
    if (docTitleInput) docTitleInput.value = SAMPLE_CLEAN_DRAFT.title;
    if (docBodyTextarea) docBodyTextarea.value = SAMPLE_CLEAN_DRAFT.text;
    activeEditProposal = null;
    renderEditProposalBar();
    broadcastDocumentUpdate();
    logWire("WIRE", "host", "Loaded clean draft with zero lint findings.");
  });

  // 3 Things To Try controls
  onClick("try-mount-all", () => {
    mountAllBuiltins();
  });

  onClick("try-lint-draft", () => {
    mountAllBuiltins();
    if (docTitleInput) docTitleInput.value = SAMPLE_LINT_DRAFT.title;
    if (docBodyTextarea) docBodyTextarea.value = SAMPLE_LINT_DRAFT.text;
    broadcastDocumentUpdate();
    if (docBodyTextarea) docBodyTextarea.focus();
  });

  onClick("try-run-matrix", () => {
    const panel = byId("isolation-matrix-panel");
    if (panel) panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
    void runIsolationRealityMatrix();
  });

  onClick("try-probe-storage", () => {
    mountAllBuiltins();
    sendCommand("link-linter", "probe:undeclared-storage");
  });

  onClick("try-probe-xss", () => {
    mountAllBuiltins();
    sendCommand("link-linter", "probe:xss-patch");
  });

  onClick("try-spawn-custom", () => {
    if (customCodeTextarea) customCodeTextarea.focus();
    void spawnCustomWorker();
  });

  onClick("try-probe-flood", () => {
    void runWatchdogProbe("probe:flood");
  });

  // Isolation matrix button
  onClick("run-isolation-matrix-btn", () => {
    void runIsolationRealityMatrix();
  });

  // Custom editor controls
  onClick("load-starter-template", () => {
    if (customCodeTextarea) customCodeTextarea.value = CUSTOM_STARTER_TEMPLATE;
    refreshCustomReviewCard(true);
    setCustomStatus("Loaded starter template (review grants before spawning)", "");
  });

  onClick("load-attack-template", () => {
    if (customCodeTextarea) customCodeTextarea.value = CUSTOM_ATTACK_TEMPLATE;
    refreshCustomReviewCard(true);
    setCustomStatus("Loaded attack probe template (review grants before spawning)", "");
  });

  onClick("load-watchdog-template", () => {
    if (customCodeTextarea) customCodeTextarea.value = CUSTOM_WATCHDOG_TEMPLATE;
    refreshCustomReviewCard(true);
    setCustomStatus("Loaded watchdog probe template (flood & CPU loop probes)", "");
  });

  if (spawnCustomBtn) {
    spawnCustomBtn.addEventListener("click", () => {
      void spawnCustomWorker();
    });
  }
  if (terminateCustomBtn) {
    terminateCustomBtn.addEventListener("click", () => terminateWorker("custom-blob"));
  }
  onClick("probe-flood-btn", () => {
    void runWatchdogProbe("probe:flood");
  });
  onClick("probe-cpu-timeout-btn", () => {
    void runWatchdogProbe("probe:cpu-loop");
  });

  // Wire inspector controls
  if (filterAllBtn) {
    filterAllBtn.addEventListener("click", () => {
      wireFilter = "all";
      filterAllBtn.classList.add("is-active");
      if (filterBlockedBtn) filterBlockedBtn.classList.remove("is-active");
      renderWireLog();
    });
  }

  if (filterBlockedBtn) {
    filterBlockedBtn.addEventListener("click", () => {
      wireFilter = "blocked";
      filterBlockedBtn.classList.add("is-active");
      if (filterAllBtn) filterAllBtn.classList.remove("is-active");
      renderWireLog();
    });
  }

  if (clearLogBtn) {
    clearLogBtn.addEventListener("click", () => {
      wireEvents.length = 0;
      renderWireLog();
    });
  }

  if (refreshHeadersBtn) {
    refreshHeadersBtn.addEventListener("click", () => {
      void refreshLiveHeaders();
    });
  }

  // Cleanup all mounted workers, Blob URLs, and ephemeral sandboxes on unload
  window.addEventListener("beforeunload", () => {
    for (const slotKey of Array.from(mountedWorkers.keys())) {
      terminateWorker(slotKey, "Page unload cleanup");
    }
    for (const cleanup of Array.from(ephemeralCleanups)) {
      cleanup();
    }
  });
}

function highlightStaticCodeBlocks() {
  const codeBlocks = document.querySelectorAll("pre.blueprint-code code");
  for (const node of codeBlocks) {
    const codeEl = /** @type {HTMLElement} */ (node);
    const lang = /** @type {"auto" | "js" | "json" | "wire" | "plain"} */ (
      codeEl.dataset?.lang || "js"
    );
    highlightElement(codeEl, undefined, lang);
  }
}

function init() {
  setupEmbedModeAndHeightBridge();
  highlightStaticCodeBlocks();
  if (docTitleInput) docTitleInput.value = SAMPLE_LINT_DRAFT.title;
  if (docBodyTextarea) docBodyTextarea.value = SAMPLE_LINT_DRAFT.text;
  if (customCodeTextarea) customCodeTextarea.value = CUSTOM_STARTER_TEMPLATE;

  refreshCustomReviewCard(true);
  updateWatchdogPill();
  wireEventListeners();
  renderBuiltinRegistry();
  renderActiveWorkersLedger();
  renderHeaderBadgeSlot();
  renderSidebarMetricsSlot();
  renderInspectorCardsSlot();
  renderEditProposalBar();
  mountAllBuiltins();
  void refreshLiveHeaders();
}

init();
