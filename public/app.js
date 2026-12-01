import {
  BUILTIN_PLUGINS,
  authorizePluginCall,
  validatePluginManifest,
  validateSlotPatch,
} from "/lib/slot-contract.js";
import { highlightElement } from "/lib/syntax-highlight.js";

const SAMPLE_LINT_DRAFT = {
  title: "Isolating Browser Extensions with Capability-Gated Workers",
  text: [
    "# Capability Boundaries for Browser Extensions",
    "",
    "Running extensions on the host thread allows arbitrary reads from localStorage and writes to innerHTML.",
    "Moving plugin logic into Dedicated Workers isolates execution away from window and document.",
    "",
    "### Why Typed Patches Matter",
    "",
    "Plugins emit structured JSON patches instead of HTML strings. See the older draft feed at http://example.com/feed.xml or read the spec at https://developer.mozilla.org/en-US/docs/Web/API/Web_Workers_API directly.",
    "",
    "You can also review the [click here](https://aifoc.us/extensible-web-apps/) essay for context.",
    "",
    "TODO: Verify Blob Worker connect-src inheritance matrix before publishing.",
  ].join("\n"),
};

const SAMPLE_CLEAN_DRAFT = {
  title: "Capability-Gated Slots in Dedicated Workers",
  text: [
    "# Capability-Gated Slots in Dedicated Workers",
    "",
    "## Host Trust Boundary",
    "",
    "The host shell owns all DOM nodes and declares explicit slots in a shared contract. Plugins run in Dedicated Workers with zero access to document, window, or localStorage.",
    "",
    "## Typed Patch Validation",
    "",
    "Every worker message passes through [Web Workers API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Workers_API) structured cloning and strict schema validation before rendering plain text nodes.",
  ].join("\n"),
};

const CUSTOM_STARTER_TEMPLATE = `// Custom Live Plugin (executed inside a Blob Dedicated Worker)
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
      label: "Custom Blob",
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
        { label: "DOM Access in Worker", value: typeof document, detail: "Verified inside Blob Worker" },
      ],
    },
  });
}

self.addEventListener("message", (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;
  if (msg.type === "host:init" || msg.type === "doc:updated") {
    scanOutline(msg.doc);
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

const CUSTOM_ATTACK_TEMPLATE = `// Attack Probe Plugin: exercises capability gate & HTML sink rejection
const MANIFEST = {
  id: "custom-probe",
  name: "Untrusted Probe Extension",
  version: "1.0.0",
  capabilities: ["slot:inspector-cards", "read:doc"],
  slots: ["inspector-cards"],
};

self.addEventListener("message", (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;
  if (msg.type === "host:init") {
    // 1. Valid typed patch (allowed)
    self.postMessage({
      type: "plugin:patch",
      slotId: "inspector-cards",
      patch: {
        type: "note-cards",
        title: "Custom Probe Baseline",
        cards: [
          {
            severity: "info",
            heading: "Baseline card accepted",
            body: "Plain structured text passes validateSlotPatch(); probes below will be denied.",
            meta: "custom-probe",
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

/** @type {Map<string, any>} */
const mountedWorkers = new Map();

/** @type {Record<string, Map<string, any>>} */
const slotState = {
  "header-badge": new Map(),
  "sidebar-metrics": new Map(),
  "inspector-cards": new Map(),
};

/** @type {Array<{ id: number, time: string, verdict: "ALLOW" | "DENY" | "WIRE" | "CSP", pluginId: string, summary: string, payload?: unknown }>} */
const wireEvents = [];
let nextEventId = 1;
let wireFilter = "all";
let allowedCount = 0;
let blockedCount = 0;

// DOM refs
const docTitleInput = /** @type {HTMLInputElement} */ (document.getElementById("doc-title"));
const docBodyTextarea = /** @type {HTMLTextAreaElement} */ (document.getElementById("doc-body"));
const slotHeaderBadgeEl = document.getElementById("slot-header-badge");
const slotSidebarMetricsEl = document.getElementById("slot-sidebar-metrics");
const slotInspectorCardsEl = document.getElementById("slot-inspector-cards");
const builtinPluginListEl = document.getElementById("builtin-plugin-list");
const activeWorkersListEl = document.getElementById("active-workers-list");
const activeWorkerCountEl = document.getElementById("active-worker-count");
const customCodeTextarea = /** @type {HTMLTextAreaElement} */ (document.getElementById("custom-plugin-code"));
const customStatusEl = document.getElementById("custom-plugin-status");
const spawnCustomBtn = /** @type {HTMLButtonElement} */ (document.getElementById("spawn-custom-btn"));
const terminateCustomBtn = /** @type {HTMLButtonElement} */ (document.getElementById("terminate-custom-btn"));
const wireLogCodeEl = document.getElementById("wire-log-code");
const countAllowedEl = document.getElementById("count-allowed");
const countBlockedEl = document.getElementById("count-blocked");
const filterAllBtn = document.getElementById("filter-all-btn");
const filterBlockedBtn = document.getElementById("filter-blocked-btn");
const clearLogBtn = document.getElementById("clear-log-btn");
const httpHeadersCodeEl = document.getElementById("http-headers-code");
const contractSchemaCodeEl = document.getElementById("contract-schema-code");
const refreshHeadersBtn = document.getElementById("refresh-headers-btn");

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function nowTime() {
  const d = new Date();
  return d.toISOString().slice(11, 23);
}

function currentDocSnapshot() {
  return {
    title: docTitleInput.value,
    text: docBodyTextarea.value,
    updatedAt: new Date().toISOString(),
  };
}

function updateCounters() {
  countAllowedEl.textContent = String(allowedCount);
  countBlockedEl.textContent = String(blockedCount);
}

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
  const filtered =
    wireFilter === "blocked"
      ? wireEvents.filter((evt) => evt.verdict === "DENY" || evt.verdict === "CSP")
      : wireEvents;

  if (filtered.length === 0) {
    const emptyMsg =
      wireFilter === "blocked"
        ? "No blocked events recorded yet. Trigger a host:storage or <script> probe to inspect denials."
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
  const entries = Array.from(slotState["header-badge"].entries());
  if (entries.length === 0) {
    slotHeaderBadgeEl.replaceChildren(
      el("span", "slot-empty", "No header-badge patch mounted")
    );
    return;
  }

  const fragment = document.createDocumentFragment();
  for (const [pluginId, patch] of entries) {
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
  const entries = Array.from(slotState["sidebar-metrics"].entries());
  if (entries.length === 0) {
    slotSidebarMetricsEl.replaceChildren(
      el("p", "slot-empty", "Mount word-metrics.js or a custom plugin to populate this slot.")
    );
    return;
  }

  const fragment = document.createDocumentFragment();
  for (const [pluginId, patch] of entries) {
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

function renderInspectorCardsSlot() {
  const entries = Array.from(slotState["inspector-cards"].entries());
  if (entries.length === 0) {
    slotInspectorCardsEl.replaceChildren(
      el("p", "slot-empty", "Mount link-linter.js or a custom plugin to populate this slot.")
    );
    return;
  }

  const fragment = document.createDocumentFragment();
  for (const [pluginId, patch] of entries) {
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
      if (card.meta) {
        cardEl.appendChild(el("span", "note-card-meta", card.meta));
      }
      list.appendChild(cardEl);
    }
    block.appendChild(list);
    fragment.appendChild(block);
  }
  slotInspectorCardsEl.replaceChildren(fragment);
}

function renderSlot(slotId) {
  if (slotId === "header-badge") renderHeaderBadgeSlot();
  else if (slotId === "sidebar-metrics") renderSidebarMetricsSlot();
  else if (slotId === "inspector-cards") renderInspectorCardsSlot();
}

function clearPluginFromAllSlots(pluginId) {
  for (const slotId of Object.keys(slotState)) {
    if (slotState[slotId].delete(pluginId)) {
      renderSlot(slotId);
    }
  }
}

function renderActiveWorkersLedger() {
  const entries = Array.from(mountedWorkers.values());
  activeWorkerCountEl.textContent = `${entries.length} active`;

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
          `document=${entry.isolation.documentType} · window=${entry.isolation.windowType} · localStorage=${entry.isolation.localStorageType}`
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
      card.appendChild(caps);
    }

    fragment.appendChild(card);
  }
  activeWorkersListEl.replaceChildren(fragment);
}

function renderBuiltinRegistry() {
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

function setCustomStatus(text, tone) {
  customStatusEl.textContent = text;
  if (tone) customStatusEl.dataset.tone = tone;
  else delete customStatusEl.dataset.tone;
}

function terminateWorker(slotKey, reason = "Terminated by host shell") {
  const entry = mountedWorkers.get(slotKey);
  if (!entry) return;
  entry.worker.terminate();
  if (entry.blobUrl) {
    URL.revokeObjectURL(entry.blobUrl);
  }
  mountedWorkers.delete(slotKey);
  clearPluginFromAllSlots(entry.manifest?.id || slotKey);
  logWire("WIRE", entry.manifest?.id || slotKey, reason);
  if (slotKey === "custom-blob") {
    terminateCustomBtn.disabled = true;
    setCustomStatus("Terminated", "");
  }
  renderBuiltinRegistry();
  renderActiveWorkersLedger();
}

function handleWorkerMessage(slotKey, rawMsg) {
  const entry = mountedWorkers.get(slotKey);
  if (!entry) return;

  if (!rawMsg || typeof rawMsg !== "object") {
    entry.callsBlocked += 1;
    logWire("DENY", slotKey, "Rejected non-object message frame from worker.", rawMsg);
    renderActiveWorkersLedger();
    return;
  }

  if (rawMsg.type === "plugin:ready") {
    const check = validatePluginManifest(rawMsg.manifest);
    if (!check.allowed || !check.normalizedManifest) {
      entry.callsBlocked += 1;
      logWire("DENY", slotKey, `Manifest rejected on plugin:ready: ${check.reason}`, rawMsg.manifest);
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

    entry.manifest = check.normalizedManifest;
    entry.isolation = rawMsg.isolation || null;
    entry.ready = true;
    logWire(
      "ALLOW",
      entry.manifest.id,
      `plugin:ready validated (${entry.manifest.capabilities.join(", ")})`,
      rawMsg.isolation
    );

    if (slotKey === "custom-blob") {
      setCustomStatus(
        `Running ${entry.manifest.id} (${entry.manifest.capabilities.join(", ")})`,
        "ok"
      );
      terminateCustomBtn.disabled = false;
    }

    const readAuth = authorizePluginCall({
      manifest: entry.manifest,
      capability: "read:doc",
    });

    if (readAuth.allowed) {
      const doc = currentDocSnapshot();
      entry.worker.postMessage({
        type: "host:init",
        pluginId: entry.manifest.id,
        capabilities: [...entry.manifest.capabilities],
        doc,
      });
      logWire("WIRE", entry.manifest.id, "HOST -> WORKER host:init (read:doc granted)", {
        title: doc.title,
        chars: doc.text.length,
      });
    } else {
      entry.worker.postMessage({
        type: "host:init",
        pluginId: entry.manifest.id,
        capabilities: [...entry.manifest.capabilities],
        doc: null,
      });
      logWire("DENY", entry.manifest.id, `Skipped host doc snapshot: ${readAuth.reason}`);
    }

    renderBuiltinRegistry();
    renderActiveWorkersLedger();

    if (entry.pendingCommands.length > 0) {
      const queued = entry.pendingCommands.splice(0);
      for (const cmd of queued) {
        sendCommand(slotKey, cmd);
      }
    }
    return;
  }

  if (!entry.manifest) {
    entry.callsBlocked += 1;
    logWire("DENY", slotKey, "Rejected message before valid plugin:ready manifest handshake.", rawMsg);
    renderActiveWorkersLedger();
    return;
  }

  const pluginId = entry.manifest.id;

  if (rawMsg.type === "plugin:call") {
    const auth = authorizePluginCall({
      manifest: entry.manifest,
      capability: rawMsg.capability,
    });

    if (!auth.allowed) {
      entry.callsBlocked += 1;
      logWire("DENY", pluginId, auth.reason, {
        capability: rawMsg.capability,
        payload: rawMsg.payload,
      });
    } else {
      logWire("ALLOW", pluginId, auth.reason, rawMsg.payload);
    }

    entry.worker.postMessage({
      type: "host:call-result",
      requestId: rawMsg.requestId ?? null,
      capability: rawMsg.capability,
      allowed: auth.allowed,
      reason: auth.reason,
    });
    renderActiveWorkersLedger();
    return;
  }

  if (rawMsg.type === "plugin:patch") {
    const validation = validateSlotPatch({
      slotId: rawMsg.slotId,
      patch: rawMsg.patch,
      manifest: entry.manifest,
    });

    if (!validation.allowed || !validation.sanitizedPatch) {
      entry.callsBlocked += 1;
      logWire("DENY", pluginId, `Slot patch blocked: ${validation.reason}`, {
        slotId: rawMsg.slotId,
        patch: rawMsg.patch,
      });
      renderActiveWorkersLedger();
      return;
    }

    entry.patchesAccepted += 1;
    slotState[rawMsg.slotId].set(pluginId, validation.sanitizedPatch);
    renderSlot(rawMsg.slotId);
    logWire("ALLOW", pluginId, validation.reason, {
      slotId: rawMsg.slotId,
      patchType: validation.sanitizedPatch.type,
    });
    renderActiveWorkersLedger();
    return;
  }

  if (rawMsg.type === "plugin:telemetry") {
    logWire(
      rawMsg.blocked ? "CSP" : "WIRE",
      pluginId,
      `Worker telemetry: ${rawMsg.event}${rawMsg.blocked ? " (blocked by Worker CSP)" : ""}`,
      rawMsg
    );
    return;
  }

  logWire("DENY", pluginId, `Unknown message type "${String(rawMsg.type)}" ignored.`, rawMsg);
}

function mountWorkerInstance({ slotKey, expectedId, workerUrl, kind, displaySource, blobUrl = null }) {
  if (mountedWorkers.has(slotKey)) {
    terminateWorker(slotKey, "Replacing existing worker instance");
  }

  const worker = new Worker(workerUrl, { type: "module" });
  const entry = {
    slotKey,
    expectedId,
    kind,
    displaySource,
    blobUrl,
    worker,
    manifest: null,
    isolation: null,
    ready: false,
    patchesAccepted: 0,
    callsBlocked: 0,
    pendingCommands: [],
  };

  mountedWorkers.set(slotKey, entry);

  worker.addEventListener("message", (event) => {
    handleWorkerMessage(slotKey, event.data);
  });

  worker.addEventListener("error", (event) => {
    const msg = event.message || "Worker script execution error";
    logWire("DENY", expectedId || slotKey, `Worker runtime error: ${msg}`);
    if (slotKey === "custom-blob") {
      setCustomStatus(`Worker error: ${msg}`, "danger");
    }
  });

  worker.addEventListener("messageerror", () => {
    logWire("DENY", expectedId || slotKey, "Worker message deserialization failed.");
  });

  logWire("WIRE", expectedId || slotKey, `Spawned ${kind} from ${displaySource}`);
  renderBuiltinRegistry();
  renderActiveWorkersLedger();
}

function mountBuiltinPlugin(plugin) {
  mountWorkerInstance({
    slotKey: plugin.id,
    expectedId: plugin.id,
    workerUrl: plugin.entry,
    kind: "dedicated-worker",
    displaySource: plugin.entry,
  });
}

function mountAllBuiltins() {
  for (const plugin of BUILTIN_PLUGINS) {
    if (!mountedWorkers.has(plugin.id)) {
      mountBuiltinPlugin(plugin);
    }
  }
}

function sendCommand(slotKey, command) {
  const entry = mountedWorkers.get(slotKey);
  if (!entry) {
    logWire("DENY", slotKey, `Cannot send command "${command}": worker is not mounted.`);
    return;
  }
  if (!entry.ready) {
    entry.pendingCommands.push(command);
    logWire("WIRE", entry.expectedId || slotKey, `Queued host:command (${command}) until plugin:ready`);
    return;
  }
  const requestId = `cmd-${crypto.randomUUID().slice(0, 8)}`;
  entry.worker.postMessage({ type: "host:command", command, requestId });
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
      entry.worker.postMessage({ type: "doc:updated", doc });
    }
  }
}

function spawnCustomBlobWorker() {
  const source = customCodeTextarea.value;
  if (!source.trim()) {
    setCustomStatus("Plugin source cannot be empty.", "danger");
    return;
  }

  const blob = new Blob([source], { type: "text/javascript" });
  const blobUrl = URL.createObjectURL(blob);
  setCustomStatus("Spawning Blob Worker...", "");

  mountWorkerInstance({
    slotKey: "custom-blob",
    expectedId: null,
    workerUrl: blobUrl,
    kind: "blob-worker",
    displaySource: `blob:${location.origin}/...`,
    blobUrl,
  });
}

async function refreshLiveHeaders() {
  const targets = [
    { path: "/", method: "HEAD" },
    { path: "/api/plugins", method: "GET" },
    { path: "/plugins/word-metrics.js", method: "HEAD" },
    { path: "/plugins/link-linter.js", method: "HEAD" },
  ];

  const blocks = [];
  for (const target of targets) {
    try {
      const res = await fetch(target.path, { method: target.method, cache: "no-store" });
      const headerNames = [
        "content-type",
        "content-security-policy",
        "x-content-type-options",
        "cross-origin-resource-policy",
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

      if (target.path === "/api/plugins" && res.ok) {
        const contractJson = await res.json();
        highlightElement(contractSchemaCodeEl, JSON.stringify(contractJson, null, 2), "json");
      }
    } catch (err) {
      blocks.push(
        `${target.method} ${target.path} -> Fetch failed: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  highlightElement(httpHeadersCodeEl, blocks.join("\n\n"), "wire");
}

function wireEventsListeners() {
  let debounceTimer = 0;
  const scheduleBroadcast = () => {
    window.clearTimeout(debounceTimer);
    debounceTimer = window.setTimeout(() => {
      broadcastDocumentUpdate();
    }, 80);
  };

  docTitleInput.addEventListener("input", scheduleBroadcast);
  docBodyTextarea.addEventListener("input", scheduleBroadcast);

  document.getElementById("preset-lint-btn").addEventListener("click", () => {
    docTitleInput.value = SAMPLE_LINT_DRAFT.title;
    docBodyTextarea.value = SAMPLE_LINT_DRAFT.text;
    broadcastDocumentUpdate();
    logWire("WIRE", "host", "Loaded sample draft containing intentional lint findings.");
  });

  document.getElementById("preset-clean-btn").addEventListener("click", () => {
    docTitleInput.value = SAMPLE_CLEAN_DRAFT.title;
    docBodyTextarea.value = SAMPLE_CLEAN_DRAFT.text;
    broadcastDocumentUpdate();
    logWire("WIRE", "host", "Loaded clean draft with zero lint findings.");
  });

  // 3 Things To Try controls
  document.getElementById("try-mount-all").addEventListener("click", () => {
    mountAllBuiltins();
  });

  document.getElementById("try-lint-draft").addEventListener("click", () => {
    mountAllBuiltins();
    docTitleInput.value = SAMPLE_LINT_DRAFT.title;
    docBodyTextarea.value = SAMPLE_LINT_DRAFT.text;
    broadcastDocumentUpdate();
    docBodyTextarea.focus();
  });

  document.getElementById("try-probe-storage").addEventListener("click", () => {
    mountAllBuiltins();
    sendCommand("link-linter", "probe:undeclared-storage");
  });

  document.getElementById("try-probe-xss").addEventListener("click", () => {
    mountAllBuiltins();
    sendCommand("link-linter", "probe:xss-patch");
  });

  document.getElementById("try-spawn-custom").addEventListener("click", () => {
    customCodeTextarea.focus();
    spawnCustomBlobWorker();
  });

  // Custom editor controls
  document.getElementById("load-starter-template").addEventListener("click", () => {
    customCodeTextarea.value = CUSTOM_STARTER_TEMPLATE;
    setCustomStatus("Loaded starter template (not spawned yet)", "");
  });

  document.getElementById("load-attack-template").addEventListener("click", () => {
    customCodeTextarea.value = CUSTOM_ATTACK_TEMPLATE;
    setCustomStatus("Loaded attack probe template (ready to spawn)", "");
  });

  spawnCustomBtn.addEventListener("click", spawnCustomBlobWorker);
  terminateCustomBtn.addEventListener("click", () => terminateWorker("custom-blob"));

  // Wire inspector controls
  filterAllBtn.addEventListener("click", () => {
    wireFilter = "all";
    filterAllBtn.classList.add("is-active");
    filterBlockedBtn.classList.remove("is-active");
    renderWireLog();
  });

  filterBlockedBtn.addEventListener("click", () => {
    wireFilter = "blocked";
    filterBlockedBtn.classList.add("is-active");
    filterAllBtn.classList.remove("is-active");
    renderWireLog();
  });

  clearLogBtn.addEventListener("click", () => {
    wireEvents.length = 0;
    renderWireLog();
  });

  refreshHeadersBtn.addEventListener("click", () => {
    void refreshLiveHeaders();
  });
}

function highlightStaticCodeBlocks() {
  for (const codeEl of document.querySelectorAll("pre.blueprint-code code")) {
    highlightElement(codeEl, undefined, codeEl.dataset?.lang || "js");
  }
}

function init() {
  highlightStaticCodeBlocks();
  docTitleInput.value = SAMPLE_LINT_DRAFT.title;
  docBodyTextarea.value = SAMPLE_LINT_DRAFT.text;
  customCodeTextarea.value = CUSTOM_STARTER_TEMPLATE;

  wireEventsListeners();
  renderBuiltinRegistry();
  renderActiveWorkersLedger();
  renderHeaderBadgeSlot();
  renderSidebarMetricsSlot();
  renderInspectorCardsSlot();
  mountAllBuiltins();
  void refreshLiveHeaders();
}

init();
