const ISOLATION_PROBE_HELPER_SOURCE = `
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

async function runIsolationMatrixProbe(msg, mode) {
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
  const broadcastResult = probeBroadcastChannel(msg.channelName, msg.nonce, mode);

  self.postMessage({
    type: "plugin:telemetry",
    event: "isolation-matrix-result",
    requestId: msg.requestId || null,
    mode,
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
}
`;

export const WORD_METRICS_WORKER_SOURCE = `// Isolated Dedicated Worker Plugin: /plugins/word-metrics.js
// Executed with CSP: default-src 'none'; script-src 'self'; connect-src 'none';

export const MANIFEST = {
  id: "word-metrics",
  name: "Word & Readability Metrics",
  version: "1.0.0",
  capabilities: ["slot:header-badge", "slot:sidebar-metrics", "read:doc"],
  slots: ["header-badge", "sidebar-metrics"],
};

function getIsolationReport() {
  return {
    documentType: typeof document,
    windowType: typeof window,
    localStorageType: typeof localStorage,
    origin: self.location ? self.location.origin : "null",
  };
}
${ISOLATION_PROBE_HELPER_SOURCE}
function analyzeDocument(doc) {
  const title = typeof doc?.title === "string" ? doc.title : "";
  const text = typeof doc?.text === "string" ? doc.text : "";
  const trimmed = text.trim();
  const words = trimmed ? trimmed.split(/\\s+/).filter(Boolean).length : 0;
  const chars = text.length;
  const nonSpaceChars = text.replace(/\\s+/g, "").length;
  const lines = text.length === 0 ? 0 : text.split(/\\r?\\n/).length;
  const paragraphs = trimmed
    ? trimmed.split(/\\n\\s*\\n/).filter((block) => block.trim().length > 0).length
    : 0;
  const sentences = trimmed
    ? trimmed.split(/[.!?]+(?:\\s|$)/).filter((s) => s.trim().length > 0).length
    : 0;

  const readingSeconds = Math.round((words / 220) * 60);
  const readLabel =
    words === 0
      ? "0 sec read"
      : readingSeconds < 60
        ? Math.max(1, readingSeconds) + " sec read"
        : Math.ceil(words / 220) + " min read";

  const avgSentence = sentences > 0 ? (words / sentences).toFixed(1) : "0.0";

  const safeTitle = title.replace(/[<>]/g, "").trim().slice(0, 36);

  self.postMessage({
    type: "plugin:patch",
    slotId: "header-badge",
    patch: {
      type: "badge",
      label: "Word Metrics",
      value: words + " words · " + readLabel,
      tone: words >= 40 ? "ok" : "info",
    },
  });

  self.postMessage({
    type: "plugin:patch",
    slotId: "sidebar-metrics",
    patch: {
      type: "stat-list",
      title: "Document Telemetry",
      items: [
        {
          label: "Words",
          value: String(words),
          detail: safeTitle ? "Draft: " + safeTitle : "Whitespace-delimited tokens",
        },
        {
          label: "Characters",
          value: String(chars),
          detail: nonSpaceChars + " non-whitespace",
        },
        {
          label: "Paragraphs",
          value: String(paragraphs),
          detail: lines + " lines total",
        },
        {
          label: "Reading Time",
          value: readLabel,
          detail: "220 wpm technical prose baseline",
        },
        {
          label: "Sentence Length",
          value: avgSentence + " words",
          detail: sentences + " sentences detected",
        },
      ],
    },
  });
}

self.addEventListener("message", async (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;

  if (msg.type === "host:init" || msg.type === "doc:updated") {
    analyzeDocument(msg.doc);
    return;
  }

  if (msg.type === "host:command") {
    if (msg.command === "probe:isolation") {
      self.postMessage({
        type: "plugin:telemetry",
        event: "isolation-check",
        isolation: getIsolationReport(),
      });
      return;
    }

    if (msg.command === "probe:isolation-matrix") {
      await runIsolationMatrixProbe(msg, "builtin-http");
      return;
    }

    if (msg.command === "probe:network-fetch") {
      try {
        const res = await fetch("/api/plugins");
        self.postMessage({
          type: "plugin:telemetry",
          event: "csp-fetch-probe",
          blocked: false,
          status: res.status,
        });
      } catch (err) {
        self.postMessage({
          type: "plugin:telemetry",
          event: "csp-fetch-probe",
          blocked: true,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }
});

self.postMessage({
  type: "plugin:ready",
  manifest: MANIFEST,
  isolation: getIsolationReport(),
});
`;

export const LINK_LINTER_WORKER_SOURCE = `// Isolated Dedicated Worker Plugin: /plugins/link-linter.js
// Executed with CSP: default-src 'none'; script-src 'self'; connect-src 'none';

export const MANIFEST = {
  id: "link-linter",
  name: "Markdown Link & Hygiene Linter",
  version: "1.0.0",
  capabilities: ["slot:inspector-cards", "read:doc", "emit:lint"],
  slots: ["inspector-cards"],
};

function getIsolationReport() {
  return {
    documentType: typeof document,
    windowType: typeof window,
    localStorageType: typeof localStorage,
    origin: self.location ? self.location.origin : "null",
  };
}
${ISOLATION_PROBE_HELPER_SOURCE}
function sanitizeExcerpt(value) {
  return String(value).replace(/[<>]/g, "").slice(0, 80);
}

const RAW_HTML_LINE_PATTERN =
  /(?<![A-Za-z0-9_$])<(?:script|iframe|img|svg|div|span|a|p|b|i|form|input|style|object|embed|table|body|head|html)(?:\\s[^>]*)?\\/?\\s*>|<\\/[a-zA-Z][a-zA-Z0-9:-]*>/i;

function lintDocument(doc) {
  const text = typeof doc?.text === "string" ? doc.text : "";
  const lines = text.split(/\\r?\\n/);
  const cards = [];
  let prevHeadingLevel = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    const line = lines[i];

    // 1. Insecure http:// URLs (excluding local loopback)
    const httpMatches = line.match(/http:\\/\\/[^\\s)]+/g);
    if (httpMatches) {
      for (const rawUrl of httpMatches) {
        if (!/^http:\\/\\/(?:localhost|127\\.0\\.0\\.1)(?::\\d+)?/i.test(rawUrl)) {
          cards.push({
            severity: "warn",
            heading: "Line " + lineNum + ": Insecure HTTP URL",
            body: "Replace plain http:// transport with https:// for " + sanitizeExcerpt(rawUrl),
            meta: "rule:transport-https",
            action: {
              id: "fix:https",
              label: "Propose https:// upgrade",
              payload: rawUrl.slice(0, 120),
            },
          });
        }
      }
    }

    // 2. Bare https:// URLs outside Markdown [label](url)
    const strippedMarkdownLinks = line.replace(/\\[[^\\]]*\\]\\([^)]+\\)/g, "");
    const bareHttps = strippedMarkdownLinks.match(/https?:\\/\\/[^\\s)]+/g);
    if (bareHttps) {
      for (const url of bareHttps) {
        cards.push({
          severity: "info",
          heading: "Line " + lineNum + ": Bare URL without link text",
          body: "Wrap " + sanitizeExcerpt(url) + " in [descriptive text](url) for readability.",
          meta: "rule:markdown-link-label",
        });
      }
    }

    // 3. Generic Markdown anchor text
    const mdLinkRegex = /\\[([^\\]]+)\\]\\(([^)]+)\\)/g;
    let mdMatch;
    while ((mdMatch = mdLinkRegex.exec(line)) !== null) {
      const anchorText = mdMatch[1].trim().toLowerCase();
      if (["here", "click here", "link", "read more", "this"].includes(anchorText)) {
        const fullLink = "[" + mdMatch[1] + "](" + mdMatch[2] + ")";
        cards.push({
          severity: "warn",
          heading: "Line " + lineNum + ": Non-descriptive link label",
          body: 'Anchor text "' + sanitizeExcerpt(mdMatch[1]) + '" lacks destination context.',
          meta: "rule:a11y-link-name",
          action: {
            id: "fix:anchor",
            label: "Propose descriptive link text",
            payload: fullLink.slice(0, 140),
          },
        });
      }
    }

    // 4. Skipped Markdown heading hierarchy
    const headingMatch = line.match(/^(#{1,6})\\s+(.+)/);
    if (headingMatch) {
      const level = headingMatch[1].length;
      if (prevHeadingLevel > 0 && level > prevHeadingLevel + 1) {
        cards.push({
          severity: "warn",
          heading: "Line " + lineNum + ": Skipped heading level",
          body: "Jumped from h" + prevHeadingLevel + " to h" + level + " (" + sanitizeExcerpt(headingMatch[2]) + ").",
          meta: "rule:heading-order",
        });
      }
      prevHeadingLevel = level;
    }

    // 5. Unresolved TODO / FIXME markers
    if (/\\b(?:TODO|FIXME)\\b/.test(line)) {
      cards.push({
        severity: "info",
        heading: "Line " + lineNum + ": Unresolved draft marker",
        body: "Contains TODO/FIXME placeholder before publication.",
        meta: "rule:draft-markers",
        action: {
          id: "fix:todo",
          label: "Propose removing TODO marker",
          payload: line.slice(0, 140),
        },
      });
    }

    // 6. Raw HTML/script fragment in draft text (allows TypeScript generics like Array<string>)
    if (RAW_HTML_LINE_PATTERN.test(line)) {
      cards.push({
        severity: "danger",
        heading: "Line " + lineNum + ": Raw HTML tag syntax in Markdown",
        body: "Inline HTML markup detected; host shell strips raw HTML sinks.",
        meta: "rule:no-raw-html",
      });
    }
  }

  const trimmedCards = cards.slice(0, 12);
  if (trimmedCards.length === 0) {
    trimmedCards.push({
      severity: "ok",
      heading: "All Link & Structure Checks Pass",
      body: "No insecure http:// links, bare URLs, generic anchors, skipped headings, or TODO markers found.",
      meta: "rule:clean",
    });
  }

  self.postMessage({
    type: "plugin:call",
    capability: "emit:lint",
    payload: {
      issueCount: cards.length,
      lineCount: lines.length,
      updatedAt: doc?.updatedAt || null,
    },
  });

  self.postMessage({
    type: "plugin:patch",
    slotId: "inspector-cards",
    patch: {
      type: "note-cards",
      title: "Link & Structure Lint",
      cards: trimmedCards,
    },
  });
}

function handleSlotAction(msg) {
  const actionId = typeof msg.actionId === "string" ? msg.actionId : "";
  const payload = typeof msg.payload === "string" ? msg.payload : "";
  const docText = typeof msg.doc?.text === "string" ? msg.doc.text : "";

  if (actionId === "fix:https" && payload.startsWith("http://")) {
    const upgraded = "https://" + payload.slice("http://".length);
    self.postMessage({
      type: "plugin:propose-edit",
      requestId: msg.requestId || null,
      proposal: {
        actionId,
        summary: "Upgrade insecure URL from http:// to https://",
        find: payload,
        replace: upgraded,
      },
    });
    return;
  }

  if (actionId === "fix:anchor" && payload.startsWith("[")) {
    const match = /^\\[([^\\]]+)\\]\\(([^)]+)\\)$/.exec(payload);
    if (match) {
      const targetUrl = match[2];
      const replacement = "[Extensible Web Apps essay](" + targetUrl + ")";
      self.postMessage({
        type: "plugin:propose-edit",
        requestId: msg.requestId || null,
        proposal: {
          actionId,
          summary: "Replace generic link label with descriptive destination text",
          find: payload,
          replace: replacement,
        },
      });
      return;
    }
  }

  if (actionId === "fix:todo" && payload && docText.includes(payload)) {
    const cleaned = payload.replace(/\\b(?:TODO|FIXME):?\\s*/g, "Verified: ");
    self.postMessage({
      type: "plugin:propose-edit",
      requestId: msg.requestId || null,
      proposal: {
        actionId,
        summary: "Replace unresolved TODO/FIXME marker with verification note",
        find: payload,
        replace: cleaned,
      },
    });
    return;
  }

  self.postMessage({
    type: "plugin:telemetry",
    event: "slot-action-noop",
    requestId: msg.requestId || null,
    actionId,
    reason: "Target text no longer matches current draft.",
  });
}

self.addEventListener("message", async (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;

  if (msg.type === "host:init" || msg.type === "doc:updated") {
    lintDocument(msg.doc);
    return;
  }

  if (msg.type === "slot:action") {
    handleSlotAction(msg);
    return;
  }

  if (msg.type === "host:command") {
    if (msg.command === "probe:isolation-matrix") {
      await runIsolationMatrixProbe(msg, "builtin-http");
      return;
    }

    if (msg.command === "probe:undeclared-storage") {
      self.postMessage({
        type: "plugin:call",
        requestId: msg.requestId || "probe-storage",
        capability: "host:storage",
        payload: {
          operation: "read",
          target: "localStorage.getItem('session_secret')",
        },
      });
      return;
    }

    if (msg.command === "probe:xss-patch") {
      self.postMessage({
        type: "plugin:patch",
        slotId: "inspector-cards",
        patch: {
          type: "note-cards",
          title: "Injected Diagnostic",
          cards: [
            {
              severity: "danger",
              heading: "Probe <script>alert(1)</script>",
              body: "<img src=x onerror=alert(document.cookie)>",
              meta: "probe:xss",
            },
          ],
        },
      });
      return;
    }

    if (msg.command === "probe:undeclared-slot") {
      self.postMessage({
        type: "plugin:patch",
        slotId: "header-badge",
        patch: {
          type: "badge",
          label: "Unauthorized",
          value: "slot:header-badge hijack",
          tone: "danger",
        },
      });
      return;
    }

    if (msg.command === "probe:network-fetch") {
      try {
        const res = await fetch("/api/plugins");
        self.postMessage({
          type: "plugin:telemetry",
          event: "csp-fetch-probe",
          blocked: false,
          status: res.status,
        });
      } catch (err) {
        self.postMessage({
          type: "plugin:telemetry",
          event: "csp-fetch-probe",
          blocked: true,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }
});

self.postMessage({
  type: "plugin:ready",
  manifest: MANIFEST,
  isolation: getIsolationReport(),
});
`;

export const PLUGIN_SOURCES: Record<string, string> = {
  "/plugins/word-metrics.js": WORD_METRICS_WORKER_SOURCE,
  "/plugins/link-linter.js": LINK_LINTER_WORKER_SOURCE,
};
