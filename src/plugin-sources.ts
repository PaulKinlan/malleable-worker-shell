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

function sanitizeExcerpt(value) {
  return String(value).replace(/[<>]/g, "").slice(0, 80);
}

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
        cards.push({
          severity: "warn",
          heading: "Line " + lineNum + ": Non-descriptive link label",
          body: 'Anchor text "' + sanitizeExcerpt(mdMatch[1]) + '" lacks destination context.',
          meta: "rule:a11y-link-name",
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
      });
    }

    // 6. Raw HTML/script fragment in draft text
    if (/<\\/?[a-zA-Z][a-zA-Z0-9-]*(?:\\s[^>]*)?>/.test(line)) {
      cards.push({
        severity: "danger",
        heading: "Line " + lineNum + ": Raw HTML tag syntax in Markdown",
        body: "Inline angle-bracket markup detected; host shell strips raw HTML sinks.",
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

self.addEventListener("message", async (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;

  if (msg.type === "host:init" || msg.type === "doc:updated") {
    lintDocument(msg.doc);
    return;
  }

  if (msg.type === "host:command") {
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
