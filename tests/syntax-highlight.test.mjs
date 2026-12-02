import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  detectLanguage,
  highlightElement,
  tokenizeCode,
} from "../public/lib/syntax-highlight.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

describe("CSP-safe syntax highlighter and security hygiene", () => {
  it("tokenizes JS + HTML setup snippets losslessly", () => {
    const sample = [
      "<!-- 1. Host Slot Mounts -->",
      '<div id="slot-header-badge" class="slot-header-mount"></div>',
      "// Ensure relational comparison stays plain",
      "const ok = count < maxItems && valid;",
      'const worker = new Worker(blobUrl, { type: "module" });',
    ].join("\n");

    assert.equal(detectLanguage(sample), "js");
    const tokens = tokenizeCode(sample, "js");
    assert.equal(tokens.map((t) => t.value).join(""), sample);

    const types = new Set(tokens.map((t) => t.type));
    assert.ok(types.has("cm"));
    assert.ok(types.has("tag"));
    assert.ok(types.has("attr"));
    assert.ok(types.has("str"));
    assert.ok(types.has("kw"));
    assert.ok(types.has("fn"));

    const maxItemsToken = tokens.find((t) => t.value.includes("maxItems"));
    assert.equal(maxItemsToken?.type, "plain");
  });

  it("tokenizes contract JSON and restricted capabilities losslessly", () => {
    const sample = JSON.stringify(
      {
        contractVersion: "1.0.0",
        restrictedCapabilities: ["host:storage", "host:dom"],
        tone: "ok",
        slots: 3,
        valid: true,
      },
      null,
      2
    );

    assert.equal(detectLanguage(sample), "json");
    const tokens = tokenizeCode(sample, "json");
    assert.equal(tokens.map((t) => t.value).join(""), sample);

    assert.ok(tokens.some((t) => t.type === "key" && t.value === '"contractVersion"'));
    assert.ok(tokens.some((t) => t.type === "deny" && t.value === '"host:storage"'));
    assert.ok(tokens.some((t) => t.type === "ok" && t.value === '"ok"'));
    assert.ok(tokens.some((t) => t.type === "num" && t.value === "3"));
    assert.ok(tokens.some((t) => t.type === "kw" && t.value === "true"));
  });

  it("tokenizes HTTP headers and worker CSP output losslessly", () => {
    const sample = [
      "HEAD /plugins/word-metrics.js -> HTTP 200",
      "  content-security-policy: default-src 'none'; script-src 'self'; connect-src 'none';",
      "  cache-control: no-cache",
    ].join("\n");

    assert.equal(detectLanguage(sample), "wire");
    const tokens = tokenizeCode(sample, "wire");
    assert.equal(tokens.map((t) => t.value).join(""), sample);

    assert.ok(tokens.some((t) => t.type === "kw" && t.value === "HEAD"));
    assert.ok(tokens.some((t) => t.type === "ok" && t.value === "200"));
    assert.ok(tokens.some((t) => t.type === "hdr" && t.value === "content-security-policy:"));
    assert.ok(tokens.some((t) => t.type === "deny" && t.value === "'none'"));
    assert.ok(tokens.some((t) => t.type === "ok" && t.value === "no-cache"));
  });

  it("renders into DOM via DocumentFragment without HTML string sinks", () => {
    const rendered = [];
    const fakeDoc = {
      createDocumentFragment() {
        const nodes = [];
        return {
          nodes,
          appendChild(node) {
            nodes.push(node);
            return node;
          },
        };
      },
      createTextNode(data) {
        return { kind: "text", text: data };
      },
      createElement(tagName) {
        return { kind: tagName, className: "", textContent: "" };
      },
    };
    const fakeEl = {
      textContent: 'export const MANIFEST = { id: "word-metrics" };',
      dataset: { lang: "js" },
      ownerDocument: fakeDoc,
      replaceChildren(fragment) {
        rendered.length = 0;
        for (const n of fragment.nodes) {
          rendered.push({
            className: n.className,
            text: n.kind === "text" ? n.text : n.textContent,
          });
        }
      },
    };

    highlightElement(fakeEl);
    assert.equal(fakeEl.dataset.highlighted, "true");
    assert.equal(
      rendered.map((n) => n.text).join(""),
      'export const MANIFEST = { id: "word-metrics" };'
    );
    assert.ok(rendered.some((n) => n.className === "hl-kw" && n.text === "export"));
    assert.ok(rendered.some((n) => n.className === "hl-str" && n.text === '"word-metrics"'));
  });

  it("keeps client scripts, HTML, and worker free of unsafe HTML/script sinks", () => {
    const files = [
      "public/app.js",
      "public/sandbox-worker-host.js",
      "public/lib/slot-contract.js",
      "public/lib/worker-watchdog.js",
      "public/lib/syntax-highlight.js",
      "src/worker.ts",
    ];
    const sinkRe =
      /\.(innerHTML|outerHTML)\b|\b(insertAdjacentHTML|setHTMLUnsafe|createContextualFragment|document\.write)\b|\beval\s*\(|\bnew\s+Function\b/;

    for (const rel of files) {
      const content = fs.readFileSync(path.join(root, rel), "utf8");
      assert.equal(sinkRe.test(content), false, `Unsafe sink detected in ${rel}`);
    }

    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    assert.equal(/<[^>]*\s+on[a-z]+\s*=/i.test(html), false, "Inline event handler in index.html");
    assert.equal(/<script(?![^>]*\bsrc=)/i.test(html), false, "Inline <script> in index.html");
    assert.equal(/<[^>]*\bsrcdoc\s*=/i.test(html), false, "srcdoc attribute in index.html");
    assert.ok(
      html.indexOf('id="live-demo"') < html.indexOf('id="developer-code"'),
      "Live demo should appear before developer setup section"
    );
  });
});
