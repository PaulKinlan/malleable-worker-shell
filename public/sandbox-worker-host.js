/**
 * Opaque-origin sandbox iframe host for Blob Workers.
 * Mounted inside <iframe src="/sandbox-worker-host" sandbox="allow-scripts">
 * with CSP connect-src 'none' and worker-src blob:.
 * Spawns a Blob Worker inside the opaque null origin and relays messages over
 * a private MessageChannel transferred from the parent host shell.
 */

/** @type {Worker | null} */
let activeWorker = null;
/** @type {string | null} */
let activeBlobUrl = null;
/** @type {MessagePort | null} */
let activePort = null;

function cleanupWorker() {
  if (activeWorker) {
    activeWorker.terminate();
    activeWorker = null;
  }
  if (activeBlobUrl) {
    URL.revokeObjectURL(activeBlobUrl);
    activeBlobUrl = null;
  }
  if (activePort) {
    activePort.onmessage = null;
    activePort.close();
    activePort = null;
  }
}

window.addEventListener("message", (event) => {
  if (event.source !== window.parent) return;
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;

  if (msg.type === "sandbox:terminate") {
    cleanupWorker();
    return;
  }

  if (msg.type === "sandbox:boot") {
    cleanupWorker();
    const port = event.ports && event.ports[0] ? event.ports[0] : null;
    if (!port) return;
    activePort = port;

    const source = typeof msg.source === "string" ? msg.source : "";
    if (!source.trim()) {
      port.postMessage({
        type: "sandbox:error",
        message: "Opaque sandbox received empty worker source.",
      });
      return;
    }

    const blob = new Blob([source], { type: "text/javascript" });
    const blobUrl = URL.createObjectURL(blob);
    activeBlobUrl = blobUrl;

    try {
      const worker = new Worker(blobUrl, { type: "module" });
      activeWorker = worker;

      worker.addEventListener("message", (workerEvent) => {
        if (activePort) {
          activePort.postMessage({
            type: "sandbox:worker-message",
            data: workerEvent.data,
          });
        }
      });

      worker.addEventListener("error", (workerErr) => {
        if (activePort) {
          activePort.postMessage({
            type: "sandbox:worker-error",
            message: workerErr.message || "Opaque sandbox worker error",
          });
        }
      });

      worker.addEventListener("messageerror", () => {
        if (activePort) {
          activePort.postMessage({
            type: "sandbox:worker-messageerror",
          });
        }
      });

      port.onmessage = (portEvent) => {
        const frame = portEvent.data;
        if (!frame || typeof frame !== "object") return;
        if (frame.type === "sandbox:terminate") {
          cleanupWorker();
          return;
        }
        if (frame.type === "sandbox:post" && activeWorker) {
          activeWorker.postMessage(frame.data);
        }
      };

      port.start();
      port.postMessage({
        type: "sandbox:booted",
        iframeOrigin: window.origin,
      });
    } catch (err) {
      if (activeBlobUrl) {
        URL.revokeObjectURL(activeBlobUrl);
        activeBlobUrl = null;
      }
      port.postMessage({
        type: "sandbox:error",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }
});

window.addEventListener("beforeunload", () => {
  cleanupWorker();
});

if (window.parent && window.parent !== window) {
  window.parent.postMessage(
    {
      type: "sandbox:host-ready",
      iframeOrigin: window.origin,
    },
    "*"
  );
}
