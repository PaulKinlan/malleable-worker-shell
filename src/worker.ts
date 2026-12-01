import {
  ALLOWED_CAPABILITIES,
  BUILTIN_PLUGINS,
  CONTRACT_VERSION,
  DECLARED_SLOTS,
  PATCH_TYPES,
  RESTRICTED_CAPABILITIES,
  validatePluginManifest,
} from "../public/lib/slot-contract.js";
import { PLUGIN_SOURCES } from "./plugin-sources.ts";

export const HOST_SHELL_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "worker-src 'self' blob:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
].join("; ") + ";";

export const PLUGIN_WORKER_CSP =
  "default-src 'none'; script-src 'self'; connect-src 'none';";

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Cross-Origin-Resource-Policy": "same-origin",
      ...extraHeaders,
    },
  });
}

function methodNotAllowed(allowedMethods: string[]): Response {
  return jsonResponse(
    { error: "Method not allowed", allowed: allowedMethods },
    405,
    { Allow: allowedMethods.join(", ") }
  );
}

async function handleIndex(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return methodNotAllowed(["GET", "HEAD"]);
  }

  if (!env?.ASSETS) {
    return jsonResponse({ error: "ASSETS binding is unavailable" }, 503);
  }

  const indexUrl = new URL("/index.html", request.url);
  const assetRequest = new Request(indexUrl.toString(), {
    method: "GET",
    headers: request.headers,
  });
  const assetResponse = await env.ASSETS.fetch(assetRequest);
  if (!assetResponse.ok) {
    return new Response("Host shell HTML not found.", {
      status: assetResponse.status,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "X-Content-Type-Options": "nosniff",
      },
    });
  }

  const headers = new Headers(assetResponse.headers);
  headers.set("Content-Type", "text/html; charset=utf-8");
  headers.set("Content-Security-Policy", HOST_SHELL_CSP);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("Cross-Origin-Opener-Policy", "same-origin-allow-popups");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  headers.set("Cache-Control", "no-cache");
  headers.delete("X-Frame-Options");

  return new Response(request.method === "HEAD" ? null : assetResponse.body, {
    status: 200,
    headers,
  });
}

function handleApiPlugins(request: Request): Response {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return methodNotAllowed(["GET", "HEAD"]);
  }

  const plugins = BUILTIN_PLUGINS.map((plugin) => {
    const check = validatePluginManifest(plugin);
    return {
      ...plugin,
      manifestValid: check.valid,
      manifestReason: check.reason,
    };
  });

  const payload = {
    contractVersion: CONTRACT_VERSION,
    slots: Object.values(DECLARED_SLOTS),
    patchTypes: PATCH_TYPES,
    allowedCapabilities: ALLOWED_CAPABILITIES,
    restrictedCapabilities: RESTRICTED_CAPABILITIES,
    plugins,
    policies: {
      hostCsp: HOST_SHELL_CSP,
      pluginWorkerCsp: PLUGIN_WORKER_CSP,
    },
  };

  if (request.method === "HEAD") {
    return new Response(null, {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Cross-Origin-Resource-Policy": "same-origin",
      },
    });
  }

  return jsonResponse(payload, 200);
}

function handlePluginWorker(request: Request, pathname: string): Response {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return methodNotAllowed(["GET", "HEAD"]);
  }

  if (!Object.hasOwn(PLUGIN_SOURCES, pathname)) {
    return jsonResponse(
      { error: "Plugin worker module not found", path: pathname },
      404,
      { "Content-Security-Policy": PLUGIN_WORKER_CSP }
    );
  }

  const source = PLUGIN_SOURCES[pathname];
  return new Response(request.method === "HEAD" ? null : source, {
    status: 200,
    headers: {
      "Content-Type": "application/javascript; charset=utf-8",
      "Content-Security-Policy": PLUGIN_WORKER_CSP,
      "X-Content-Type-Options": "nosniff",
      "Cross-Origin-Resource-Policy": "same-origin",
      "Cache-Control": "no-cache",
    },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      const url = new URL(request.url);
      const pathname = url.pathname;

      if (pathname === "/" || pathname === "/index.html") {
        return await handleIndex(request, env);
      }

      if (pathname === "/api/plugins") {
        return handleApiPlugins(request);
      }

      if (pathname.startsWith("/plugins/")) {
        return handlePluginWorker(request, pathname);
      }

      if (pathname.startsWith("/api/")) {
        return jsonResponse({ error: "API route not found", path: pathname }, 404);
      }

      if (env?.ASSETS) {
        const assetResponse = await env.ASSETS.fetch(request);
        const headers = new Headers(assetResponse.headers);
        headers.set("Content-Security-Policy", HOST_SHELL_CSP);
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
        headers.set("Cache-Control", "no-cache");
        headers.delete("X-Frame-Options");
        return new Response(request.method === "HEAD" ? null : assetResponse.body, {
          status: assetResponse.status,
          statusText: assetResponse.statusText,
          headers,
        });
      }

      return jsonResponse({ error: "Not found", path: pathname }, 404);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unknown error";
      console.error(JSON.stringify({ message: "worker fetch failed", error: message }));
      return jsonResponse({ error: "Internal server error" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
