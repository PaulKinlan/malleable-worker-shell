/**
 * Pure plugin capability manifest and typed UI slot contract validator.
 * Runs identically in the browser host shell, Cloudflare Worker, and Node tests.
 */

export const CONTRACT_VERSION = "1.0.0";

export const PATCH_TYPES = Object.freeze({
  badge: Object.freeze({
    type: "badge",
    allowedTones: Object.freeze(["neutral", "info", "ok", "warn", "danger"]),
    maxLabelLength: 48,
    maxValueLength: 64,
    description: "Single status badge rendered inside a header slot.",
  }),
  "stat-list": Object.freeze({
    type: "stat-list",
    minItems: 1,
    maxItems: 12,
    maxTitleLength: 64,
    maxLabelLength: 48,
    maxValueLength: 64,
    maxDetailLength: 120,
    description: "Ordered list of numeric or status metrics rendered in the sidebar.",
  }),
  "note-cards": Object.freeze({
    type: "note-cards",
    minItems: 0,
    maxItems: 12,
    allowedSeverities: Object.freeze(["info", "ok", "warn", "danger"]),
    maxTitleLength: 64,
    maxHeadingLength: 96,
    maxBodyLength: 280,
    maxMetaLength: 64,
    description: "Structured diagnostic cards rendered in the document inspector.",
  }),
});

export const DECLARED_SLOTS = Object.freeze({
  "header-badge": Object.freeze({
    id: "header-badge",
    label: "header-badge",
    title: "Header Badge Slot",
    allowedPatchType: "badge",
    capability: "slot:header-badge",
    description: "Compact status indicator in the host document header.",
  }),
  "sidebar-metrics": Object.freeze({
    id: "sidebar-metrics",
    label: "sidebar-metrics",
    title: "Sidebar Metrics Slot",
    allowedPatchType: "stat-list",
    capability: "slot:sidebar-metrics",
    description: "Structured metric rows in the right-hand telemetry sidebar.",
  }),
  "inspector-cards": Object.freeze({
    id: "inspector-cards",
    label: "inspector-cards",
    title: "Inspector Cards Slot",
    allowedPatchType: "note-cards",
    capability: "slot:inspector-cards",
    description: "Diagnostic cards mounted below the host draft editor.",
  }),
});

export const ALLOWED_CAPABILITIES = Object.freeze([
  "slot:header-badge",
  "slot:sidebar-metrics",
  "slot:inspector-cards",
  "read:doc",
  "emit:lint",
]);

export const RESTRICTED_CAPABILITIES = Object.freeze([
  "host:storage",
  "host:dom",
  "host:network",
  "host:secrets",
]);

export const BUILTIN_PLUGINS = Object.freeze([
  Object.freeze({
    id: "word-metrics",
    name: "Word & Readability Metrics",
    version: "1.0.0",
    entry: "/plugins/word-metrics.js",
    kind: "dedicated-worker",
    capabilities: Object.freeze(["slot:header-badge", "slot:sidebar-metrics", "read:doc"]),
    slots: Object.freeze(["header-badge", "sidebar-metrics"]),
    description:
      "Computes word count, character totals, paragraph density, and reading time inside an isolated Dedicated Worker.",
    supportsProbe: false,
  }),
  Object.freeze({
    id: "link-linter",
    name: "Markdown Link & Hygiene Linter",
    version: "1.0.0",
    entry: "/plugins/link-linter.js",
    kind: "dedicated-worker",
    capabilities: Object.freeze(["slot:inspector-cards", "read:doc", "emit:lint"]),
    slots: Object.freeze(["inspector-cards"]),
    description:
      "Audits insecure http:// links, bare URLs, generic anchor labels, and heading order; exposes a Test Undeclared Secret/Storage Request probe.",
    supportsProbe: true,
    probeLabel: "Test Undeclared Secret/Storage Request",
  }),
]);

const ALLOWED_CAPABILITY_SET = new Set(ALLOWED_CAPABILITIES);
const RESTRICTED_CAPABILITY_SET = new Set(RESTRICTED_CAPABILITIES);
const FORBIDDEN_KEYS = new Set([
  "html",
  "innerHTML",
  "outerHTML",
  "markup",
  "script",
  "srcdoc",
  "dangerouslySetInnerHTML",
  "__proto__",
  "constructor",
  "prototype",
]);

const ID_PATTERN = /^[a-z0-9][a-z0-9-]{1,47}$/;
const SEMVER_PATTERN = /^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/;
const HTML_TAG_PATTERN = /<\/?[a-zA-Z!/?][a-zA-Z0-9:-]*(?:\s[^>]*)?>?/;
const SCRIPT_SCHEME_PATTERN = /\b(?:javascript|vbscript)\s*:|\bdata\s*:\s*text\/html/i;
const INLINE_HANDLER_PATTERN =
  /\bon(?:abort|blur|change|click|dblclick|error|focus|input|keydown|keypress|keyup|load|mousedown|mousemove|mouseout|mouseover|mouseup|reset|resize|scroll|select|submit|toggle|unload|pointerdown|animationstart)\s*=/i;

/**
 * Checks whether a value is a non-null plain object.
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isPlainObject(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Returns the first forbidden key found on an object, if any.
 * @param {Record<string, unknown>} obj
 * @returns {string | null}
 */
function findForbiddenKey(obj) {
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (FORBIDDEN_KEYS.has(key)) {
      return key;
    }
  }
  return null;
}

/**
 * Detects HTML tags, script payloads, javascript: URIs, or inline event handlers.
 * @param {string} value
 * @returns {boolean}
 */
export function hasDisallowedMarkup(value) {
  if (typeof value !== "string") return true;
  if (HTML_TAG_PATTERN.test(value)) return true;
  if (SCRIPT_SCHEME_PATTERN.test(value)) return true;
  if (INLINE_HANDLER_PATTERN.test(value)) return true;
  return false;
}

/**
 * Validates and trims a plain-text string field.
 * @param {unknown} raw
 * @param {string} fieldName
 * @param {number} minLen
 * @param {number} maxLen
 * @returns {{ ok: true, value: string } | { ok: false, reason: string }}
 */
function validatePlainString(raw, fieldName, minLen, maxLen) {
  if (typeof raw !== "string") {
    return { ok: false, reason: `Field "${fieldName}" must be a string.` };
  }
  const trimmed = raw.trim();
  if (trimmed.length < minLen || trimmed.length > maxLen) {
    return {
      ok: false,
      reason: `Field "${fieldName}" length must be between ${minLen} and ${maxLen} characters.`,
    };
  }
  if (hasDisallowedMarkup(trimmed)) {
    return {
      ok: false,
      reason: `Field "${fieldName}" contains disallowed HTML, script markup, or event handler syntax.`,
    };
  }
  return { ok: true, value: trimmed };
}

/**
 * Validates a plugin manifest against capability and slot declaration rules.
 * @param {unknown} manifest
 */
export function validatePluginManifest(manifest) {
  const errors = [];
  if (!isPlainObject(manifest)) {
    return {
      allowed: false,
      valid: false,
      reason: "Manifest must be a plain JSON object.",
      errors: ["Manifest must be a plain JSON object."],
      normalizedManifest: null,
    };
  }

  const forbiddenKey = findForbiddenKey(manifest);
  if (forbiddenKey) {
    const reason = `Manifest contains forbidden property "${forbiddenKey}".`;
    return {
      allowed: false,
      valid: false,
      reason,
      errors: [reason],
      normalizedManifest: null,
    };
  }

  const id = typeof manifest.id === "string" ? manifest.id.trim() : "";
  if (!ID_PATTERN.test(id)) {
    errors.push('Manifest "id" must match /^[a-z0-9][a-z0-9-]{1,47}$/.');
  }

  const nameRes = validatePlainString(manifest.name, "name", 1, 80);
  if (!nameRes.ok) {
    errors.push(nameRes.reason);
  }

  const version = typeof manifest.version === "string" ? manifest.version.trim() : "";
  if (!SEMVER_PATTERN.test(version)) {
    errors.push('Manifest "version" must be a valid semver string (e.g. "1.0.0").');
  }

  const normalizedCaps = [];
  if (!Array.isArray(manifest.capabilities) || manifest.capabilities.length === 0) {
    errors.push('Manifest "capabilities" must be a non-empty array.');
  } else {
    const seen = new Set();
    for (const cap of manifest.capabilities) {
      if (typeof cap !== "string") {
        errors.push("Every entry in manifest.capabilities must be a string.");
        continue;
      }
      const trimmedCap = cap.trim();
      if (seen.has(trimmedCap)) {
        errors.push(`Duplicate capability "${trimmedCap}" in manifest.`);
        continue;
      }
      seen.add(trimmedCap);
      if (RESTRICTED_CAPABILITY_SET.has(trimmedCap)) {
        errors.push(
          `Restricted host capability "${trimmedCap}" cannot be declared by plugins.`
        );
        continue;
      }
      if (!ALLOWED_CAPABILITY_SET.has(trimmedCap)) {
        errors.push(`Unknown capability "${trimmedCap}" in manifest.`);
        continue;
      }
      normalizedCaps.push(trimmedCap);
    }
  }

  let normalizedSlots = [];
  if (manifest.slots !== undefined) {
    if (!Array.isArray(manifest.slots)) {
      errors.push('Manifest "slots" must be an array when provided.');
    } else {
      const seenSlots = new Set();
      for (const slotId of manifest.slots) {
        if (typeof slotId !== "string" || !Object.hasOwn(DECLARED_SLOTS, slotId)) {
          errors.push(`Undeclared slot "${String(slotId)}" in manifest.slots.`);
          continue;
        }
        if (seenSlots.has(slotId)) {
          errors.push(`Duplicate slot "${slotId}" in manifest.slots.`);
          continue;
        }
        seenSlots.add(slotId);
        const requiredCap = DECLARED_SLOTS[slotId].capability;
        if (!normalizedCaps.includes(requiredCap)) {
          errors.push(
            `Manifest declares slot "${slotId}" without capability "${requiredCap}".`
          );
        }
        normalizedSlots.push(slotId);
      }
    }
  } else {
    normalizedSlots = normalizedCaps
      .filter((cap) => cap.startsWith("slot:"))
      .map((cap) => cap.slice("slot:".length))
      .filter((slotId) => Object.hasOwn(DECLARED_SLOTS, slotId));
  }

  if (errors.length > 0 || !nameRes.ok) {
    return {
      allowed: false,
      valid: false,
      reason: errors[0] ?? "Invalid plugin manifest.",
      errors,
      normalizedManifest: null,
    };
  }

  const normalizedManifest = Object.freeze({
    id,
    name: nameRes.value,
    version,
    capabilities: Object.freeze(normalizedCaps),
    slots: Object.freeze(normalizedSlots),
  });

  return {
    allowed: true,
    valid: true,
    reason: `Manifest "${id}" (${version}) validated with ${normalizedCaps.length} capabilities.`,
    errors: [],
    normalizedManifest,
  };
}

/**
 * Authorizes a runtime capability invocation against the plugin's validated manifest.
 * @param {{ manifest: unknown, capability: string }} input
 */
export function authorizePluginCall({ manifest, capability }) {
  const manifestCheck = validatePluginManifest(manifest);
  if (!manifestCheck.allowed || !manifestCheck.normalizedManifest) {
    return {
      allowed: false,
      reason: `Manifest rejected: ${manifestCheck.reason}`,
      capability: typeof capability === "string" ? capability : null,
    };
  }

  if (typeof capability !== "string" || capability.trim().length === 0) {
    return {
      allowed: false,
      reason: "Requested capability must be a non-empty string.",
      capability: null,
    };
  }

  const cap = capability.trim();
  const normalized = manifestCheck.normalizedManifest;

  if (RESTRICTED_CAPABILITY_SET.has(cap)) {
    return {
      allowed: false,
      reason: `Host Gate denied restricted capability "${cap}" requested by "${normalized.id}".`,
      capability: cap,
    };
  }

  if (!ALLOWED_CAPABILITY_SET.has(cap)) {
    return {
      allowed: false,
      reason: `Host Gate denied unknown capability "${cap}" requested by "${normalized.id}".`,
      capability: cap,
    };
  }

  if (!normalized.capabilities.includes(cap)) {
    return {
      allowed: false,
      reason: `Host Gate denied undeclared capability "${cap}" for plugin "${normalized.id}".`,
      capability: cap,
    };
  }

  return {
    allowed: true,
    reason: `Host Gate granted "${cap}" for plugin "${normalized.id}".`,
    capability: cap,
  };
}

/**
 * Validates and normalizes a typed UI patch targeting a declared host slot.
 * Rejects undeclared slots, missing slot capabilities, unknown patch schemas,
 * and any raw HTML/script strings.
 * @param {{ slotId: string, patch: unknown, manifest: unknown }} input
 */
export function validateSlotPatch({ slotId, patch, manifest }) {
  const manifestCheck = validatePluginManifest(manifest);
  if (!manifestCheck.allowed || !manifestCheck.normalizedManifest) {
    return {
      allowed: false,
      reason: `Manifest rejected: ${manifestCheck.reason}`,
      sanitizedPatch: null,
    };
  }

  const normalized = manifestCheck.normalizedManifest;

  if (typeof slotId !== "string" || !Object.hasOwn(DECLARED_SLOTS, slotId)) {
    return {
      allowed: false,
      reason: `Slot "${String(slotId)}" is not declared in DECLARED_SLOTS.`,
      sanitizedPatch: null,
    };
  }

  const slotSpec = DECLARED_SLOTS[slotId];
  const capAuth = authorizePluginCall({
    manifest: normalized,
    capability: slotSpec.capability,
  });
  if (!capAuth.allowed) {
    return {
      allowed: false,
      reason: capAuth.reason,
      sanitizedPatch: null,
    };
  }

  if (!isPlainObject(patch)) {
    return {
      allowed: false,
      reason: `Patch for slot "${slotId}" must be a plain JSON object.`,
      sanitizedPatch: null,
    };
  }

  const forbiddenRootKey = findForbiddenKey(patch);
  if (forbiddenRootKey) {
    return {
      allowed: false,
      reason: `Patch for slot "${slotId}" contains forbidden property "${forbiddenRootKey}".`,
      sanitizedPatch: null,
    };
  }

  if (patch.type !== slotSpec.allowedPatchType) {
    return {
      allowed: false,
      reason: `Slot "${slotId}" requires patch type "${slotSpec.allowedPatchType}", received "${String(patch.type)}".`,
      sanitizedPatch: null,
    };
  }

  if (patch.type === "badge") {
    const spec = PATCH_TYPES.badge;
    const labelRes = validatePlainString(patch.label, "label", 1, spec.maxLabelLength);
    if (!labelRes.ok) {
      return { allowed: false, reason: labelRes.reason, sanitizedPatch: null };
    }
    const valueRes = validatePlainString(patch.value, "value", 1, spec.maxValueLength);
    if (!valueRes.ok) {
      return { allowed: false, reason: valueRes.reason, sanitizedPatch: null };
    }
    const tone = patch.tone === undefined ? "neutral" : patch.tone;
    if (typeof tone !== "string" || !spec.allowedTones.includes(tone)) {
      return {
        allowed: false,
        reason: `Badge tone must be one of ${spec.allowedTones.join(", ")}.`,
        sanitizedPatch: null,
      };
    }
    return {
      allowed: true,
      reason: `Validated badge patch for slot "${slotId}" from "${normalized.id}".`,
      sanitizedPatch: Object.freeze({
        type: "badge",
        label: labelRes.value,
        value: valueRes.value,
        tone,
      }),
    };
  }

  if (patch.type === "stat-list") {
    const spec = PATCH_TYPES["stat-list"];
    const titleRes = validatePlainString(patch.title, "title", 1, spec.maxTitleLength);
    if (!titleRes.ok) {
      return { allowed: false, reason: titleRes.reason, sanitizedPatch: null };
    }
    if (!Array.isArray(patch.items)) {
      return {
        allowed: false,
        reason: 'Patch "items" must be an array for stat-list.',
        sanitizedPatch: null,
      };
    }
    if (patch.items.length < spec.minItems || patch.items.length > spec.maxItems) {
      return {
        allowed: false,
        reason: `stat-list items count must be between ${spec.minItems} and ${spec.maxItems}.`,
        sanitizedPatch: null,
      };
    }

    const sanitizedItems = [];
    for (let i = 0; i < patch.items.length; i += 1) {
      const item = patch.items[i];
      if (!isPlainObject(item)) {
        return {
          allowed: false,
          reason: `stat-list items[${i}] must be a plain object.`,
          sanitizedPatch: null,
        };
      }
      const badKey = findForbiddenKey(item);
      if (badKey) {
        return {
          allowed: false,
          reason: `stat-list items[${i}] contains forbidden property "${badKey}".`,
          sanitizedPatch: null,
        };
      }
      const labelRes = validatePlainString(item.label, `items[${i}].label`, 1, spec.maxLabelLength);
      if (!labelRes.ok) {
        return { allowed: false, reason: labelRes.reason, sanitizedPatch: null };
      }
      const valueRes = validatePlainString(item.value, `items[${i}].value`, 1, spec.maxValueLength);
      if (!valueRes.ok) {
        return { allowed: false, reason: valueRes.reason, sanitizedPatch: null };
      }
      let detail = "";
      if (item.detail !== undefined && item.detail !== "") {
        const detailRes = validatePlainString(
          item.detail,
          `items[${i}].detail`,
          0,
          spec.maxDetailLength
        );
        if (!detailRes.ok) {
          return { allowed: false, reason: detailRes.reason, sanitizedPatch: null };
        }
        detail = detailRes.value;
      }
      sanitizedItems.push(
        Object.freeze({
          label: labelRes.value,
          value: valueRes.value,
          ...(detail ? { detail } : {}),
        })
      );
    }

    return {
      allowed: true,
      reason: `Validated stat-list patch (${sanitizedItems.length} items) for slot "${slotId}" from "${normalized.id}".`,
      sanitizedPatch: Object.freeze({
        type: "stat-list",
        title: titleRes.value,
        items: Object.freeze(sanitizedItems),
      }),
    };
  }

  if (patch.type === "note-cards") {
    const spec = PATCH_TYPES["note-cards"];
    const titleRes = validatePlainString(patch.title, "title", 1, spec.maxTitleLength);
    if (!titleRes.ok) {
      return { allowed: false, reason: titleRes.reason, sanitizedPatch: null };
    }
    if (!Array.isArray(patch.cards)) {
      return {
        allowed: false,
        reason: 'Patch "cards" must be an array for note-cards.',
        sanitizedPatch: null,
      };
    }
    if (patch.cards.length < spec.minItems || patch.cards.length > spec.maxItems) {
      return {
        allowed: false,
        reason: `note-cards length must be between ${spec.minItems} and ${spec.maxItems}.`,
        sanitizedPatch: null,
      };
    }

    const sanitizedCards = [];
    for (let i = 0; i < patch.cards.length; i += 1) {
      const card = patch.cards[i];
      if (!isPlainObject(card)) {
        return {
          allowed: false,
          reason: `note-cards cards[${i}] must be a plain object.`,
          sanitizedPatch: null,
        };
      }
      const badKey = findForbiddenKey(card);
      if (badKey) {
        return {
          allowed: false,
          reason: `note-cards cards[${i}] contains forbidden property "${badKey}".`,
          sanitizedPatch: null,
        };
      }
      if (typeof card.severity !== "string" || !spec.allowedSeverities.includes(card.severity)) {
        return {
          allowed: false,
          reason: `note-cards cards[${i}].severity must be one of ${spec.allowedSeverities.join(", ")}.`,
          sanitizedPatch: null,
        };
      }
      const headingRes = validatePlainString(
        card.heading,
        `cards[${i}].heading`,
        1,
        spec.maxHeadingLength
      );
      if (!headingRes.ok) {
        return { allowed: false, reason: headingRes.reason, sanitizedPatch: null };
      }
      const bodyRes = validatePlainString(card.body, `cards[${i}].body`, 1, spec.maxBodyLength);
      if (!bodyRes.ok) {
        return { allowed: false, reason: bodyRes.reason, sanitizedPatch: null };
      }
      let meta = "";
      if (card.meta !== undefined && card.meta !== "") {
        const metaRes = validatePlainString(card.meta, `cards[${i}].meta`, 0, spec.maxMetaLength);
        if (!metaRes.ok) {
          return { allowed: false, reason: metaRes.reason, sanitizedPatch: null };
        }
        meta = metaRes.value;
      }
      sanitizedCards.push(
        Object.freeze({
          severity: card.severity,
          heading: headingRes.value,
          body: bodyRes.value,
          ...(meta ? { meta } : {}),
        })
      );
    }

    return {
      allowed: true,
      reason: `Validated note-cards patch (${sanitizedCards.length} cards) for slot "${slotId}" from "${normalized.id}".`,
      sanitizedPatch: Object.freeze({
        type: "note-cards",
        title: titleRes.value,
        cards: Object.freeze(sanitizedCards),
      }),
    };
  }

  return {
    allowed: false,
    reason: `Unsupported patch type "${String(patch.type)}".`,
    sanitizedPatch: null,
  };
}
