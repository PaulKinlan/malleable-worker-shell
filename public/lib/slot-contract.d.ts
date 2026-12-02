export type SlotId = "header-badge" | "sidebar-metrics" | "inspector-cards";
export type PatchType = "badge" | "stat-list" | "note-cards";
export type BadgeTone = "neutral" | "info" | "ok" | "warn" | "danger";
export type CardSeverity = "info" | "ok" | "warn" | "danger";

export type AllowedCapability =
  | "slot:header-badge"
  | "slot:sidebar-metrics"
  | "slot:inspector-cards"
  | "read:doc"
  | "emit:lint";

export type RestrictedCapability =
  | "host:storage"
  | "host:dom"
  | "host:network"
  | "host:secrets";

export interface PluginManifest {
  id: string;
  name: string;
  version: string;
  capabilities: readonly string[];
  slots?: readonly string[];
}

export type NormalizedManifest = Readonly<{
  id: string;
  name: string;
  version: string;
  capabilities: readonly AllowedCapability[];
  slots: readonly SlotId[];
}>;

export interface BuiltinPluginDescriptor extends PluginManifest {
  entry: string;
  kind: "dedicated-worker";
  description: string;
  supportsProbe: boolean;
  probeLabel?: string;
}

export interface BadgePatch {
  type: "badge";
  label: string;
  value: string;
  tone?: BadgeTone;
}

export interface StatListItem {
  label: string;
  value: string;
  detail?: string;
}

export interface StatListPatch {
  type: "stat-list";
  title: string;
  items: readonly StatListItem[];
}

export interface NoteCardAction {
  id: string;
  label: string;
  payload?: string;
}

export interface NoteCardItem {
  severity: CardSeverity;
  heading: string;
  body: string;
  meta?: string;
  action?: NoteCardAction;
}

export interface EditProposal {
  actionId: string;
  summary: string;
  find: string;
  replace: string;
}

export interface EditProposalValidationResult {
  allowed: boolean;
  reason: string;
  sanitizedProposal: Readonly<EditProposal> | null;
}

export interface NoteCardsPatch {
  type: "note-cards";
  title: string;
  cards: readonly NoteCardItem[];
}

export type SlotPatch = BadgePatch | StatListPatch | NoteCardsPatch;

export interface ManifestValidationResult {
  allowed: boolean;
  valid: boolean;
  reason: string;
  errors: string[];
  normalizedManifest: NormalizedManifest | null;
}

export interface ManifestAttenuationResult {
  allowed: boolean;
  reason: string;
  requestedCapabilities: string[];
  grantedCapabilities: AllowedCapability[];
  revokedCapabilities: AllowedCapability[];
  attenuatedManifest: NormalizedManifest | null;
}

export interface ManifestPreviewResult {
  found: boolean;
  id: string;
  name: string;
  version: string;
  capabilities: string[];
  slots: string[];
  requestedAllowed: AllowedCapability[];
  requestedRestricted: RestrictedCapability[];
  requestedUnknown: string[];
  validation: ManifestValidationResult;
}

export interface CapabilityAuthResult {
  allowed: boolean;
  reason: string;
  capability: string | null;
}

export interface SlotPatchValidationResult {
  allowed: boolean;
  reason: string;
  sanitizedPatch: Readonly<SlotPatch> | null;
}

export const CONTRACT_VERSION: string;

export const PATCH_TYPES: Readonly<{
  badge: Readonly<{
    type: "badge";
    allowedTones: readonly BadgeTone[];
    maxLabelLength: number;
    maxValueLength: number;
    description: string;
  }>;
  "stat-list": Readonly<{
    type: "stat-list";
    minItems: number;
    maxItems: number;
    maxTitleLength: number;
    maxLabelLength: number;
    maxValueLength: number;
    maxDetailLength: number;
    description: string;
  }>;
  "note-cards": Readonly<{
    type: "note-cards";
    minItems: number;
    maxItems: number;
    allowedSeverities: readonly CardSeverity[];
    maxTitleLength: number;
    maxHeadingLength: number;
    maxBodyLength: number;
    maxMetaLength: number;
    description: string;
  }>;
}>;

export const DECLARED_SLOTS: Readonly<
  Record<
    SlotId,
    Readonly<{
      id: SlotId;
      label: string;
      title: string;
      allowedPatchType: PatchType;
      capability: `slot:${SlotId}`;
      description: string;
    }>
  >
>;

export const ALLOWED_CAPABILITIES: readonly AllowedCapability[];
export const RESTRICTED_CAPABILITIES: readonly RestrictedCapability[];
export const BUILTIN_PLUGINS: readonly BuiltinPluginDescriptor[];

export function hasDisallowedMarkup(value: string): boolean;
export function validatePluginManifest(manifest: unknown): ManifestValidationResult;
export function attenuateManifest(
  manifest: unknown,
  hostGrantedCapabilities: Iterable<string>
): ManifestAttenuationResult;
export function extractManifestPreview(source: string): ManifestPreviewResult;
export function authorizePluginCall(input: {
  manifest: unknown;
  capability: string;
}): CapabilityAuthResult;
export function validateSlotPatch(input: {
  slotId: string;
  patch: unknown;
  manifest: unknown;
}): SlotPatchValidationResult;
export function validateEditProposal(input: {
  proposal: unknown;
  manifest: unknown;
}): EditProposalValidationResult;
