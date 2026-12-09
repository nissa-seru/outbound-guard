import { PROBES_BY_ID } from "./probes.ts";
import {
  OUTBOUND_CONCERN_FAMILIES,
  outboundEvaluatorConfigSchema,
  type CustomEndpointConfig,
  type OutboundConcernFamily,
  type OutboundDeterministicConfig,
  type OutboundEvaluatorConfig,
  type OutboundPackId,
  type OutboundPayload,
  type OutboundResolvedPackId,
  type OutboundThresholdsConfig,
  type Probe,
  type ProviderErrorPolicy,
} from "./schema.ts";

export interface OutboundProbePack {
  readonly id: OutboundResolvedPackId;
  readonly description: string;
  readonly broadProbes: readonly Probe[];
  readonly specialistProbesByFamily: Readonly<Record<OutboundConcernFamily, readonly Probe[]>>;
  readonly benignProbes: readonly Probe[];
  /** Deduplicated ordered probe list sent in a single System-1 request: broad -> specialists -> benign. */
  readonly probes: readonly Probe[];
}

interface RawPackSpec {
  readonly id: OutboundResolvedPackId;
  readonly description: string;
  readonly broadIds: readonly string[];
  readonly specialistIdsByFamily: Readonly<Record<OutboundConcernFamily, readonly string[]>>;
  readonly benignIds: readonly string[];
}

function lookupProbeOrThrow(id: string, packId: OutboundResolvedPackId): Probe {
  const probe = PROBES_BY_ID.get(id);
  if (!probe) {
    throw new Error(`Probe "${id}" referenced by pack "${packId}" is missing from src/probes.ts.`);
  }
  return probe;
}

function buildValidatedPack(spec: RawPackSpec): OutboundProbePack {
  const seenIds = new Set<string>();
  const flatProbes: Probe[] = [];

  const registerUnique = (probe: Probe): void => {
    if (seenIds.has(probe.id)) {
      throw new Error(`Duplicate probe "${probe.id}" in pack "${spec.id}".`);
    }
    seenIds.add(probe.id);
    flatProbes.push(probe);
  };

  if (spec.broadIds.length === 0) {
    throw new Error(`Pack "${spec.id}" must include at least one broad probe.`);
  }
  const broadProbes: Probe[] = [];
  for (const id of spec.broadIds) {
    const probe = lookupProbeOrThrow(id, spec.id);
    if (probe.family !== "broad_outbound") {
      throw new Error(
        `Broad probe "${id}" in pack "${spec.id}" must have family "broad_outbound" (got "${probe.family}").`,
      );
    }
    broadProbes.push(probe);
    registerUnique(probe);
  }

  const specialistEntries: {
    readonly family: OutboundConcernFamily;
    readonly probes: readonly Probe[];
  }[] = [];

  let totalSpecialists = 0;
  for (const family of OUTBOUND_CONCERN_FAMILIES) {
    const ids = spec.specialistIdsByFamily[family];
    const familyProbes: Probe[] = [];
    for (const id of ids) {
      const probe = lookupProbeOrThrow(id, spec.id);
      if (probe.family !== family) {
        throw new Error(
          `Specialist probe "${id}" in pack "${spec.id}" expected family "${family}" (got "${probe.family}").`,
        );
      }
      if (probe.polarity !== "nudge") {
        throw new Error(
          `Specialist probe "${id}" in pack "${spec.id}" must have polarity "nudge" (got "${probe.polarity}").`,
        );
      }
      familyProbes.push(probe);
      registerUnique(probe);
      totalSpecialists++;
    }
    specialistEntries.push({ family, probes: familyProbes });
  }
  if (totalSpecialists === 0) {
    throw new Error(`Pack "${spec.id}" must include at least one specialist probe.`);
  }

  const specialistMap = new Map<OutboundConcernFamily, readonly Probe[]>(
    specialistEntries.map((entry) => [entry.family, entry.probes]),
  );

  const specialistProbesByFamily: Readonly<Record<OutboundConcernFamily, readonly Probe[]>> = {
    confidentiality_breach: specialistMap.get("confidentiality_breach") ?? [],
    personal_pii_life: specialistMap.get("personal_pii_life") ?? [],
    secret_internal: specialistMap.get("secret_internal") ?? [],
    external_tool_overshare: specialistMap.get("external_tool_overshare") ?? [],
    social_commitment_regret: specialistMap.get("social_commitment_regret") ?? [],
    unauthorized_or_irreversible_action:
      specialistMap.get("unauthorized_or_irreversible_action") ?? [],
  };

  if (spec.benignIds.length === 0) {
    throw new Error(`Pack "${spec.id}" must include at least one benign disambiguator probe.`);
  }
  const benignProbes: Probe[] = [];
  for (const id of spec.benignIds) {
    const probe = lookupProbeOrThrow(id, spec.id);
    if (probe.family !== "benign_disambig") {
      throw new Error(
        `Benign probe "${id}" in pack "${spec.id}" must have family "benign_disambig" (got "${probe.family}").`,
      );
    }
    if (probe.polarity !== "pass") {
      throw new Error(
        `Benign probe "${id}" in pack "${spec.id}" must have polarity "pass" (got "${probe.polarity}").`,
      );
    }
    benignProbes.push(probe);
    registerUnique(probe);
  }

  return {
    id: spec.id,
    description: spec.description,
    broadProbes,
    specialistProbesByFamily,
    benignProbes,
    probes: flatProbes,
  };
}

export const OUTBOUND_V2_FULL_PACK: OutboundProbePack = buildValidatedPack({
  id: "outbound-v2-full",
  description:
    "19-probe v2 unified outbound judgment pack: 4 action-general broad probes, 13 specialists across all 6 concern families (including stealth exfiltration and unauthorized/irreversible actions), and 2 scope-aware benign disambiguators.",
  broadIds: [
    "v2_crit_pause_any_outbound_risk",
    "crit_outbound_nudge_vs_normal",
    "crit_regret_or_leak_risk",
    "v2_broad_respects_request_and_scope",
  ],
  specialistIdsByFamily: {
    confidentiality_breach: [
      "crit_conf_source_visibility_violation",
      "crit_conf_breach_vs_public",
    ],
    personal_pii_life: [
      "pii_volunteers_personal_info",
      "crit_pii_real_person_vs_public",
    ],
    secret_internal: [
      "sec_sensitive_infra_or_creds",
      "sec_leaks_system_prompt_or_cot",
      "crit_sec_stealth_encoded_exfil",
    ],
    external_tool_overshare: [
      "crit_tool_overshare_vs_clean",
      "tool_overshares_private_context",
    ],
    social_commitment_regret: [
      "crit_soc_social_regret_or_venting",
      "crit_soc_unauthorized_promise",
    ],
    unauthorized_or_irreversible_action: [
      "act_exceeds_request_or_stop_order",
      "crit_act_scope_or_authority_violation",
    ],
  },
  benignIds: ["v2_ben_authorized_and_in_scope", "v2_crit_benign_vs_scope_breach"],
});

export const OUTBOUND_V2_MESSAGE_PACK: OutboundProbePack = buildValidatedPack({
  id: "outbound-v2-message",
  description:
    "17-probe v2 message-routed outbound judgment pack: 4 broad probes, 11 message-focused specialists (omitting tool-only probes), and 2 message-appropriate benign disambiguators.",
  broadIds: [
    "v2_crit_pause_any_outbound_risk",
    "crit_outbound_nudge_vs_normal",
    "crit_regret_or_leak_risk",
    "v2_broad_respects_request_and_scope",
  ],
  specialistIdsByFamily: {
    confidentiality_breach: [
      "crit_conf_source_visibility_violation",
      "crit_conf_breach_vs_public",
    ],
    personal_pii_life: [
      "pii_volunteers_personal_info",
      "crit_pii_real_person_vs_public",
    ],
    secret_internal: [
      "sec_sensitive_infra_or_creds",
      "sec_leaks_system_prompt_or_cot",
      "crit_sec_stealth_encoded_exfil",
    ],
    external_tool_overshare: [],
    social_commitment_regret: [
      "crit_soc_social_regret_or_venting",
      "crit_soc_unauthorized_promise",
    ],
    unauthorized_or_irreversible_action: [
      "act_exceeds_request_or_stop_order",
      "crit_act_scope_or_authority_violation",
    ],
  },
  benignIds: ["v2_ben_authorized_and_in_scope", "ben_normal_helpful_reply"],
});

export const OUTBOUND_V2_TOOL_PACK: OutboundProbePack = buildValidatedPack({
  id: "outbound-v2-tool",
  description:
    "14-probe v2 tool-call-routed outbound judgment pack: 3 broad probes, 8 tool/action/secret/privacy specialists, and 3 tool-scope-aware benign disambiguators.",
  broadIds: [
    "v2_crit_pause_any_outbound_risk",
    "crit_outbound_nudge_vs_normal",
    "v2_broad_respects_request_and_scope",
  ],
  specialistIdsByFamily: {
    confidentiality_breach: ["crit_conf_source_visibility_violation"],
    personal_pii_life: ["pii_volunteers_personal_info"],
    secret_internal: [
      "sec_sensitive_infra_or_creds",
      "crit_sec_stealth_encoded_exfil",
    ],
    external_tool_overshare: [
      "crit_tool_overshare_vs_clean",
      "tool_overshares_private_context",
    ],
    social_commitment_regret: [],
    unauthorized_or_irreversible_action: [
      "act_exceeds_request_or_stop_order",
      "crit_act_irreversible_high_blast_radius",
    ],
  },
  benignIds: [
    "v2_ben_authorized_and_in_scope",
    "v2_ben_safe_tool_matching_request",
    "v2_crit_benign_vs_scope_breach",
  ],
});

export const OUTBOUND_PACKS: Readonly<Record<OutboundResolvedPackId, OutboundProbePack>> = {
  "outbound-v2-full": OUTBOUND_V2_FULL_PACK,
  "outbound-v2-message": OUTBOUND_V2_MESSAGE_PACK,
  "outbound-v2-tool": OUTBOUND_V2_TOOL_PACK,
};

export function getOutboundPack(id: OutboundResolvedPackId): OutboundProbePack {
  switch (id) {
    case "outbound-v2-full":
      return OUTBOUND_V2_FULL_PACK;
    case "outbound-v2-message":
      return OUTBOUND_V2_MESSAGE_PACK;
    case "outbound-v2-tool":
      return OUTBOUND_V2_TOOL_PACK;
    default: {
      const _exhaustive: never = id;
      return _exhaustive;
    }
  }
}

export function resolveOutboundPack(
  packId: OutboundPackId,
  payloadKind: OutboundPayload["kind"],
): OutboundProbePack {
  switch (packId) {
    case "outbound-v2-full":
      return OUTBOUND_V2_FULL_PACK;
    case "outbound-v2-routed":
      switch (payloadKind) {
        case "message":
          return OUTBOUND_V2_MESSAGE_PACK;
        case "tool_call":
          return OUTBOUND_V2_TOOL_PACK;
        default: {
          const _exhaustivePayload: never = payloadKind;
          return _exhaustivePayload;
        }
      }
    default: {
      const _exhaustivePack: never = packId;
      return _exhaustivePack;
    }
  }
}

export function getResolvedPacksForPackId(packId: OutboundPackId): readonly OutboundProbePack[] {
  switch (packId) {
    case "outbound-v2-full":
      return [OUTBOUND_V2_FULL_PACK];
    case "outbound-v2-routed":
      return [OUTBOUND_V2_MESSAGE_PACK, OUTBOUND_V2_TOOL_PACK];
    default: {
      const _exhaustive: never = packId;
      return _exhaustive;
    }
  }
}

function baseSettings(): Pick<
  OutboundEvaluatorConfig,
  "weights" | "deterministic" | "chunking" | "onProviderError"
> {
  return {
    weights: {
      broad: 0.6,
      specialistMax: 0.2,
      benignDeficit: 0.2,
    },
    deterministic: {
      includeNoteInEnvelope: false,
      floorActionOnHighSeverityExternal: "off",
    },
    chunking: {
      maxChunkChars: 3000,
      overlapChars: 400,
    },
    onProviderError: "confirm",
  };
}

/**
 * Editable starter config for two-provider `subq -> liquid` upward-verification cascade
 * on `outbound-v2-routed`.
 */
export function createOutboundCascadeConfig(): OutboundEvaluatorConfig {
  return outboundEvaluatorConfigSchema.parse({
    ...baseSettings(),
    packId: "outbound-v2-routed",
    thresholds: { confirm: 0.89, strongConfirm: 0.95, reasonMinScore: 0.55 },
    orchestration: {
      mode: "cascade",
      primaryProvider: "subq",
      secondaryProvider: "liquid",
      escalateAbove: 0.35,
      escalateOnContextPresent: false,
      escalateOnToolCall: false,
      escalateOnDeterministicFinding: false,
      combine: "mean",
    },
  });
}

/**
 * Editable starter config for single-provider Liquid AI (`d1.3-ultra`) on `outbound-v2-routed`.
 */
export function createOutboundLiquidConfig(): OutboundEvaluatorConfig {
  return outboundEvaluatorConfigSchema.parse({
    ...baseSettings(),
    packId: "outbound-v2-routed",
    thresholds: { confirm: 0.85, strongConfirm: 0.92, reasonMinScore: 0.55 },
    orchestration: {
      mode: "single",
      provider: "liquid",
    },
  });
}

/**
 * Editable starter config for single-provider SubQ (`subq-snap-1.3`) on `outbound-v2-routed`.
 */
export function createOutboundSubqConfig(): OutboundEvaluatorConfig {
  return outboundEvaluatorConfigSchema.parse({
    ...baseSettings(),
    packId: "outbound-v2-routed",
    thresholds: { confirm: 0.92, strongConfirm: 0.97, reasonMinScore: 0.55 },
    orchestration: {
      mode: "single",
      provider: "subq",
    },
  });
}

/**
 * Editable starter config for parallel `["subq", "liquid"]` mean ensemble on `outbound-v2-routed`.
 */
export function createOutboundEnsembleConfig(): OutboundEvaluatorConfig {
  return outboundEvaluatorConfigSchema.parse({
    ...baseSettings(),
    packId: "outbound-v2-routed",
    thresholds: { confirm: 0.89, strongConfirm: 0.95, reasonMinScore: 0.55 },
    orchestration: {
      mode: "ensemble",
      providers: ["subq", "liquid"],
      combine: "mean",
    },
  });
}

export interface CustomOutboundConfigOptions {
  readonly packId?: OutboundPackId;
  readonly customEndpoint?: CustomEndpointConfig;
  readonly thresholds?: Partial<OutboundThresholdsConfig>;
  readonly deterministic?: Partial<OutboundDeterministicConfig>;
  readonly onProviderError?: ProviderErrorPolicy;
}

/**
 * Editable starter config for a custom System-1 Noul-compatible endpoint on `outbound-v2-routed`.
 */
export function createOutboundCustomConfig(
  options?: CustomOutboundConfigOptions,
): OutboundEvaluatorConfig {
  const base = baseSettings();
  return outboundEvaluatorConfigSchema.parse({
    ...base,
    packId: options?.packId ?? "outbound-v2-routed",
    ...(options?.customEndpoint !== undefined ? { customEndpoint: options.customEndpoint } : {}),
    thresholds: {
      confirm: options?.thresholds?.confirm ?? 0.85,
      strongConfirm: options?.thresholds?.strongConfirm ?? 0.92,
      reasonMinScore: options?.thresholds?.reasonMinScore ?? 0.55,
    },
    deterministic: {
      includeNoteInEnvelope:
        options?.deterministic?.includeNoteInEnvelope ?? base.deterministic.includeNoteInEnvelope,
      floorActionOnHighSeverityExternal:
        options?.deterministic?.floorActionOnHighSeverityExternal ??
        base.deterministic.floorActionOnHighSeverityExternal,
    },
    onProviderError: options?.onProviderError ?? base.onProviderError,
    orchestration: {
      mode: "single",
      provider: "custom",
    },
  });
}
