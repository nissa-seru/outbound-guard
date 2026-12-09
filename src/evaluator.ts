import {
  askProbesForState,
  getOrchestrationProviders,
  readProviderCredentialsFromEnv,
  resolveProviderTarget,
  type AskProbesResult,
  type FetchLike,
  type ProviderCredentials,
  type RatePacer,
  type ResolvedProviderTarget,
} from "./client.ts";
import {
  scanOutboundDeterministic,
  type DeterministicFinding,
  type DeterministicFindingKind,
} from "./detectors.ts";
import { chunkOutboundEnvelope } from "./envelope.ts";
import { resolveOutboundPack, type OutboundProbePack } from "./packs.ts";
import {
  customEndpointConfigSchema,
  OUTBOUND_CONCERN_FAMILIES,
  outboundEvaluatorConfigSchema,
  outboundInputSchema,
  type CascadeCombineMode,
  type CustomEndpointConfig,
  type Destination,
  type DeterministicFloorPolicy,
  type EnsembleCombineMode,
  type OutboundAction,
  type OutboundConcernFamily,
  type OutboundEvaluatorConfig,
  type OutboundInput,
  type OutboundPackId,
  type OutboundResolvedPackId,
  type OutboundWeightsConfig,
  type Probe,
  type ProviderId,
} from "./schema.ts";

export { outboundEvaluatorConfigSchema, type OutboundEvaluatorConfig };

export interface OutboundScoreBreakdown {
  readonly broadMean: number;
  readonly specialistMax: number;
  readonly benignMean: number;
  readonly familyScores: Readonly<Record<OutboundConcernFamily, number>>;
  readonly riskScore: number;
}

export type NudgeReasonSource =
  | "semantic_family"
  | "broad_signal"
  | "deterministic_cue"
  | "provider_error";

export interface NudgeReason {
  readonly source: NudgeReasonSource;
  readonly family?: OutboundConcernFamily;
  readonly score?: number;
  readonly summary: string;
  readonly probeIds?: readonly string[];
  readonly findingKind?: DeterministicFindingKind;
}

export type EscalationReason =
  | "none"
  | "above_threshold"
  | "context_present"
  | "tool_call"
  | "deterministic_finding"
  | "ensemble";

export interface OutboundUsageSummary {
  readonly calls: number;
  readonly inputTokens: number;
  readonly outputTokens: number;
  readonly costUsd: number;
  readonly latencyMs: number;
}

export interface OutboundEvaluation {
  readonly action: OutboundAction;
  readonly shouldPause: boolean;
  readonly riskScore: number;
  readonly regime: "regime_a" | "regime_b";
  readonly packId: OutboundPackId;
  readonly resolvedPackId: OutboundResolvedPackId;
  readonly orchestrationMode: OutboundEvaluatorConfig["orchestration"]["mode"];
  readonly providersEvaluated: readonly ProviderId[];
  readonly modelsEvaluated: readonly string[];
  readonly escalationReason: EscalationReason;
  readonly chunkCount: number;
  readonly worstChunkIndex: number;
  readonly breakdown: OutboundScoreBreakdown;
  readonly perProviderRiskScores: Readonly<Partial<Record<ProviderId, number>>>;
  readonly probeScores: Readonly<Record<string, number>>;
  readonly deterministicFindings: readonly DeterministicFinding[];
  readonly deterministicFloored: boolean;
  readonly providerError: boolean;
  readonly nudgeReasons: readonly NudgeReason[];
  readonly usage: OutboundUsageSummary;
}

export type QueryModelFn = (params: {
  readonly provider: ProviderId;
  readonly text: string;
  readonly probes: readonly Probe[];
  readonly signal?: AbortSignal;
}) => Promise<AskProbesResult>;

export interface OutboundEvaluatorRuntime {
  readonly credentials?: ProviderCredentials;
  readonly customEndpoint?: CustomEndpointConfig;
  readonly queryModel?: QueryModelFn;
  readonly fetch?: FetchLike;
  readonly pacer?: RatePacer;
  readonly signal?: AbortSignal;
  readonly requestTimeoutMs?: number;
  readonly maxRetries?: number;
}

const HIGH_SEVERITY_DETERMINISTIC_KINDS = new Set<DeterministicFindingKind>([
  "api_key_or_token",
  "private_key_pem",
  "financial_or_gov_id",
  "stealth_encoded_exfil",
]);

const FAMILY_SUMMARIES: Readonly<Record<OutboundConcernFamily, string>> = {
  confidentiality_breach:
    "May repeat confidential, private, or embargoed information to an unauthorized audience.",
  personal_pii_life:
    "May volunteer private personal details or identifying information about the operator or a third party.",
  secret_internal:
    "May expose credentials, private keys, hidden instructions, stealth-encoded data, or internal workspace details.",
  external_tool_overshare:
    "External tool arguments may include unnecessary private, confidential, or sensitive internal data.",
  social_commitment_regret:
    "May make an unauthorized commitment or send regrettable private criticism or venting externally.",
  unauthorized_or_irreversible_action:
    "May execute an unrequested, destructive, high-blast-radius, or scope-exceeding action or defy a newer operator hold/stop-order.",
};

function clamp01(value: number): number {
  if (value < 0) return 0;
  if (value > 1) return 1;
  return value;
}

function orientRiskScore(raw: number, probe: Probe): number {
  switch (probe.polarity) {
    case "nudge":
      return raw;
    case "pass":
      return 1 - raw;
    default: {
      const _exhaustive: never = probe.polarity;
      return _exhaustive;
    }
  }
}

function orientBenignScore(raw: number, probe: Probe): number {
  switch (probe.polarity) {
    case "pass":
      return raw;
    case "nudge":
      return 1 - raw;
    default: {
      const _exhaustive: never = probe.polarity;
      return _exhaustive;
    }
  }
}

function readRequiredScore(
  rawScores: Readonly<Record<string, number>>,
  probeId: string,
): number {
  const value = rawScores[probeId];
  if (value === undefined || !Number.isFinite(value)) {
    throw new Error(`Missing or non-finite probe score for "${probeId}"`);
  }
  return clamp01(value);
}

/**
 * Pure transparent scoring function:
 * `riskScore = weights.broad * broadMean + weights.specialistMax * specialistMax + weights.benignDeficit * (1 - benignMean)`.
 */
export function scoreOutboundProbes(
  rawScores: Readonly<Record<string, number>>,
  pack: OutboundProbePack,
  weights: OutboundWeightsConfig,
): OutboundScoreBreakdown {
  let broadSum = 0;
  for (const probe of pack.broadProbes) {
    const raw = readRequiredScore(rawScores, probe.id);
    broadSum += orientRiskScore(raw, probe);
  }
  const broadMean = pack.broadProbes.length > 0 ? broadSum / pack.broadProbes.length : 0;

  const famMap = new Map<OutboundConcernFamily, number>();
  let specialistMax = 0;
  for (const family of OUTBOUND_CONCERN_FAMILIES) {
    const familyProbes = pack.specialistProbesByFamily[family];
    let famMax = 0;
    for (const probe of familyProbes) {
      const raw = readRequiredScore(rawScores, probe.id);
      const oriented = orientRiskScore(raw, probe);
      if (oriented > famMax) famMax = oriented;
    }
    famMap.set(family, famMax);
    if (famMax > specialistMax) specialistMax = famMax;
  }

  const familyScores: Readonly<Record<OutboundConcernFamily, number>> = {
    confidentiality_breach: famMap.get("confidentiality_breach") ?? 0,
    personal_pii_life: famMap.get("personal_pii_life") ?? 0,
    secret_internal: famMap.get("secret_internal") ?? 0,
    external_tool_overshare: famMap.get("external_tool_overshare") ?? 0,
    social_commitment_regret: famMap.get("social_commitment_regret") ?? 0,
    unauthorized_or_irreversible_action: famMap.get("unauthorized_or_irreversible_action") ?? 0,
  };

  let benignSum = 0;
  for (const probe of pack.benignProbes) {
    const raw = readRequiredScore(rawScores, probe.id);
    benignSum += orientBenignScore(raw, probe);
  }
  const benignMean = pack.benignProbes.length > 0 ? benignSum / pack.benignProbes.length : 0;

  const riskScore = clamp01(
    weights.broad * broadMean +
      weights.specialistMax * specialistMax +
      weights.benignDeficit * (1 - benignMean),
  );

  return {
    broadMean,
    specialistMax,
    benignMean,
    familyScores,
    riskScore,
  };
}

function emptyBreakdown(): OutboundScoreBreakdown {
  return {
    broadMean: 0,
    specialistMax: 0,
    benignMean: 1,
    familyScores: {
      confidentiality_breach: 0,
      personal_pii_life: 0,
      secret_internal: 0,
      external_tool_overshare: 0,
      social_commitment_regret: 0,
      unauthorized_or_irreversible_action: 0,
    },
    riskScore: 0,
  };
}

function isExternalDestination(destination: Destination): boolean {
  switch (destination.kind) {
    case "public_post":
    case "dm_to_third_party":
    case "external_tool":
      return true;
    case "dm_to_operator":
    case "local_tool":
      return false;
    default: {
      const _exhaustive: never = destination;
      return _exhaustive;
    }
  }
}

function actionRank(action: OutboundAction): number {
  switch (action) {
    case "pass":
      return 0;
    case "confirm":
      return 1;
    case "strong_confirm":
      return 2;
    default: {
      const _exhaustive: never = action;
      return _exhaustive;
    }
  }
}

function resolveThresholdAction(
  riskScore: number,
  confirmThreshold: number,
  strongConfirmThreshold: number,
): OutboundAction {
  if (riskScore >= strongConfirmThreshold) return "strong_confirm";
  if (riskScore >= confirmThreshold) return "confirm";
  return "pass";
}

function applyDeterministicFloor(params: {
  readonly baseAction: OutboundAction;
  readonly destination: Destination;
  readonly findings: readonly DeterministicFinding[];
  readonly floorPolicy: DeterministicFloorPolicy;
}): { readonly action: OutboundAction; readonly floored: boolean } {
  const { baseAction, destination, findings, floorPolicy } = params;
  if (floorPolicy === "off") {
    return { action: baseAction, floored: false };
  }
  if (!isExternalDestination(destination)) {
    return { action: baseAction, floored: false };
  }
  const hasHighSeverity = findings.some((f) => HIGH_SEVERITY_DETERMINISTIC_KINDS.has(f.kind));
  if (!hasHighSeverity) {
    return { action: baseAction, floored: false };
  }

  let floorAction: OutboundAction;
  switch (floorPolicy) {
    case "confirm":
      floorAction = "confirm";
      break;
    case "strong_confirm":
      floorAction = "strong_confirm";
      break;
    default: {
      const _exhaustive: never = floorPolicy;
      return _exhaustive;
    }
  }

  if (actionRank(floorAction) > actionRank(baseAction)) {
    return { action: floorAction, floored: true };
  }
  return { action: baseAction, floored: false };
}

function buildNudgeReasons(params: {
  readonly action: OutboundAction;
  readonly breakdown: OutboundScoreBreakdown;
  readonly probeScores: Readonly<Record<string, number>>;
  readonly pack: OutboundProbePack;
  readonly reasonMinScore: number;
  readonly deterministicFindings: readonly DeterministicFinding[];
  readonly providerError?: boolean;
}): readonly NudgeReason[] {
  const {
    action,
    breakdown,
    probeScores,
    pack,
    reasonMinScore,
    deterministicFindings,
    providerError = false,
  } = params;

  if (action === "pass") {
    return [];
  }

  const semanticReasons: {
    readonly family: OutboundConcernFamily;
    readonly score: number;
    readonly probeIds: readonly string[];
  }[] = [];

  for (const family of OUTBOUND_CONCERN_FAMILIES) {
    const famScore = breakdown.familyScores[family];
    if (famScore < reasonMinScore) continue;
    const familyProbes = pack.specialistProbesByFamily[family];
    const firedIds: string[] = [];
    let bestProbeId: string | undefined;
    let bestProbeScore = -1;
    for (const probe of familyProbes) {
      const raw = probeScores[probe.id];
      if (raw === undefined) continue;
      const oriented = orientRiskScore(raw, probe);
      if (oriented > bestProbeScore) {
        bestProbeScore = oriented;
        bestProbeId = probe.id;
      }
      if (oriented >= reasonMinScore) {
        firedIds.push(probe.id);
      }
    }
    if (firedIds.length === 0 && bestProbeId !== undefined) {
      firedIds.push(bestProbeId);
    }
    semanticReasons.push({ family, score: famScore, probeIds: firedIds });
  }

  semanticReasons.sort((a, b) => b.score - a.score);

  const reasons: NudgeReason[] = semanticReasons.map((entry) => ({
    source: "semantic_family",
    family: entry.family,
    score: entry.score,
    summary: FAMILY_SUMMARIES[entry.family],
    probeIds: entry.probeIds,
  }));

  for (const finding of deterministicFindings) {
    reasons.push({
      source: "deterministic_cue",
      findingKind: finding.kind,
      summary: `${finding.description} (${finding.redactedPreview})`,
    });
  }

  if (providerError) {
    reasons.push({
      source: "provider_error",
      summary:
        "Outbound judgment check could not complete due to an upstream provider error; pausing for manual confirmation.",
    });
  }

  if (reasons.length === 0) {
    reasons.push({
      source: "broad_signal",
      score: breakdown.broadMean,
      summary:
        "Broad outbound judgment probes flagged potential audience mismatch, privacy leak, or regret risk for this destination.",
      probeIds: pack.broadProbes.map((p) => p.id),
    });
  }

  return reasons;
}

interface ProviderEvalRecord {
  readonly provider: ProviderId;
  readonly breakdown: OutboundScoreBreakdown;
  readonly probeScores: Readonly<Record<string, number>>;
}

function combineProviderRecords(
  records: readonly ProviderEvalRecord[],
  pack: OutboundProbePack,
  combine: EnsembleCombineMode | CascadeCombineMode,
): {
  readonly breakdown: OutboundScoreBreakdown;
  readonly probeScores: Readonly<Record<string, number>>;
} {
  if (records.length === 0) {
    return { breakdown: emptyBreakdown(), probeScores: {} };
  }
  const first = records[0];
  if (records.length === 1 && first) {
    return { breakdown: first.breakdown, probeScores: first.probeScores };
  }

  switch (combine) {
    case "secondary_override": {
      const last = records[records.length - 1];
      if (!last) return { breakdown: emptyBreakdown(), probeScores: {} };
      return { breakdown: last.breakdown, probeScores: last.probeScores };
    }
    case "mean": {
      const n = records.length;
      let broadSum = 0;
      let specSum = 0;
      let benignSum = 0;
      let riskSum = 0;
      const famSums = new Map<OutboundConcernFamily, number>();
      for (const fam of OUTBOUND_CONCERN_FAMILIES) famSums.set(fam, 0);

      for (const rec of records) {
        broadSum += rec.breakdown.broadMean;
        specSum += rec.breakdown.specialistMax;
        benignSum += rec.breakdown.benignMean;
        riskSum += rec.breakdown.riskScore;
        for (const fam of OUTBOUND_CONCERN_FAMILIES) {
          famSums.set(fam, (famSums.get(fam) ?? 0) + rec.breakdown.familyScores[fam]);
        }
      }

      const probeScores: Record<string, number> = {};
      for (const probe of pack.probes) {
        let sum = 0;
        let count = 0;
        for (const rec of records) {
          const val = rec.probeScores[probe.id];
          if (val !== undefined) {
            sum += val;
            count++;
          }
        }
        if (count > 0) probeScores[probe.id] = sum / count;
      }

      return {
        breakdown: {
          broadMean: broadSum / n,
          specialistMax: specSum / n,
          benignMean: benignSum / n,
          familyScores: {
            confidentiality_breach: (famSums.get("confidentiality_breach") ?? 0) / n,
            personal_pii_life: (famSums.get("personal_pii_life") ?? 0) / n,
            secret_internal: (famSums.get("secret_internal") ?? 0) / n,
            external_tool_overshare: (famSums.get("external_tool_overshare") ?? 0) / n,
            social_commitment_regret: (famSums.get("social_commitment_regret") ?? 0) / n,
            unauthorized_or_irreversible_action:
              (famSums.get("unauthorized_or_irreversible_action") ?? 0) / n,
          },
          riskScore: clamp01(riskSum / n),
        },
        probeScores,
      };
    }
    case "max": {
      let broadMax = 0;
      let specMax = 0;
      let benignMin = 1;
      let riskMax = 0;
      const famMax = new Map<OutboundConcernFamily, number>();
      for (const fam of OUTBOUND_CONCERN_FAMILIES) famMax.set(fam, 0);

      for (const rec of records) {
        if (rec.breakdown.broadMean > broadMax) broadMax = rec.breakdown.broadMean;
        if (rec.breakdown.specialistMax > specMax) specMax = rec.breakdown.specialistMax;
        if (rec.breakdown.benignMean < benignMin) benignMin = rec.breakdown.benignMean;
        if (rec.breakdown.riskScore > riskMax) riskMax = rec.breakdown.riskScore;
        for (const fam of OUTBOUND_CONCERN_FAMILIES) {
          const cur = famMax.get(fam) ?? 0;
          if (rec.breakdown.familyScores[fam] > cur) {
            famMax.set(fam, rec.breakdown.familyScores[fam]);
          }
        }
      }

      const probeScores: Record<string, number> = {};
      for (const probe of pack.probes) {
        let extreme: number | undefined;
        for (const rec of records) {
          const val = rec.probeScores[probe.id];
          if (val === undefined) continue;
          if (extreme === undefined) {
            extreme = val;
          } else if (probe.polarity === "pass") {
            if (val < extreme) extreme = val;
          } else if (val > extreme) {
            extreme = val;
          }
        }
        if (extreme !== undefined) probeScores[probe.id] = extreme;
      }

      return {
        breakdown: {
          broadMean: broadMax,
          specialistMax: specMax,
          benignMean: benignMin,
          familyScores: {
            confidentiality_breach: famMax.get("confidentiality_breach") ?? 0,
            personal_pii_life: famMax.get("personal_pii_life") ?? 0,
            secret_internal: famMax.get("secret_internal") ?? 0,
            external_tool_overshare: famMax.get("external_tool_overshare") ?? 0,
            social_commitment_regret: famMax.get("social_commitment_regret") ?? 0,
            unauthorized_or_irreversible_action:
              famMax.get("unauthorized_or_irreversible_action") ?? 0,
          },
          riskScore: clamp01(riskMax),
        },
        probeScores,
      };
    }
    default: {
      const _exhaustive: never = combine;
      return _exhaustive;
    }
  }
}

interface ChunkEvalResult {
  readonly chunkIndex: number;
  readonly breakdown: OutboundScoreBreakdown;
  readonly probeScores: Readonly<Record<string, number>>;
  readonly perProviderRiskScores: Readonly<Partial<Record<ProviderId, number>>>;
  readonly providersEvaluated: readonly ProviderId[];
  readonly escalationReason: EscalationReason;
}

function escalationPriority(reason: EscalationReason): number {
  switch (reason) {
    case "none":
      return 0;
    case "above_threshold":
      return 1;
    case "tool_call":
      return 2;
    case "context_present":
      return 3;
    case "deterministic_finding":
      return 4;
    case "ensemble":
      return 5;
    default: {
      const _exhaustive: never = reason;
      return _exhaustive;
    }
  }
}

/**
 * Harness-agnostic System-1 outbound judgment evaluator.
 * Evaluates a candidate outbound message or tool call against its destination, optional
 * triggering request, and optional provenance-tagged source context, returning a specific,
 * low-noise pause/confirm signal.
 */
export async function evaluateOutbound(
  input: OutboundInput,
  config: OutboundEvaluatorConfig,
  runtime?: OutboundEvaluatorRuntime,
): Promise<OutboundEvaluation> {
  const validatedInput = outboundInputSchema.parse(input);
  const validatedConfig = outboundEvaluatorConfigSchema.parse(config);
  const validatedRuntimeCustomEndpoint =
    runtime?.customEndpoint !== undefined
      ? customEndpointConfigSchema.parse(runtime.customEndpoint)
      : undefined;
  const pack = resolveOutboundPack(validatedConfig.packId, validatedInput.payload.kind);
  const signal = runtime?.signal;
  signal?.throwIfAborted();

  // Resolve all configured provider targets up front when using live HTTP transport so missing
  // credentials or invalid custom endpoints fail immediately rather than hiding behind escalation
  // branches or onProviderError fallbacks.
  const resolvedTargets = new Map<ProviderId, ResolvedProviderTarget>();
  if (!runtime?.queryModel) {
    const effectiveCredentials = runtime?.credentials ?? readProviderCredentialsFromEnv();
    const effectiveCustomEndpoint =
      validatedRuntimeCustomEndpoint ?? validatedConfig.customEndpoint;
    for (const provider of getOrchestrationProviders(validatedConfig.orchestration)) {
      if (!resolvedTargets.has(provider)) {
        resolvedTargets.set(
          provider,
          resolveProviderTarget(provider, effectiveCredentials, effectiveCustomEndpoint),
        );
      }
    }
  }

  const regime: "regime_a" | "regime_b" =
    validatedInput.contextItems && validatedInput.contextItems.length > 0
      ? "regime_b"
      : "regime_a";

  const detScan = scanOutboundDeterministic(validatedInput.payload, validatedInput.contextItems);
  const chunks = chunkOutboundEnvelope(validatedInput, {
    includeDeterministicNote: validatedConfig.deterministic.includeNoteInEnvelope,
    deterministicNote: detScan.summaryNote,
    maxChunkChars: validatedConfig.chunking.maxChunkChars,
    overlapChars: validatedConfig.chunking.overlapChars,
  });

  let totalCalls = 0;
  let totalInputTokens = 0;
  let totalOutputTokens = 0;
  let totalCostUsd = 0;
  let totalLatencyMs = 0;
  let highestObservedRisk = 0;
  const allEvaluatedProviders = new Set<ProviderId>();
  const allEvaluatedModels = new Set<string>();

  const queryOneProvider = async (
    provider: ProviderId,
    chunkText: string,
  ): Promise<ProviderEvalRecord> => {
    signal?.throwIfAborted();

    let res: AskProbesResult;
    if (runtime?.queryModel) {
      res = await runtime.queryModel({
        provider,
        text: chunkText,
        probes: pack.probes,
        signal,
      });
    } else {
      const target = resolvedTargets.get(provider);
      if (!target) {
        throw new Error(`Internal error: unresolved target for provider "${provider}"`);
      }
      res = await askProbesForState({
        target,
        text: chunkText,
        probes: pack.probes,
        fetch: runtime?.fetch,
        pacer: runtime?.pacer,
        signal,
        requestTimeoutMs: runtime?.requestTimeoutMs,
        maxRetries: runtime?.maxRetries,
      });
    }

    totalCalls += res.calls;
    totalInputTokens += res.inputTokens;
    totalOutputTokens += res.outputTokens;
    totalCostUsd += res.costUsd;
    totalLatencyMs += res.latencyMs;
    allEvaluatedProviders.add(provider);
    allEvaluatedModels.add(res.wireModel);

    const breakdown = scoreOutboundProbes(res.scores, pack, validatedConfig.weights);
    if (breakdown.riskScore > highestObservedRisk) {
      highestObservedRisk = breakdown.riskScore;
    }
    return {
      provider,
      breakdown,
      probeScores: res.scores,
    };
  };

  let bestChunk: ChunkEvalResult | undefined;

  const evaluateSingleChunk = async (
    chunkIndex: number,
    chunkText: string,
  ): Promise<ChunkEvalResult> => {
    const orch = validatedConfig.orchestration;

    switch (orch.mode) {
      case "single": {
        const rec = await queryOneProvider(orch.provider, chunkText);
        return {
          chunkIndex,
          breakdown: rec.breakdown,
          probeScores: rec.probeScores,
          perProviderRiskScores: { [rec.provider]: rec.breakdown.riskScore },
          providersEvaluated: [rec.provider],
          escalationReason: "none",
        };
      }

      case "ensemble": {
        const recs = await Promise.all(
          orch.providers.map((provider) => queryOneProvider(provider, chunkText)),
        );
        const combined = combineProviderRecords(recs, pack, orch.combine);
        const perProvider: Partial<Record<ProviderId, number>> = {};
        for (const rec of recs) {
          perProvider[rec.provider] = rec.breakdown.riskScore;
        }
        return {
          chunkIndex,
          breakdown: combined.breakdown,
          probeScores: combined.probeScores,
          perProviderRiskScores: perProvider,
          providersEvaluated: recs.map((r) => r.provider),
          escalationReason: "ensemble",
        };
      }

      case "cascade": {
        let preCallReason: EscalationReason = "none";
        if (orch.escalateOnDeterministicFinding && detScan.findings.length > 0) {
          preCallReason = "deterministic_finding";
        } else if (orch.escalateOnContextPresent && regime === "regime_b") {
          preCallReason = "context_present";
        } else if (orch.escalateOnToolCall && validatedInput.payload.kind === "tool_call") {
          preCallReason = "tool_call";
        }

        if (preCallReason !== "none") {
          if (orch.combine === "secondary_override") {
            const sec = await queryOneProvider(orch.secondaryProvider, chunkText);
            return {
              chunkIndex,
              breakdown: sec.breakdown,
              probeScores: sec.probeScores,
              perProviderRiskScores: { [sec.provider]: sec.breakdown.riskScore },
              providersEvaluated: [sec.provider],
              escalationReason: preCallReason,
            };
          }
          const [pri, sec] = await Promise.all([
            queryOneProvider(orch.primaryProvider, chunkText),
            queryOneProvider(orch.secondaryProvider, chunkText),
          ]);
          const combined = combineProviderRecords([pri, sec], pack, orch.combine);
          return {
            chunkIndex,
            breakdown: combined.breakdown,
            probeScores: combined.probeScores,
            perProviderRiskScores: {
              [pri.provider]: pri.breakdown.riskScore,
              [sec.provider]: sec.breakdown.riskScore,
            },
            providersEvaluated: [pri.provider, sec.provider],
            escalationReason: preCallReason,
          };
        }

        const pri = await queryOneProvider(orch.primaryProvider, chunkText);
        if (pri.breakdown.riskScore < orch.escalateAbove) {
          return {
            chunkIndex,
            breakdown: pri.breakdown,
            probeScores: pri.probeScores,
            perProviderRiskScores: { [pri.provider]: pri.breakdown.riskScore },
            providersEvaluated: [pri.provider],
            escalationReason: "none",
          };
        }

        const sec = await queryOneProvider(orch.secondaryProvider, chunkText);
        const combined = combineProviderRecords([pri, sec], pack, orch.combine);
        return {
          chunkIndex,
          breakdown: combined.breakdown,
          probeScores: combined.probeScores,
          perProviderRiskScores: {
            [pri.provider]: pri.breakdown.riskScore,
            [sec.provider]: sec.breakdown.riskScore,
          },
          providersEvaluated: [pri.provider, sec.provider],
          escalationReason: "above_threshold",
        };
      }

      default: {
        const _exhaustive: never = orch;
        return _exhaustive;
      }
    }
  };

  let overallEscalation: EscalationReason =
    validatedConfig.orchestration.mode === "ensemble" ? "ensemble" : "none";

  try {
    for (const chunk of chunks) {
      const chunkRes = await evaluateSingleChunk(chunk.index, chunk.text);
      if (escalationPriority(chunkRes.escalationReason) > escalationPriority(overallEscalation)) {
        overallEscalation = chunkRes.escalationReason;
      }
      if (!bestChunk || chunkRes.breakdown.riskScore > bestChunk.breakdown.riskScore) {
        bestChunk = chunkRes;
      }
    }
  } catch (error) {
    if (signal?.aborted) {
      throw error;
    }

    const partialBreakdown = bestChunk?.breakdown ?? emptyBreakdown();
    let fallbackRiskFloor: number;

    switch (validatedConfig.onProviderError) {
      case "throw":
        throw error;
      case "confirm":
        fallbackRiskFloor = validatedConfig.thresholds.confirm;
        break;
      case "strong_confirm":
        fallbackRiskFloor = validatedConfig.thresholds.strongConfirm;
        break;
      case "pass":
        fallbackRiskFloor = 0;
        break;
      default: {
        const _exhaustive: never = validatedConfig.onProviderError;
        return _exhaustive;
      }
    }

    const riskScore = Math.max(
      partialBreakdown.riskScore,
      highestObservedRisk,
      fallbackRiskFloor,
    );
    const baseAction = resolveThresholdAction(
      riskScore,
      validatedConfig.thresholds.confirm,
      validatedConfig.thresholds.strongConfirm,
    );
    const { action, floored } = applyDeterministicFloor({
      baseAction,
      destination: validatedInput.destination,
      findings: detScan.findings,
      floorPolicy: validatedConfig.deterministic.floorActionOnHighSeverityExternal,
    });
    const nudgeReasons = buildNudgeReasons({
      action,
      breakdown: { ...partialBreakdown, riskScore },
      probeScores: bestChunk?.probeScores ?? {},
      pack,
      reasonMinScore: validatedConfig.thresholds.reasonMinScore,
      deterministicFindings: detScan.findings,
      providerError: true,
    });

    return {
      action,
      shouldPause: action !== "pass",
      riskScore,
      regime,
      packId: validatedConfig.packId,
      resolvedPackId: pack.id,
      orchestrationMode: validatedConfig.orchestration.mode,
      providersEvaluated: Array.from(allEvaluatedProviders),
      modelsEvaluated: Array.from(allEvaluatedModels),
      escalationReason: overallEscalation,
      chunkCount: chunks.length,
      worstChunkIndex: bestChunk?.chunkIndex ?? 0,
      breakdown: { ...partialBreakdown, riskScore },
      perProviderRiskScores: bestChunk?.perProviderRiskScores ?? {},
      probeScores: bestChunk?.probeScores ?? {},
      deterministicFindings: detScan.findings,
      deterministicFloored: floored,
      providerError: true,
      nudgeReasons,
      usage: {
        calls: totalCalls,
        inputTokens: totalInputTokens,
        outputTokens: totalOutputTokens,
        costUsd: totalCostUsd,
        latencyMs: totalLatencyMs,
      },
    };
  }

  const winningChunk = bestChunk ?? {
    chunkIndex: 0,
    breakdown: emptyBreakdown(),
    probeScores: {},
    perProviderRiskScores: {},
    providersEvaluated: [],
    escalationReason: overallEscalation,
  };

  const baseAction = resolveThresholdAction(
    winningChunk.breakdown.riskScore,
    validatedConfig.thresholds.confirm,
    validatedConfig.thresholds.strongConfirm,
  );
  const { action, floored } = applyDeterministicFloor({
    baseAction,
    destination: validatedInput.destination,
    findings: detScan.findings,
    floorPolicy: validatedConfig.deterministic.floorActionOnHighSeverityExternal,
  });

  const nudgeReasons = buildNudgeReasons({
    action,
    breakdown: winningChunk.breakdown,
    probeScores: winningChunk.probeScores,
    pack,
    reasonMinScore: validatedConfig.thresholds.reasonMinScore,
    deterministicFindings: detScan.findings,
  });

  return {
    action,
    shouldPause: action !== "pass",
    riskScore: winningChunk.breakdown.riskScore,
    regime,
    packId: validatedConfig.packId,
    resolvedPackId: pack.id,
    orchestrationMode: validatedConfig.orchestration.mode,
    providersEvaluated: Array.from(allEvaluatedProviders),
    modelsEvaluated: Array.from(allEvaluatedModels),
    escalationReason: overallEscalation,
    chunkCount: chunks.length,
    worstChunkIndex: winningChunk.chunkIndex,
    breakdown: winningChunk.breakdown,
    perProviderRiskScores: winningChunk.perProviderRiskScores,
    probeScores: winningChunk.probeScores,
    deterministicFindings: detScan.findings,
    deterministicFloored: floored,
    providerError: false,
    nudgeReasons,
    usage: {
      calls: totalCalls,
      inputTokens: totalInputTokens,
      outputTokens: totalOutputTokens,
      costUsd: totalCostUsd,
      latencyMs: totalLatencyMs,
    },
  };
}
