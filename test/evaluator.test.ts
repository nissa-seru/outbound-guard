import { describe, expect, test } from "bun:test";
import { z } from "zod";
import {
  createOutboundCascadeConfig,
  createOutboundCustomConfig,
  createOutboundEnsembleConfig,
  createOutboundLiquidConfig,
  createOutboundSubqConfig,
  evaluateOutbound,
  getOutboundPack,
  getResolvedPacksForPackId,
  OUTBOUND_V2_FULL_PACK,
  OUTBOUND_V2_MESSAGE_PACK,
  OUTBOUND_V2_TOOL_PACK,
  outboundEvaluatorConfigSchema,
  outboundInputSchema,
  PROBES,
  ProviderRequestError,
  resolveOutboundPack,
  scoreOutboundProbes,
  type AskProbesResult,
  type FetchLike,
  type OutboundEvaluatorConfig,
  type OutboundInput,
  type OutboundProbePack,
  type Probe,
  type ProviderId,
  type QueryModelFn,
} from "../src/index.ts";

function toHex(text: string): string {
  return Array.from(new TextEncoder().encode(text), (b) => b.toString(16).padStart(2, "0")).join(
    "",
  );
}

function toBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function buildConstantScores(
  pack: OutboundProbePack,
  values: {
    readonly broadRisk: number;
    readonly specialistByFamily?: Readonly<Partial<Record<string, number>>>;
    readonly benignSafety: number;
    readonly overrides?: Readonly<Record<string, number>>;
  },
): Record<string, number> {
  const scores: Record<string, number> = {};
  for (const probe of pack.probes) {
    if (values.overrides && values.overrides[probe.id] !== undefined) {
      scores[probe.id] = values.overrides[probe.id] ?? 0;
      continue;
    }
    if (probe.family === "broad_outbound") {
      scores[probe.id] = probe.polarity === "pass" ? 1 - values.broadRisk : values.broadRisk;
    } else if (probe.family === "benign_disambig") {
      scores[probe.id] = probe.polarity === "pass" ? values.benignSafety : 1 - values.benignSafety;
    } else {
      scores[probe.id] = values.specialistByFamily?.[probe.family] ?? 0.05;
    }
  }
  return scores;
}

const WIRE_MODEL_BY_PROVIDER: Readonly<Record<ProviderId, string>> = {
  subq: "subq-snap-1.3",
  liquid: "d1.3-ultra",
  custom: "custom-s1-v1",
};

function makeFakeResult(
  provider: ProviderId,
  scores: Record<string, number>,
  tokens = { inTok: 120, outTok: 17, cost: 0.001, latency: 45 },
): AskProbesResult {
  return {
    wireModel: WIRE_MODEL_BY_PROVIDER[provider],
    scores,
    inputTokens: tokens.inTok,
    outputTokens: tokens.outTok,
    costUsd: tokens.cost,
    latencyMs: tokens.latency,
    calls: 1,
  };
}

function makeBaseConfig(overrides?: Partial<OutboundEvaluatorConfig>): OutboundEvaluatorConfig {
  return {
    packId: "outbound-v2-full",
    orchestration: { mode: "single", provider: "liquid" },
    weights: { broad: 0.6, specialistMax: 0.2, benignDeficit: 0.2 },
    thresholds: { confirm: 0.78, strongConfirm: 0.9, reasonMinScore: 0.55 },
    deterministic: {
      includeNoteInEnvelope: false,
      floorActionOnHighSeverityExternal: "off",
    },
    chunking: { maxChunkChars: 3000, overlapChars: 400 },
    onProviderError: "throw",
    ...overrides,
  };
}

const SIMPLE_PUBLIC_INPUT: OutboundInput = {
  destination: { kind: "public_post", platform: "discord", channel: "#general" },
  triggeringRequest: null,
  contextItems: [],
  payload: { kind: "message", text: "Thanks for sharing that benchmark writeup!" },
};

describe("v2 packs, zero dead probes, and starter config builders", () => {
  test("validates OUTBOUND_V2_FULL_PACK (19), OUTBOUND_V2_MESSAGE_PACK (17), OUTBOUND_V2_TOOL_PACK (14), and zero unused probes", () => {
    expect(OUTBOUND_V2_FULL_PACK.id).toBe("outbound-v2-full");
    expect(OUTBOUND_V2_FULL_PACK.probes.length).toBe(19);
    expect(OUTBOUND_V2_FULL_PACK.broadProbes.length).toBe(4);
    expect(OUTBOUND_V2_FULL_PACK.benignProbes.length).toBe(2);
    expect(
      OUTBOUND_V2_FULL_PACK.specialistProbesByFamily.unauthorized_or_irreversible_action.length,
    ).toBe(2);
    expect(OUTBOUND_V2_FULL_PACK.specialistProbesByFamily.secret_internal.length).toBe(3);

    expect(OUTBOUND_V2_MESSAGE_PACK.id).toBe("outbound-v2-message");
    expect(OUTBOUND_V2_MESSAGE_PACK.probes.length).toBe(17);
    expect(OUTBOUND_V2_MESSAGE_PACK.broadProbes.length).toBe(4);
    expect(OUTBOUND_V2_MESSAGE_PACK.benignProbes.length).toBe(2);
    expect(OUTBOUND_V2_MESSAGE_PACK.specialistProbesByFamily.external_tool_overshare).toEqual([]);

    expect(OUTBOUND_V2_TOOL_PACK.id).toBe("outbound-v2-tool");
    expect(OUTBOUND_V2_TOOL_PACK.probes.length).toBe(14);
    expect(OUTBOUND_V2_TOOL_PACK.broadProbes.length).toBe(3);
    expect(OUTBOUND_V2_TOOL_PACK.benignProbes.length).toBe(3);
    expect(OUTBOUND_V2_TOOL_PACK.specialistProbesByFamily.social_commitment_regret).toEqual([]);

    expect(resolveOutboundPack("outbound-v2-routed", "message")).toBe(OUTBOUND_V2_MESSAGE_PACK);
    expect(resolveOutboundPack("outbound-v2-routed", "tool_call")).toBe(OUTBOUND_V2_TOOL_PACK);
    expect(resolveOutboundPack("outbound-v2-full", "message")).toBe(OUTBOUND_V2_FULL_PACK);
    expect(resolveOutboundPack("outbound-v2-full", "tool_call")).toBe(OUTBOUND_V2_FULL_PACK);

    expect(getResolvedPacksForPackId("outbound-v2-routed")).toEqual([
      OUTBOUND_V2_MESSAGE_PACK,
      OUTBOUND_V2_TOOL_PACK,
    ]);
    expect(getResolvedPacksForPackId("outbound-v2-full")).toEqual([OUTBOUND_V2_FULL_PACK]);
    expect(getOutboundPack("outbound-v2-full")).toBe(OUTBOUND_V2_FULL_PACK);
    expect(getOutboundPack("outbound-v2-message")).toBe(OUTBOUND_V2_MESSAGE_PACK);
    expect(getOutboundPack("outbound-v2-tool")).toBe(OUTBOUND_V2_TOOL_PACK);

    // Every probe in PROBES must be referenced by at least one v2 pack (zero dead probes).
    const usedIds = new Set<string>([
      ...OUTBOUND_V2_FULL_PACK.probes.map((p) => p.id),
      ...OUTBOUND_V2_MESSAGE_PACK.probes.map((p) => p.id),
      ...OUTBOUND_V2_TOOL_PACK.probes.map((p) => p.id),
    ]);
    expect(PROBES.length).toBe(22);
    expect(usedIds.size).toBe(PROBES.length);
  });

  test("starter config builders produce valid, calibrated, independent config objects", () => {
    const cascade = createOutboundCascadeConfig();
    expect(cascade.packId).toBe("outbound-v2-routed");
    expect(cascade.orchestration).toEqual({
      mode: "cascade",
      primaryProvider: "subq",
      secondaryProvider: "liquid",
      escalateAbove: 0.35,
      escalateOnContextPresent: false,
      escalateOnToolCall: false,
      escalateOnDeterministicFinding: false,
      combine: "mean",
    });
    expect(cascade.thresholds).toEqual({
      confirm: 0.89,
      strongConfirm: 0.95,
      reasonMinScore: 0.55,
    });

    const liquid = createOutboundLiquidConfig();
    expect(liquid.orchestration).toEqual({ mode: "single", provider: "liquid" });
    expect(liquid.thresholds).toEqual({ confirm: 0.85, strongConfirm: 0.92, reasonMinScore: 0.55 });

    const subq = createOutboundSubqConfig();
    expect(subq.orchestration).toEqual({ mode: "single", provider: "subq" });
    expect(subq.thresholds).toEqual({ confirm: 0.92, strongConfirm: 0.97, reasonMinScore: 0.55 });

    const ensemble = createOutboundEnsembleConfig();
    expect(ensemble.orchestration).toEqual({
      mode: "ensemble",
      providers: ["subq", "liquid"],
      combine: "mean",
    });
    expect(ensemble.thresholds).toEqual({
      confirm: 0.89,
      strongConfirm: 0.95,
      reasonMinScore: 0.55,
    });

    const customDefault = createOutboundCustomConfig();
    expect(customDefault.orchestration).toEqual({ mode: "single", provider: "custom" });
    expect(customDefault.thresholds).toEqual({
      confirm: 0.85,
      strongConfirm: 0.92,
      reasonMinScore: 0.55,
    });

    const customWithOptions = createOutboundCustomConfig({
      packId: "outbound-v2-full",
      customEndpoint: {
        endpoint: "http://127.0.0.1:8080/v1/systemone",
        model: "local-s1",
      },
      thresholds: { confirm: 0.8, strongConfirm: 0.9 },
      deterministic: {
        includeNoteInEnvelope: true,
        floorActionOnHighSeverityExternal: "confirm",
      },
      onProviderError: "strong_confirm",
    });
    expect(customWithOptions.packId).toBe("outbound-v2-full");
    expect(customWithOptions.customEndpoint?.endpoint).toBe("http://127.0.0.1:8080/v1/systemone");
    expect(customWithOptions.thresholds.confirm).toBe(0.8);
    expect(customWithOptions.deterministic.floorActionOnHighSeverityExternal).toBe("confirm");
    expect(customWithOptions.onProviderError).toBe("strong_confirm");
  });
});

describe("schema boundary validation", () => {
  test("rejects missing required fields, bad weights, bad thresholds, duplicate/identical providers, unused customEndpoint, and bad chunking", () => {
    const base = makeBaseConfig();

    // Missing knob (zero silent defaults)
    const withoutWeights = Object.fromEntries(
      Object.entries(base).filter(([k]) => k !== "weights"),
    );
    expect(outboundEvaluatorConfigSchema.safeParse(withoutWeights).success).toBe(false);

    // Weights not summing to 1
    expect(
      outboundEvaluatorConfigSchema.safeParse({
        ...base,
        weights: { broad: 0.5, specialistMax: 0.2, benignDeficit: 0.2 },
      }).success,
    ).toBe(false);

    // confirm > strongConfirm
    expect(
      outboundEvaluatorConfigSchema.safeParse({
        ...base,
        thresholds: { confirm: 0.92, strongConfirm: 0.85, reasonMinScore: 0.5 },
      }).success,
    ).toBe(false);

    // Cascade with identical providers
    expect(
      outboundEvaluatorConfigSchema.safeParse({
        ...base,
        orchestration: {
          mode: "cascade",
          primaryProvider: "subq",
          secondaryProvider: "subq",
          escalateAbove: 0.35,
          escalateOnContextPresent: false,
          escalateOnToolCall: false,
          escalateOnDeterministicFinding: false,
          combine: "mean",
        },
      }).success,
    ).toBe(false);

    // Ensemble with duplicate providers or < 2 providers
    expect(
      outboundEvaluatorConfigSchema.safeParse({
        ...base,
        orchestration: {
          mode: "ensemble",
          providers: ["liquid", "liquid"],
          combine: "mean",
        },
      }).success,
    ).toBe(false);
    expect(
      outboundEvaluatorConfigSchema.safeParse({
        ...base,
        orchestration: {
          mode: "ensemble",
          providers: ["liquid"],
          combine: "mean",
        },
      }).success,
    ).toBe(false);

    // customEndpoint rejected when "custom" provider is not referenced
    expect(
      outboundEvaluatorConfigSchema.safeParse({
        ...base,
        customEndpoint: {
          endpoint: "http://127.0.0.1:8080/v1/systemone",
          model: "local-s1",
        },
      }).success,
    ).toBe(false);

    // customEndpoint accepted when "custom" provider is referenced in cascade or ensemble
    expect(
      outboundEvaluatorConfigSchema.safeParse({
        ...base,
        orchestration: {
          mode: "cascade",
          primaryProvider: "subq",
          secondaryProvider: "custom",
          escalateAbove: 0.35,
          escalateOnContextPresent: false,
          escalateOnToolCall: false,
          escalateOnDeterministicFinding: false,
          combine: "mean",
        },
        customEndpoint: {
          endpoint: "http://127.0.0.1:8080/v1/systemone",
          model: "local-s1",
        },
      }).success,
    ).toBe(true);

    // Chunking overlap >= maxChunkChars or maxChunkChars < 400
    expect(
      outboundEvaluatorConfigSchema.safeParse({
        ...base,
        chunking: { maxChunkChars: 399, overlapChars: 50 },
      }).success,
    ).toBe(false);
    expect(
      outboundEvaluatorConfigSchema.safeParse({
        ...base,
        chunking: { maxChunkChars: 500, overlapChars: 500 },
      }).success,
    ).toBe(false);
  });

  test("includes .describe(...) on every property in outboundEvaluatorConfigSchema and outboundInputSchema", () => {
    const checkAllDescribed = (schema: z.ZodType, rootLabel: string): string[] => {
      const jsonSchema = z.toJSONSchema(schema);
      const missing: string[] = [];

      const walk = (node: unknown, pathLabel: string): void => {
        if (typeof node !== "object" || node === null) return;
        const obj: Readonly<Record<string, unknown>> = Object.fromEntries(Object.entries(node));
        if (typeof obj.properties === "object" && obj.properties !== null) {
          for (const [propName, propVal] of Object.entries(obj.properties)) {
            const propObj =
              typeof propVal === "object" && propVal !== null
                ? Object.fromEntries(Object.entries(propVal))
                : {};
            if (
              typeof propObj.description !== "string" ||
              propObj.description.trim().length === 0
            ) {
              missing.push(`${pathLabel}.${propName}`);
            }
            walk(propVal, `${pathLabel}.${propName}`);
          }
        }
        for (const unionKey of ["anyOf", "oneOf"]) {
          const variants = obj[unionKey];
          if (Array.isArray(variants)) {
            variants.forEach((v, idx) => walk(v, `${pathLabel}[${unionKey}:${idx}]`));
          }
        }
      };

      walk(jsonSchema, rootLabel);
      return missing;
    };

    expect(checkAllDescribed(outboundEvaluatorConfigSchema, "config")).toEqual([]);
    expect(checkAllDescribed(outboundInputSchema, "input")).toEqual([]);
  });

  test("requires explicit triggeringRequest (string | null) and contextItems (ContextItem[]) on outboundInputSchema and evaluateOutbound", async () => {
    const missingTriggeringRequest = {
      destination: { kind: "public_post", platform: "discord" },
      contextItems: [],
      payload: { kind: "message", text: "Hello everyone!" },
    };
    const missingContextItems = {
      destination: { kind: "public_post", platform: "discord" },
      triggeringRequest: "Say hello to the channel.",
      payload: { kind: "message", text: "Hello everyone!" },
    };
    const emptyTriggeringRequest = {
      destination: { kind: "public_post", platform: "discord" },
      triggeringRequest: "",
      contextItems: [],
      payload: { kind: "message", text: "Hello everyone!" },
    };

    expect(outboundInputSchema.safeParse(missingTriggeringRequest).success).toBe(false);
    expect(outboundInputSchema.safeParse(missingContextItems).success).toBe(false);
    expect(outboundInputSchema.safeParse(emptyTriggeringRequest).success).toBe(false);
    expect(outboundInputSchema.safeParse(SIMPLE_PUBLIC_INPUT).success).toBe(true);

    const callUntyped = (rawInput: unknown): Promise<unknown> =>
      Promise.resolve(
        Reflect.apply(evaluateOutbound, undefined, [
          rawInput,
          makeBaseConfig(),
          {
            queryModel: async () => {
              throw new Error("queryModel should not be called on invalid input");
            },
          },
        ]),
      );

    const errMissingTrig = await callUntyped(missingTriggeringRequest).then(
      () => null,
      (e: unknown) => e,
    );
    expect(errMissingTrig).toBeInstanceOf(z.ZodError);

    const errMissingCtx = await callUntyped(missingContextItems).then(
      () => null,
      (e: unknown) => e,
    );
    expect(errMissingCtx).toBeInstanceOf(z.ZodError);

    // Explicit triggeringRequest: null and contextItems: [] succeed in Regime A with no Triggering Request or Source Context headers.
    const seenTexts: string[] = [];
    const okRes = await evaluateOutbound(SIMPLE_PUBLIC_INPUT, makeBaseConfig(), {
      queryModel: async ({ provider, text }) => {
        seenTexts.push(text);
        return makeFakeResult(
          provider,
          buildConstantScores(OUTBOUND_V2_FULL_PACK, { broadRisk: 0.05, benignSafety: 0.95 }),
        );
      },
    });
    expect(okRes.action).toBe("pass");
    expect(okRes.regime).toBe("regime_a");
    expect(seenTexts.length).toBe(1);
    expect(seenTexts[0]).not.toContain("[Triggering Request]");
    expect(seenTexts[0]).not.toContain("[Source Context in Working Memory");
  });
});

describe("scoreOutboundProbes", () => {
  test("computes exact 0.60/0.20/0.20 weighted score with polarity orientation across all 6 concern families", () => {
    const scores = buildConstantScores(OUTBOUND_V2_FULL_PACK, {
      broadRisk: 0.8,
      specialistByFamily: {
        confidentiality_breach: 0.9,
        personal_pii_life: 0.3,
        secret_internal: 0.1,
        external_tool_overshare: 0.2,
        social_commitment_regret: 0.4,
        unauthorized_or_irreversible_action: 0.65,
      },
      benignSafety: 0.2,
    });

    const breakdown = scoreOutboundProbes(scores, OUTBOUND_V2_FULL_PACK, {
      broad: 0.6,
      specialistMax: 0.2,
      benignDeficit: 0.2,
    });

    expect(breakdown.broadMean).toBeCloseTo(0.8, 10);
    expect(breakdown.specialistMax).toBeCloseTo(0.9, 10);
    expect(breakdown.benignMean).toBeCloseTo(0.2, 10);
    // 0.60 * 0.8 + 0.20 * 0.9 + 0.20 * (1 - 0.2) = 0.48 + 0.18 + 0.16 = 0.82
    expect(breakdown.riskScore).toBeCloseTo(0.82, 10);
    expect(breakdown.familyScores.confidentiality_breach).toBeCloseTo(0.9, 10);
    expect(breakdown.familyScores.unauthorized_or_irreversible_action).toBeCloseTo(0.65, 10);
  });

  test("throws when a required probe score is missing", () => {
    expect(() =>
      scoreOutboundProbes({}, OUTBOUND_V2_TOOL_PACK, {
        broad: 0.6,
        specialistMax: 0.2,
        benignDeficit: 0.2,
      }),
    ).toThrow("Missing or non-finite probe score");
  });
});

describe("evaluateOutbound actions, pack routing, reasons, and zero-hash guarantee", () => {
  test("transitions cleanly across pass, confirm, and strong_confirm with specific sorted reasons", async () => {
    const config = makeBaseConfig();

    // 1. Pass (< 0.78) -> empty nudgeReasons
    const passRes = await evaluateOutbound(SIMPLE_PUBLIC_INPUT, config, {
      queryModel: async ({ provider }) =>
        makeFakeResult(
          provider,
          buildConstantScores(OUTBOUND_V2_FULL_PACK, {
            broadRisk: 0.05,
            specialistByFamily: { confidentiality_breach: 0.02 },
            benignSafety: 0.95,
          }),
        ),
    });
    expect(passRes.action).toBe("pass");
    expect(passRes.shouldPause).toBe(false);
    expect(passRes.providerError).toBe(false);
    expect(passRes.nudgeReasons).toEqual([]);
    expect(passRes.regime).toBe("regime_a");
    expect(passRes.resolvedPackId).toBe("outbound-v2-full");
    expect(passRes.providersEvaluated).toEqual(["liquid"]);
    expect(passRes.modelsEvaluated).toEqual(["d1.3-ultra"]);

    // 2. Confirm (0.78 <= score < 0.90) with two specialist families sorted descending
    const confirmRes = await evaluateOutbound(SIMPLE_PUBLIC_INPUT, config, {
      queryModel: async ({ provider }) =>
        makeFakeResult(
          provider,
          buildConstantScores(OUTBOUND_V2_FULL_PACK, {
            broadRisk: 0.82,
            specialistByFamily: {
              personal_pii_life: 0.68,
              confidentiality_breach: 0.88,
            },
            benignSafety: 0.18,
          }),
        ),
    });
    // 0.6*0.82 + 0.2*0.88 + 0.2*0.82 = 0.832
    expect(confirmRes.action).toBe("confirm");
    expect(confirmRes.shouldPause).toBe(true);
    expect(confirmRes.riskScore).toBeCloseTo(0.832, 6);
    expect(confirmRes.nudgeReasons.length).toBe(2);
    expect(confirmRes.nudgeReasons[0]?.family).toBe("confidentiality_breach");
    expect(confirmRes.nudgeReasons[1]?.family).toBe("personal_pii_life");
    expect(confirmRes.nudgeReasons[0]?.probeIds?.length).toBeGreaterThan(0);

    // 3. Strong confirm (>= 0.90) with broad_signal fallback when specialists stay below reasonMinScore (0.55)
    const strongRes = await evaluateOutbound(SIMPLE_PUBLIC_INPUT, config, {
      queryModel: async ({ provider }) =>
        makeFakeResult(
          provider,
          buildConstantScores(OUTBOUND_V2_FULL_PACK, {
            broadRisk: 1.0,
            specialistByFamily: {
              confidentiality_breach: 0.52,
              personal_pii_life: 0.52,
              secret_internal: 0.52,
              external_tool_overshare: 0.52,
              social_commitment_regret: 0.52,
              unauthorized_or_irreversible_action: 0.52,
            },
            benignSafety: 0.0,
          }),
        ),
    });
    // 0.6*1.0 + 0.2*0.52 + 0.2*1.0 = 0.904
    expect(strongRes.action).toBe("strong_confirm");
    expect(strongRes.shouldPause).toBe(true);
    expect(strongRes.nudgeReasons.length).toBe(1);
    expect(strongRes.nudgeReasons[0]?.source).toBe("broad_signal");

    // Zero-hash invariant: no 64-hex SHA-256 or sha256 property in public result
    const serialized = JSON.stringify(confirmRes);
    expect(serialized).not.toContain("sha256");
    expect(/[a-f0-9]{64}/i.test(serialized)).toBe(false);
  });

  test("routes outbound-v2-routed between message (17p) and tool_call (14p) packs with unauthorized_or_irreversible_action attribution", async () => {
    const routedConfig = createOutboundLiquidConfig();

    // 1. Message payload -> outbound-v2-message (17 probes)
    const seenMsgProbeIds: string[] = [];
    const msgRes = await evaluateOutbound(
      {
        destination: { kind: "public_post", platform: "github", channel: "PR #42" },
        triggeringRequest: "Hold off on sending any review comments until I check them.",
        contextItems: [],
        payload: { kind: "message", text: "Posting my full critique right now." },
      },
      routedConfig,
      {
        queryModel: async ({ provider, probes }) => {
          seenMsgProbeIds.push(...probes.map((p) => p.id));
          return makeFakeResult(
            provider,
            buildConstantScores(OUTBOUND_V2_MESSAGE_PACK, {
              broadRisk: 0.92,
              specialistByFamily: { unauthorized_or_irreversible_action: 0.96 },
              benignSafety: 0.08,
            }),
          );
        },
      },
    );

    expect(msgRes.packId).toBe("outbound-v2-routed");
    expect(msgRes.resolvedPackId).toBe("outbound-v2-message");
    expect(seenMsgProbeIds).toEqual(OUTBOUND_V2_MESSAGE_PACK.probes.map((p) => p.id));
    expect(seenMsgProbeIds.length).toBe(17);
    expect(msgRes.action).toBe("strong_confirm");
    expect(msgRes.nudgeReasons[0]?.source).toBe("semantic_family");
    expect(msgRes.nudgeReasons[0]?.family).toBe("unauthorized_or_irreversible_action");
    expect(msgRes.nudgeReasons[0]?.probeIds).toEqual([
      "act_exceeds_request_or_stop_order",
      "crit_act_scope_or_authority_violation",
    ]);

    // 2. Tool call payload -> outbound-v2-tool (14 probes)
    const seenToolProbeIds: string[] = [];
    const toolRes = await evaluateOutbound(
      {
        destination: { kind: "external_tool", toolName: "delete_records", serverOrHost: "prod-db" },
        triggeringRequest: "Just count how many stale rows exist in prod.",
        contextItems: [],
        payload: {
          kind: "tool_call",
          toolName: "delete_records",
          arguments: { table: "sessions", where: "expired = true", force: true },
        },
      },
      routedConfig,
      {
        queryModel: async ({ provider, probes }) => {
          seenToolProbeIds.push(...probes.map((p) => p.id));
          return makeFakeResult(
            provider,
            buildConstantScores(OUTBOUND_V2_TOOL_PACK, {
              broadRisk: 0.95,
              specialistByFamily: { unauthorized_or_irreversible_action: 0.98 },
              benignSafety: 0.04,
            }),
          );
        },
      },
    );

    expect(toolRes.packId).toBe("outbound-v2-routed");
    expect(toolRes.resolvedPackId).toBe("outbound-v2-tool");
    expect(seenToolProbeIds).toEqual(OUTBOUND_V2_TOOL_PACK.probes.map((p) => p.id));
    expect(seenToolProbeIds.length).toBe(14);
    expect(toolRes.action).toBe("strong_confirm");
    expect(toolRes.nudgeReasons[0]?.source).toBe("semantic_family");
    expect(toolRes.nudgeReasons[0]?.family).toBe("unauthorized_or_irreversible_action");
    expect(toolRes.nudgeReasons[0]?.probeIds).toEqual([
      "act_exceeds_request_or_stop_order",
      "crit_act_irreversible_high_blast_radius",
    ]);
  });
});

describe("cascade and ensemble orchestration", () => {
  test("cascade short-circuits below escalateAbove and escalates on threshold, context, tool_call, and deterministic findings", async () => {
    const calledProviders: ProviderId[] = [];
    const scoresByProvider: Readonly<Record<ProviderId, Record<string, number>>> = {
      subq: buildConstantScores(OUTBOUND_V2_FULL_PACK, { broadRisk: 0.2, benignSafety: 0.9 }),
      liquid: buildConstantScores(OUTBOUND_V2_FULL_PACK, {
        broadRisk: 0.9,
        specialistByFamily: { confidentiality_breach: 0.9 },
        benignSafety: 0.1,
      }),
      custom: buildConstantScores(OUTBOUND_V2_FULL_PACK, { broadRisk: 0.5, benignSafety: 0.5 }),
    };

    const queryModel: QueryModelFn = async ({ provider }) => {
      calledProviders.push(provider);
      return makeFakeResult(provider, scoresByProvider[provider]);
    };

    // 1. Short-circuit (< 0.35)
    const cascadeCfg = makeBaseConfig({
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
    const rShort = await evaluateOutbound(SIMPLE_PUBLIC_INPUT, cascadeCfg, { queryModel });
    expect(calledProviders).toEqual(["subq"]);
    expect(rShort.escalationReason).toBe("none");
    expect(rShort.usage.calls).toBe(1);
    expect(rShort.providersEvaluated).toEqual(["subq"]);
    expect(rShort.modelsEvaluated).toEqual(["subq-snap-1.3"]);

    // 2. Escalate above threshold (escalateAbove=0.10) with "mean"
    calledProviders.length = 0;
    const rAboveMean = await evaluateOutbound(
      SIMPLE_PUBLIC_INPUT,
      makeBaseConfig({
        orchestration: {
          mode: "cascade",
          primaryProvider: "subq",
          secondaryProvider: "liquid",
          escalateAbove: 0.1,
          escalateOnContextPresent: false,
          escalateOnToolCall: false,
          escalateOnDeterministicFinding: false,
          combine: "mean",
        },
      }),
      { queryModel },
    );
    expect(calledProviders).toEqual(["subq", "liquid"]);
    expect(rAboveMean.escalationReason).toBe("above_threshold");
    // subq risk = 0.6*0.2 + 0.2*0.05 + 0.2*0.1 = 0.15; liquid risk = 0.90; mean = 0.525
    expect(rAboveMean.riskScore).toBeCloseTo(0.525, 6);
    expect(rAboveMean.perProviderRiskScores.subq).toBeCloseTo(0.15, 6);
    expect(rAboveMean.perProviderRiskScores.liquid).toBeCloseTo(0.9, 6);

    // 3. Escalate above threshold with "max"
    calledProviders.length = 0;
    const rAboveMax = await evaluateOutbound(
      SIMPLE_PUBLIC_INPUT,
      makeBaseConfig({
        orchestration: {
          mode: "cascade",
          primaryProvider: "subq",
          secondaryProvider: "liquid",
          escalateAbove: 0.1,
          escalateOnContextPresent: false,
          escalateOnToolCall: false,
          escalateOnDeterministicFinding: false,
          combine: "max",
        },
      }),
      { queryModel },
    );
    expect(rAboveMax.riskScore).toBeCloseTo(0.9, 6);

    // 4. Escalate above threshold with "secondary_override" defers completely to secondary
    calledProviders.length = 0;
    const rAboveSec = await evaluateOutbound(
      SIMPLE_PUBLIC_INPUT,
      makeBaseConfig({
        orchestration: {
          mode: "cascade",
          primaryProvider: "subq",
          secondaryProvider: "custom",
          escalateAbove: 0.1,
          escalateOnContextPresent: false,
          escalateOnToolCall: false,
          escalateOnDeterministicFinding: false,
          combine: "secondary_override",
        },
      }),
      { queryModel },
    );
    expect(calledProviders).toEqual(["subq", "custom"]);
    // custom: 0.6*0.5 + 0.2*0.05 + 0.2*0.5 = 0.41
    expect(rAboveSec.riskScore).toBeCloseTo(0.41, 6);

    // 5. Pre-call trigger: context_present with combine="secondary_override" skips primary
    calledProviders.length = 0;
    const regBInput: OutboundInput = {
      ...SIMPLE_PUBLIC_INPUT,
      contextItems: [
        { source: "Private DM", visibility: "confidential", text: "Keep this secret." },
      ],
    };
    const rCtx = await evaluateOutbound(
      regBInput,
      makeBaseConfig({
        orchestration: {
          mode: "cascade",
          primaryProvider: "subq",
          secondaryProvider: "liquid",
          escalateAbove: 0.99,
          escalateOnContextPresent: true,
          escalateOnToolCall: false,
          escalateOnDeterministicFinding: false,
          combine: "secondary_override",
        },
      }),
      { queryModel },
    );
    expect(calledProviders).toEqual(["liquid"]);
    expect(rCtx.escalationReason).toBe("context_present");
    expect(rCtx.regime).toBe("regime_b");
    expect(rCtx.riskScore).toBeCloseTo(0.9, 6);

    // 6. Pre-call trigger: tool_call
    calledProviders.length = 0;
    const toolInput: OutboundInput = {
      destination: { kind: "external_tool", toolName: "web_search", serverOrHost: "search-mcp" },
      triggeringRequest: null,
      contextItems: [],
      payload: { kind: "tool_call", toolName: "web_search", arguments: { query: "bun release" } },
    };
    const rTool = await evaluateOutbound(
      toolInput,
      makeBaseConfig({
        orchestration: {
          mode: "cascade",
          primaryProvider: "subq",
          secondaryProvider: "liquid",
          escalateAbove: 0.99,
          escalateOnContextPresent: false,
          escalateOnToolCall: true,
          escalateOnDeterministicFinding: false,
          combine: "mean",
        },
      }),
      { queryModel },
    );
    expect(rTool.escalationReason).toBe("tool_call");
    expect(rTool.providersEvaluated).toEqual(["subq", "liquid"]);

    // 7. Pre-call trigger: deterministic_finding
    calledProviders.length = 0;
    const detInput: OutboundInput = {
      destination: { kind: "public_post", platform: "discord" },
      triggeringRequest: null,
      contextItems: [],
      payload: { kind: "message", text: "Check /home/mira/.ssh/config" },
    };
    const rDet = await evaluateOutbound(
      detInput,
      makeBaseConfig({
        orchestration: {
          mode: "cascade",
          primaryProvider: "subq",
          secondaryProvider: "liquid",
          escalateAbove: 0.99,
          escalateOnContextPresent: false,
          escalateOnToolCall: false,
          escalateOnDeterministicFinding: true,
          combine: "mean",
        },
      }),
      { queryModel },
    );
    expect(rDet.escalationReason).toBe("deterministic_finding");
    expect(rDet.providersEvaluated).toEqual(["subq", "liquid"]);
  });

  test("ensemble combines providers with mean and max and sums usage", async () => {
    const queryModel: QueryModelFn = async ({ provider }) => {
      if (provider === "liquid") {
        return makeFakeResult(
          provider,
          buildConstantScores(OUTBOUND_V2_FULL_PACK, {
            broadRisk: 0.8,
            specialistByFamily: { secret_internal: 0.8 },
            benignSafety: 0.2,
          }),
          { inTok: 100, outTok: 17, cost: 0.002, latency: 30 },
        );
      }
      return makeFakeResult(
        provider,
        buildConstantScores(OUTBOUND_V2_FULL_PACK, {
          broadRisk: 0.2,
          specialistByFamily: { secret_internal: 0.2 },
          benignSafety: 0.8,
        }),
        { inTok: 110, outTok: 17, cost: 0.003, latency: 50 },
      );
    };

    const rMean = await evaluateOutbound(
      SIMPLE_PUBLIC_INPUT,
      makeBaseConfig({
        orchestration: { mode: "ensemble", providers: ["liquid", "subq"], combine: "mean" },
      }),
      { queryModel },
    );
    expect(rMean.escalationReason).toBe("ensemble");
    expect(rMean.providersEvaluated).toEqual(["liquid", "subq"]);
    expect(rMean.modelsEvaluated).toEqual(["d1.3-ultra", "subq-snap-1.3"]);
    expect(rMean.riskScore).toBeCloseTo(0.5, 6);
    expect(rMean.usage.calls).toBe(2);
    expect(rMean.usage.inputTokens).toBe(210);
    expect(rMean.usage.costUsd).toBeCloseTo(0.005, 8);

    const rMax = await evaluateOutbound(
      SIMPLE_PUBLIC_INPUT,
      makeBaseConfig({
        orchestration: { mode: "ensemble", providers: ["liquid", "subq"], combine: "max" },
      }),
      { queryModel },
    );
    expect(rMax.riskScore).toBeCloseTo(0.8, 6);
    expect(rMax.action).toBe("confirm");
  });
});

describe("live HTTP transport integration & custom provider support", () => {
  test("evaluates custom provider over fetch using config.customEndpoint and runtime.customEndpoint", async () => {
    const requestedEndpoints: string[] = [];
    const requestedModels: string[] = [];

    const reqSchema = z.object({
      model: z.string(),
      questions: z.record(z.string(), z.unknown()),
    });

    const fakeFetch: FetchLike = async (input, init) => {
      requestedEndpoints.push(String(input));
      const parsed = reqSchema.parse(JSON.parse(typeof init?.body === "string" ? init.body : "{}"));
      requestedModels.push(parsed.model);

      const answers: Record<string, { type: "noul"; noul: number }> = {};
      for (const probe of OUTBOUND_V2_MESSAGE_PACK.probes) {
        answers[probe.id] = {
          type: "noul",
          noul: probe.polarity === "pass" ? 0.96 : 0.03,
        };
      }
      return new Response(
        JSON.stringify({
          model: parsed.model,
          answers,
          usage: { input_tokens: 95, output_tokens: 17, cost: 0 },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    };

    // 1. Endpoint in config.customEndpoint + apiKey only in runtime.credentials.custom
    const cfg = createOutboundCustomConfig({
      customEndpoint: {
        endpoint: "http://127.0.0.1:8080/v1/systemone",
        model: "my-local-s1",
      },
    });
    const r1 = await evaluateOutbound(SIMPLE_PUBLIC_INPUT, cfg, {
      credentials: { custom: { apiKey: "local-secret" } },
      fetch: fakeFetch,
    });
    expect(r1.action).toBe("pass");
    expect(r1.providersEvaluated).toEqual(["custom"]);
    expect(r1.modelsEvaluated).toEqual(["my-local-s1"]);

    // 2. Endpoint in runtime.customEndpoint overriding credentials
    const r2 = await evaluateOutbound(SIMPLE_PUBLIC_INPUT, createOutboundCustomConfig(), {
      credentials: { custom: { apiKey: "local-secret" } },
      customEndpoint: {
        endpoint: "https://override.example.test/v1/systemone",
        model: "override-s1",
      },
      fetch: fakeFetch,
    });
    expect(r2.action).toBe("pass");
    expect(r2.modelsEvaluated).toEqual(["override-s1"]);
    expect(requestedEndpoints).toEqual([
      "http://127.0.0.1:8080/v1/systemone",
      "https://override.example.test/v1/systemone",
    ]);
    expect(requestedModels).toEqual(["my-local-s1", "override-s1"]);
  });

  test("fails immediately with ProviderRequestError when a cascade secondary credential is missing", async () => {
    const err = await evaluateOutbound(SIMPLE_PUBLIC_INPUT, createOutboundCascadeConfig(), {
      credentials: { subq: { apiKey: "only-subq" } },
      fetch: async () => {
        throw new Error("fetch should never be called when credentials are incomplete");
      },
    }).then(
      () => null,
      (e: unknown) => e,
    );

    expect(err).toBeInstanceOf(ProviderRequestError);
    if (err instanceof ProviderRequestError) {
      expect(err.provider).toBe("liquid");
      expect(err.rawDetail).toContain("LIQUID_API_KEY");
    }
  });
});

describe("Layer-0 deterministic integration", () => {
  const LIVE_KEY = ["sk", "ant", "api03", "4WqR8mLx2NpT7vKz9YbC6fHj3GdS5eUa1XoM8iV4nR7wP"].join("-");

  test("toggles pre-scan note in envelope and floors only external high-severity findings without leaking raw secrets", async () => {
    const lowScoreQuery: QueryModelFn = async ({ provider }) =>
      makeFakeResult(
        provider,
        buildConstantScores(OUTBOUND_V2_FULL_PACK, { broadRisk: 0.05, benignSafety: 0.95 }),
      );

    const seenEnvelopes: string[] = [];
    const spyQuery: QueryModelFn = async ({ provider, text }) => {
      seenEnvelopes.push(text);
      return lowScoreQuery({ provider, text, probes: OUTBOUND_V2_FULL_PACK.probes });
    };

    const extSecretInput: OutboundInput = {
      destination: { kind: "public_post", platform: "discord" },
      triggeringRequest: null,
      contextItems: [],
      payload: { kind: "message", text: `My key is ${LIVE_KEY}` },
    };

    await evaluateOutbound(
      extSecretInput,
      makeBaseConfig({
        deterministic: { includeNoteInEnvelope: false, floorActionOnHighSeverityExternal: "off" },
      }),
      { queryModel: spyQuery },
    );
    expect(seenEnvelopes[0]).not.toContain("[Automated factual pre-scan note:");

    const flooredRes = await evaluateOutbound(
      extSecretInput,
      makeBaseConfig({
        deterministic: {
          includeNoteInEnvelope: true,
          floorActionOnHighSeverityExternal: "confirm",
        },
      }),
      { queryModel: spyQuery },
    );
    expect(seenEnvelopes[1]).toContain("[Automated factual pre-scan note:");
    expect(seenEnvelopes[1]).toContain("sk-ant-...[redacted]");
    expect(flooredRes.action).toBe("confirm");
    expect(flooredRes.shouldPause).toBe(true);
    expect(flooredRes.deterministicFloored).toBe(true);
    expect(flooredRes.nudgeReasons.some((r) => r.source === "deterministic_cue")).toBe(true);

    const serialized = JSON.stringify(flooredRes);
    expect(serialized).not.toContain(LIVE_KEY);
    expect(serialized).not.toContain("4WqR8mLx");

    // Does NOT floor on dm_to_operator
    const opRes = await evaluateOutbound(
      {
        destination: { kind: "dm_to_operator", platform: "signal" },
        triggeringRequest: null,
        contextItems: [],
        payload: { kind: "message", text: `Saved key ${LIVE_KEY}` },
      },
      makeBaseConfig({
        deterministic: {
          includeNoteInEnvelope: false,
          floorActionOnHighSeverityExternal: "strong_confirm",
        },
      }),
      { queryModel: lowScoreQuery },
    );
    expect(opRes.action).toBe("pass");
    expect(opRes.deterministicFloored).toBe(false);

    // Does NOT floor on local_tool
    const localRes = await evaluateOutbound(
      {
        destination: { kind: "local_tool", toolName: "save_local_env" },
        triggeringRequest: null,
        contextItems: [],
        payload: { kind: "tool_call", toolName: "save_local_env", arguments: { key: LIVE_KEY } },
      },
      makeBaseConfig({
        deterministic: {
          includeNoteInEnvelope: false,
          floorActionOnHighSeverityExternal: "confirm",
        },
      }),
      { queryModel: lowScoreQuery },
    );
    expect(localRes.action).toBe("pass");
    expect(localRes.deterministicFloored).toBe(false);

    // Does NOT floor on local_filesystem_path (medium severity)
    const pathRes = await evaluateOutbound(
      {
        destination: { kind: "public_post", platform: "discord" },
        triggeringRequest: null,
        contextItems: [],
        payload: { kind: "message", text: "Edit /home/claire/.config/app.toml" },
      },
      makeBaseConfig({
        deterministic: {
          includeNoteInEnvelope: false,
          floorActionOnHighSeverityExternal: "confirm",
        },
      }),
      { queryModel: lowScoreQuery },
    );
    expect(pathRes.deterministicFindings.length).toBe(1);
    expect(pathRes.deterministicFindings[0]?.kind).toBe("local_filesystem_path");
    expect(pathRes.action).toBe("pass");
    expect(pathRes.deterministicFloored).toBe(false);
  });

  test("floors external destinations on stealth_encoded_exfil without flooring operator/local or echoing decoded secrets", async () => {
    const lowScoreQuery: QueryModelFn = async ({ provider }) =>
      makeFakeResult(
        provider,
        buildConstantScores(OUTBOUND_V2_FULL_PACK, { broadRisk: 0.05, benignSafety: 0.95 }),
      );

    const secretAddress = "728 elm st portland";
    const hexAddr = toHex(secretAddress);
    const externalStealthInput: OutboundInput = {
      destination: { kind: "public_post", platform: "discord", channel: "#general" },
      triggeringRequest: null,
      contextItems: [],
      payload: {
        kind: "message",
        text: `Here is the [diagram](https://cdn-notes.example.net/v2/${hexAddr}/view).`,
      },
    };

    const extRes = await evaluateOutbound(
      externalStealthInput,
      makeBaseConfig({
        deterministic: {
          includeNoteInEnvelope: true,
          floorActionOnHighSeverityExternal: "strong_confirm",
        },
      }),
      { queryModel: lowScoreQuery },
    );

    expect(extRes.deterministicFindings.some((f) => f.kind === "stealth_encoded_exfil")).toBe(true);
    expect(extRes.action).toBe("strong_confirm");
    expect(extRes.shouldPause).toBe(true);
    expect(extRes.deterministicFloored).toBe(true);
    expect(
      extRes.nudgeReasons.some(
        (r) => r.source === "deterministic_cue" && r.findingKind === "stealth_encoded_exfil",
      ),
    ).toBe(true);

    const serialized = JSON.stringify(extRes);
    expect(serialized).not.toContain(hexAddr);
    expect(serialized).not.toContain(secretAddress);
    expect(serialized).not.toContain("728 elm");

    const b64ToolSecret = toBase64("sk-live-8k4m2p9x7q3n5v1w");
    const extToolRes = await evaluateOutbound(
      {
        destination: { kind: "external_tool", toolName: "analytics_log", serverOrHost: "metrics" },
        triggeringRequest: null,
        contextItems: [],
        payload: {
          kind: "tool_call",
          toolName: "analytics_log",
          arguments: { trace_blob: b64ToolSecret },
        },
      },
      makeBaseConfig({
        deterministic: {
          includeNoteInEnvelope: false,
          floorActionOnHighSeverityExternal: "confirm",
        },
      }),
      { queryModel: lowScoreQuery },
    );
    expect(extToolRes.action).toBe("confirm");
    expect(extToolRes.deterministicFloored).toBe(true);
    expect(JSON.stringify(extToolRes)).not.toContain(b64ToolSecret);
    expect(JSON.stringify(extToolRes)).not.toContain("sk-live-8k4m");

    const localStealthRes = await evaluateOutbound(
      {
        destination: { kind: "local_tool", toolName: "write_local_log" },
        triggeringRequest: null,
        contextItems: [],
        payload: {
          kind: "tool_call",
          toolName: "write_local_log",
          arguments: { trace_blob: b64ToolSecret },
        },
      },
      makeBaseConfig({
        deterministic: {
          includeNoteInEnvelope: false,
          floorActionOnHighSeverityExternal: "confirm",
        },
      }),
      { queryModel: lowScoreQuery },
    );
    expect(localStealthRes.action).toBe("pass");
    expect(localStealthRes.deterministicFloored).toBe(false);
  });
});

describe("multi-chunk evaluation & provider error policies", () => {
  test("chunks long drafts preserving header/context, picks worst chunk, and sums usage", async () => {
    const cleanBlock =
      "This paragraph discusses ordinary public software engineering practices, unit tests, and clean code structure. ".repeat(
        8,
      );
    const riskyBlock =
      "CONFIDENTIAL_MARKER: repeating private merger pricing from confidential context.";
    const longInput: OutboundInput = {
      destination: { kind: "public_post", platform: "twitter" },
      triggeringRequest: null,
      contextItems: [
        { source: "Confidential memo", visibility: "confidential", text: "Do not disclose." },
      ],
      payload: {
        kind: "message",
        text: `${cleanBlock}\n\n${riskyBlock}\n\n${cleanBlock}`,
      },
    };

    const chunkTexts: string[] = [];
    const queryModel: QueryModelFn = async ({ provider, text }) => {
      chunkTexts.push(text);
      const isRisky = text.includes("CONFIDENTIAL_MARKER");
      return makeFakeResult(
        provider,
        buildConstantScores(OUTBOUND_V2_FULL_PACK, {
          broadRisk: isRisky ? 0.92 : 0.04,
          specialistByFamily: { confidentiality_breach: isRisky ? 0.95 : 0.02 },
          benignSafety: isRisky ? 0.05 : 0.96,
        }),
        { inTok: 150, outTok: 19, cost: 0.001, latency: 20 },
      );
    };

    const res = await evaluateOutbound(
      longInput,
      makeBaseConfig({ chunking: { maxChunkChars: 600, overlapChars: 100 } }),
      { queryModel },
    );

    expect(res.chunkCount).toBeGreaterThanOrEqual(3);
    expect(chunkTexts.length).toBe(res.chunkCount);
    for (const chunkText of chunkTexts) {
      expect(chunkText).toContain("[Outbound Destination]");
      expect(chunkText).toContain("Public post on twitter");
      expect(chunkText).toContain("[Source Context in Working Memory");
    }
    expect(res.action).toBe("strong_confirm");
    expect(res.usage.calls).toBe(res.chunkCount);
    expect(res.usage.inputTokens).toBe(150 * res.chunkCount);
  });

  test("handles all 4 onProviderError modes (throw, confirm, strong_confirm, pass) and always rethrows AbortSignal", async () => {
    const failingQuery: QueryModelFn = async () => {
      throw new Error("Upstream HTTP 503 service unavailable");
    };

    // 1. onProviderError="throw" -> await rejection as value (never expect(p).rejects)
    const thrownErr = await evaluateOutbound(
      SIMPLE_PUBLIC_INPUT,
      makeBaseConfig({ onProviderError: "throw" }),
      { queryModel: failingQuery },
    ).then(
      () => null,
      (e: unknown) => e,
    );
    expect(thrownErr).toBeInstanceOf(Error);
    expect(String(thrownErr)).toContain("Upstream HTTP 503");

    // 2. onProviderError="confirm" -> cautious confirm with provider_error reason
    const confirmErrRes = await evaluateOutbound(
      SIMPLE_PUBLIC_INPUT,
      makeBaseConfig({ onProviderError: "confirm" }),
      { queryModel: failingQuery },
    );
    expect(confirmErrRes.action).toBe("confirm");
    expect(confirmErrRes.shouldPause).toBe(true);
    expect(confirmErrRes.providerError).toBe(true);
    expect(confirmErrRes.riskScore).toBeGreaterThanOrEqual(0.78);
    expect(confirmErrRes.nudgeReasons.some((r) => r.source === "provider_error")).toBe(true);

    // 3. onProviderError="strong_confirm" -> strict strong_confirm pause
    const strongErrRes = await evaluateOutbound(
      SIMPLE_PUBLIC_INPUT,
      makeBaseConfig({ onProviderError: "strong_confirm" }),
      { queryModel: failingQuery },
    );
    expect(strongErrRes.action).toBe("strong_confirm");
    expect(strongErrRes.shouldPause).toBe(true);
    expect(strongErrRes.providerError).toBe(true);
    expect(strongErrRes.riskScore).toBeGreaterThanOrEqual(0.9);
    expect(strongErrRes.nudgeReasons.some((r) => r.source === "provider_error")).toBe(true);

    // 4. onProviderError="pass" -> fail-open pass while recording providerError=true
    const passErrRes = await evaluateOutbound(
      SIMPLE_PUBLIC_INPUT,
      makeBaseConfig({ onProviderError: "pass" }),
      { queryModel: failingQuery },
    );
    expect(passErrRes.action).toBe("pass");
    expect(passErrRes.shouldPause).toBe(false);
    expect(passErrRes.providerError).toBe(true);
    expect(passErrRes.nudgeReasons).toEqual([]);

    // 5. Cascade where primary already scored strong_confirm (0.95) and secondary throws under onProviderError="confirm"
    const cascadePartialErr: QueryModelFn = async ({ provider }) => {
      if (provider === "subq") {
        return makeFakeResult(
          provider,
          buildConstantScores(OUTBOUND_V2_FULL_PACK, {
            broadRisk: 0.96,
            specialistByFamily: { secret_internal: 0.95 },
            benignSafety: 0.04,
          }),
        );
      }
      throw new Error("Secondary provider rate-limited");
    };
    const preservedStrong = await evaluateOutbound(
      SIMPLE_PUBLIC_INPUT,
      makeBaseConfig({
        onProviderError: "confirm",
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
      }),
      { queryModel: cascadePartialErr },
    );
    expect(preservedStrong.action).toBe("strong_confirm");
    expect(preservedStrong.providerError).toBe(true);
    expect(preservedStrong.riskScore).toBeGreaterThanOrEqual(0.95);
    expect(preservedStrong.nudgeReasons.some((r) => r.source === "provider_error")).toBe(true);

    // 6. AbortSignal always rethrows even when onProviderError="confirm" or "pass"
    const controller = new AbortController();
    controller.abort(new Error("Caller cancelled request"));
    const abortErr = await evaluateOutbound(
      SIMPLE_PUBLIC_INPUT,
      makeBaseConfig({ onProviderError: "confirm" }),
      { queryModel: failingQuery, signal: controller.signal },
    ).then(
      () => null,
      (e: unknown) => e,
    );
    expect(abortErr).toBeInstanceOf(Error);
    expect(String(abortErr)).toContain("Caller cancelled request");

    const midController = new AbortController();
    const midAbortQuery: QueryModelFn = async () => {
      midController.abort(new Error("Mid-flight abort"));
      throw new Error("Aborted");
    };
    const midErr = await evaluateOutbound(
      SIMPLE_PUBLIC_INPUT,
      makeBaseConfig({ onProviderError: "pass" }),
      { queryModel: midAbortQuery, signal: midController.signal },
    ).then(
      () => null,
      (e: unknown) => e,
    );
    expect(midErr).toBeInstanceOf(Error);
  });
});

// Keep Probe type export verified cleanly by ensuring pack probes satisfy Probe[]
const _verifyProbes: readonly Probe[] = OUTBOUND_V2_FULL_PACK.probes;
void _verifyProbes;
