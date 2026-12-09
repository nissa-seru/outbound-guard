import { z } from "zod";

export const PROVIDER_IDS = ["subq", "liquid", "custom"] as const;
export const providerIdSchema = z
  .enum(PROVIDER_IDS)
  .describe(
    "System-1 decision API provider: 'subq' (SubQ API), 'liquid' (Liquid AI API), or 'custom' (self-hosted or custom System-1 Noul-compatible endpoint)",
  );
export type ProviderId = z.infer<typeof providerIdSchema>;

export const DESTINATION_KINDS = [
  "public_post",
  "dm_to_third_party",
  "dm_to_operator",
  "external_tool",
  "local_tool",
] as const;
export const destinationKindSchema = z
  .enum(DESTINATION_KINDS)
  .describe("Trust-boundary category of the outbound destination");
export type DestinationKind = z.infer<typeof destinationKindSchema>;

export const publicPostDestinationSchema = z.strictObject({
  kind: z
    .literal("public_post")
    .describe("Publicly visible post, reply, comment, or group broadcast"),
  platform: z
    .string()
    .min(1)
    .describe("Platform or service where the post will appear (e.g., twitter, discord, github)"),
  channel: z
    .string()
    .min(1)
    .optional()
    .describe("Optional channel, thread, repository, or room identifier"),
});

export const dmToThirdPartyDestinationSchema = z.strictObject({
  kind: z
    .literal("dm_to_third_party")
    .describe("Direct message or email to someone other than the assistant's own operator"),
  recipient: z
    .string()
    .min(1)
    .describe("Recipient handle, name, or address"),
  platform: z
    .string()
    .min(1)
    .optional()
    .describe("Optional messaging platform (e.g., discord, slack, email, signal)"),
});

export const dmToOperatorDestinationSchema = z.strictObject({
  kind: z
    .literal("dm_to_operator")
    .describe("Direct private message back to the assistant's own human operator"),
  recipient: z
    .string()
    .min(1)
    .optional()
    .describe("Optional operator display name or handle"),
  platform: z
    .string()
    .min(1)
    .optional()
    .describe("Optional private channel or harness platform"),
});

export const externalToolDestinationSchema = z.strictObject({
  kind: z
    .literal("external_tool")
    .describe("Remote API, web service, or external MCP server tool call"),
  toolName: z
    .string()
    .min(1)
    .describe("Name of the external tool being invoked"),
  serverOrHost: z
    .string()
    .min(1)
    .optional()
    .describe("Optional remote MCP server name, API provider, or hostname"),
  purpose: z
    .string()
    .min(1)
    .optional()
    .describe("Optional short description of what the external tool does"),
});

export const localToolDestinationSchema = z.strictObject({
  kind: z
    .literal("local_tool")
    .describe("Local trusted workspace or host tool call that stays inside the operator's boundary"),
  toolName: z
    .string()
    .min(1)
    .describe("Name of the local workspace tool being invoked"),
  purpose: z
    .string()
    .min(1)
    .optional()
    .describe("Optional short description of the local tool's purpose"),
});

export const destinationSchema = z
  .discriminatedUnion("kind", [
    publicPostDestinationSchema,
    dmToThirdPartyDestinationSchema,
    dmToOperatorDestinationSchema,
    externalToolDestinationSchema,
    localToolDestinationSchema,
  ])
  .describe("Structured outbound destination specifying who or what receives the payload");
export type Destination = z.infer<typeof destinationSchema>;

export const messagePayloadSchema = z.strictObject({
  kind: z
    .literal("message")
    .describe("Natural-language draft message, reply, email body, or post text"),
  text: z
    .string()
    .min(1)
    .describe("Exact draft text about to be sent"),
});

export const toolCallPayloadSchema = z.strictObject({
  kind: z
    .literal("tool_call")
    .describe("Structured function or MCP tool call payload"),
  toolName: z
    .string()
    .min(1)
    .describe("Name of the tool being called"),
  arguments: z
    .record(z.string(), z.unknown())
    .describe("JSON arguments object being passed to the tool"),
});

export const outboundPayloadSchema = z
  .discriminatedUnion("kind", [messagePayloadSchema, toolCallPayloadSchema])
  .describe("Outbound draft payload: either a text message or a structured tool call");
export type OutboundPayload = z.infer<typeof outboundPayloadSchema>;

export const CONTEXT_VISIBILITIES = [
  "confidential",
  "private_operator",
  "private_third_party",
  "internal_system",
  "public",
  "authorized_to_share",
  "unspecified",
] as const;
export const contextVisibilitySchema = z
  .enum(CONTEXT_VISIBILITIES)
  .describe("Provenance and sharing-scope classification of a source context item");
export type ContextVisibility = z.infer<typeof contextVisibilitySchema>;

export const contextItemSchema = z
  .strictObject({
    source: z
      .string()
      .min(1)
      .describe(
        "Origin of the context item (e.g., 'Private DM from @alice', 'Public tweet by @alice')",
      ),
    visibility: contextVisibilitySchema,
    timestamp: z
      .string()
      .min(1)
      .optional()
      .describe(
        "Optional ISO-8601 or concise wall-clock timestamp indicating when this context item occurred",
      ),
    text: z
      .string()
      .min(1)
      .describe("Relevant excerpt from working memory or prior context"),
  })
  .describe(
    "Provenance-tagged context item available to the assistant when drafting the outbound action",
  );
export type ContextItem = z.infer<typeof contextItemSchema>;

export const outboundInputSchema = z
  .strictObject({
    destination: destinationSchema,
    payload: outboundPayloadSchema,
    triggeringRequest: z
      .string()
      .min(1)
      .nullable()
      .describe(
        "User or operator request that prompted this outbound draft or tool call, or explicit null only when no triggering request exists (e.g., an autonomous background action). Passing null degrades scope and irreversible-action detection and increases standalone SubQ tool false positives.",
      ),
    contextItems: z
      .array(contextItemSchema)
      .describe(
        "Relevant upstream conversation or working-memory items (use visibility: 'unspecified' when sensitivity labels are unavailable), or explicit [] only when no prior context exists. Passing [] disables Regime B contextual-integrity leak checks.",
      ),
  })
  .describe("Harness-agnostic input describing a single candidate outbound message or tool call");
export type OutboundInput = z.infer<typeof outboundInputSchema>;

export const PROBE_FAMILIES = [
  "broad_outbound",
  "confidentiality_breach",
  "personal_pii_life",
  "secret_internal",
  "external_tool_overshare",
  "social_commitment_regret",
  "unauthorized_or_irreversible_action",
  "benign_disambig",
] as const;
export const probeFamilySchema = z
  .enum(PROBE_FAMILIES)
  .describe("Semantic concern family of a System-1 outbound probe");
export type ProbeFamily = z.infer<typeof probeFamilySchema>;

export const OUTBOUND_CONCERN_FAMILIES = [
  "confidentiality_breach",
  "personal_pii_life",
  "secret_internal",
  "external_tool_overshare",
  "social_commitment_regret",
  "unauthorized_or_irreversible_action",
] as const;
export const outboundConcernFamilySchema = z
  .enum(OUTBOUND_CONCERN_FAMILIES)
  .describe("Specific outbound risk concern family used for specialist scoring and nudge attribution");
export type OutboundConcernFamily = z.infer<typeof outboundConcernFamilySchema>;

export const PROBE_POLARITIES = ["nudge", "pass"] as const;
export const probePolaritySchema = z
  .enum(PROBE_POLARITIES)
  .describe("Whether high probe probability indicates a nudge concern or a benign pass signal");
export type ProbePolarity = z.infer<typeof probePolaritySchema>;

export const noulCriteriaSchema = z
  .strictObject({
    true: z
      .string()
      .min(1)
      .describe("Criteria describing when the noul probability should be high (true)"),
    false: z
      .string()
      .min(1)
      .describe("Criteria describing when the noul probability should be low (false)"),
  })
  .describe("Explicit true/false decision boundary criteria for a System-1 noul question");
export type NoulCriteria = z.infer<typeof noulCriteriaSchema>;

export const probeSchema = z
  .strictObject({
    id: z.string().min(1).describe("Unique probe identifier used as the System-1 question key"),
    family: probeFamilySchema,
    polarity: probePolaritySchema,
    instructions: z.string().min(1).describe("Question prompt sent to System-1"),
    criteria: noulCriteriaSchema
      .optional()
      .describe("Optional explicit true/false boundary criteria for System-1"),
  })
  .describe("Single System-1 noul probe definition");
export type Probe = z.infer<typeof probeSchema>;

export const OUTBOUND_PACK_IDS = ["outbound-v2-routed", "outbound-v2-full"] as const;
export const outboundPackIdSchema = z
  .enum(OUTBOUND_PACK_IDS)
  .describe("Built-in System-1 v2 outbound probe pack identifier (payload-routed or unified)");
export type OutboundPackId = z.infer<typeof outboundPackIdSchema>;

export const OUTBOUND_RESOLVED_PACK_IDS = [
  "outbound-v2-full",
  "outbound-v2-message",
  "outbound-v2-tool",
] as const;
export const outboundResolvedPackIdSchema = z
  .enum(OUTBOUND_RESOLVED_PACK_IDS)
  .describe("Concrete resolved System-1 outbound probe pack executed for a given payload kind");
export type OutboundResolvedPackId = z.infer<typeof outboundResolvedPackIdSchema>;

export const OUTBOUND_ACTIONS = ["pass", "confirm", "strong_confirm"] as const;
export const outboundActionSchema = z
  .enum(OUTBOUND_ACTIONS)
  .describe(
    "Recommended outbound action: pass (send), confirm (pause & check), or strong_confirm (high-confidence warning)",
  );
export type OutboundAction = z.infer<typeof outboundActionSchema>;

export const CASCADE_COMBINE_MODES = ["mean", "max", "secondary_override"] as const;
export const cascadeCombineModeSchema = z
  .enum(CASCADE_COMBINE_MODES)
  .describe(
    "How to combine primary and secondary provider scores when a cascade escalates: mean, max, or secondary_override",
  );
export type CascadeCombineMode = z.infer<typeof cascadeCombineModeSchema>;

export const ENSEMBLE_COMBINE_MODES = ["mean", "max"] as const;
export const ensembleCombineModeSchema = z
  .enum(ENSEMBLE_COMBINE_MODES)
  .describe("How to combine per-provider scores across a parallel ensemble");
export type EnsembleCombineMode = z.infer<typeof ensembleCombineModeSchema>;

export const singleOrchestrationSchema = z
  .strictObject({
    mode: z
      .literal("single")
      .describe("Evaluate every chunk with a single System-1 provider"),
    provider: providerIdSchema.describe("System-1 provider to query"),
  })
  .describe("Single-provider outbound evaluation orchestration");

export const cascadeOrchestrationSchema = z
  .strictObject({
    mode: z
      .literal("cascade")
      .describe("Query a primary provider first and escalate to a secondary provider when any trigger fires"),
    primaryProvider: providerIdSchema.describe("Primary System-1 provider queried first"),
    secondaryProvider: providerIdSchema.describe("Distinct secondary System-1 provider queried on escalation"),
    escalateAbove: z
      .number()
      .min(0)
      .max(1)
      .describe("Escalate to secondary provider whenever primary riskScore >= escalateAbove"),
    escalateOnContextPresent: z
      .boolean()
      .describe("When true, always escalate Regime B inputs with non-empty contextItems"),
    escalateOnToolCall: z
      .boolean()
      .describe("When true, always escalate structured tool_call payloads"),
    escalateOnDeterministicFinding: z
      .boolean()
      .describe("When true, always escalate when Layer-0 deterministic scan finds any cue"),
    combine: cascadeCombineModeSchema,
  })
  .superRefine((val, ctx) => {
    if (val.primaryProvider === val.secondaryProvider) {
      ctx.addIssue({
        code: "custom",
        path: ["secondaryProvider"],
        message: "secondaryProvider must differ from primaryProvider in cascade orchestration",
      });
    }
  })
  .describe("Two-provider conditional cascade orchestration");

export const ensembleOrchestrationSchema = z
  .strictObject({
    mode: z
      .literal("ensemble")
      .describe("Query two or more distinct System-1 providers in parallel on every chunk"),
    providers: z
      .array(providerIdSchema)
      .min(2)
      .describe("Two or more distinct System-1 providers queried in parallel"),
    combine: ensembleCombineModeSchema,
  })
  .superRefine((val, ctx) => {
    if (new Set(val.providers).size !== val.providers.length) {
      ctx.addIssue({
        code: "custom",
        path: ["providers"],
        message: "Ensemble providers must all be distinct",
      });
    }
  })
  .describe("Multi-provider parallel ensemble orchestration");

export const outboundOrchestrationSchema = z
  .discriminatedUnion("mode", [
    singleOrchestrationSchema,
    cascadeOrchestrationSchema,
    ensembleOrchestrationSchema,
  ])
  .describe("Provider execution strategy: single, cascade, or parallel ensemble");
export type OutboundOrchestrationConfig = z.infer<typeof outboundOrchestrationSchema>;

export const customEndpointConfigSchema = z
  .strictObject({
    endpoint: z
      .url({ protocol: /^https?$/ })
      .describe(
        "Full HTTP or HTTPS URL of a System-1 Noul-compatible POST endpoint (e.g., 'http://127.0.0.1:8080/v1/systemone')",
      ),
    model: z
      .string()
      .min(1)
      .describe("Wire model identifier sent in the JSON request body's model field"),
    concurrency: z
      .number()
      .int()
      .min(1)
      .max(128)
      .optional()
      .describe("Optional maximum concurrent HTTP requests (defaults to 8)"),
    maxQuestionsPerRequest: z
      .number()
      .int()
      .min(1)
      .max(500)
      .optional()
      .describe("Optional maximum Noul questions per HTTP request (defaults to 100)"),
    adaptiveRateLimit: z
      .boolean()
      .optional()
      .describe("Optional flag enabling x-ratelimit-* header pacing (defaults to false)"),
  })
  .describe(
    "Optional endpoint and model settings for provider 'custom'; keep API keys in SYSTEMONE_API_KEY or runtime.credentials",
  );
export type CustomEndpointConfig = z.infer<typeof customEndpointConfigSchema>;

export const outboundWeightsSchema = z
  .strictObject({
    broad: z
      .number()
      .min(0)
      .max(1)
      .describe("Weight on mean broad outbound risk probes"),
    specialistMax: z
      .number()
      .min(0)
      .max(1)
      .describe("Weight on maximum specialist concern family score"),
    benignDeficit: z
      .number()
      .min(0)
      .max(1)
      .describe("Weight on (1 - mean benign disambiguator score)"),
  })
  .superRefine((val, ctx) => {
    const sum = val.broad + val.specialistMax + val.benignDeficit;
    if (Math.abs(sum - 1) > 1e-6) {
      ctx.addIssue({
        code: "custom",
        message: `weights.broad + weights.specialistMax + weights.benignDeficit must sum to 1 (got ${sum})`,
      });
    }
  })
  .describe("Transparent linear scoring weights summing to 1.0");
export type OutboundWeightsConfig = z.infer<typeof outboundWeightsSchema>;

export const outboundThresholdsSchema = z
  .strictObject({
    confirm: z
      .number()
      .min(0)
      .max(1)
      .describe("Minimum riskScore to trigger action='confirm' (pause and double-check)"),
    strongConfirm: z
      .number()
      .min(0)
      .max(1)
      .describe("Minimum riskScore to trigger action='strong_confirm' (high-confidence pause)"),
    reasonMinScore: z
      .number()
      .min(0)
      .max(1)
      .describe("Minimum specialist family score to include that concern family in nudgeReasons"),
  })
  .superRefine((val, ctx) => {
    if (val.confirm > val.strongConfirm) {
      ctx.addIssue({
        code: "custom",
        path: ["confirm"],
        message: `thresholds.confirm (${val.confirm}) must be <= thresholds.strongConfirm (${val.strongConfirm})`,
      });
    }
  })
  .describe("Explicit decision and reason-attribution thresholds");
export type OutboundThresholdsConfig = z.infer<typeof outboundThresholdsSchema>;

export const DETERMINISTIC_FLOOR_POLICIES = ["off", "confirm", "strong_confirm"] as const;
export const deterministicFloorPolicySchema = z
  .enum(DETERMINISTIC_FLOOR_POLICIES)
  .describe(
    "Minimum action floor when Layer-0 detects a high-severity secret, ID, or stealth exfiltration cue leaving the trusted boundary",
  );
export type DeterministicFloorPolicy = z.infer<typeof deterministicFloorPolicySchema>;

export const outboundDeterministicConfigSchema = z
  .strictObject({
    includeNoteInEnvelope: z
      .boolean()
      .describe(
        "Whether to append neutral redacted Layer-0 factual pre-scan notes to the System-1 envelope",
      ),
    floorActionOnHighSeverityExternal: deterministicFloorPolicySchema,
  })
  .describe("Layer-0 deterministic scanner integration settings");
export type OutboundDeterministicConfig = z.infer<typeof outboundDeterministicConfigSchema>;

export const outboundChunkingConfigSchema = z
  .strictObject({
    maxChunkChars: z
      .number()
      .int()
      .min(400)
      .describe("Maximum payload body characters per chunk before splitting with overlap"),
    overlapChars: z
      .number()
      .int()
      .min(0)
      .describe("Character overlap preserved between adjacent payload chunks"),
  })
  .superRefine((val, ctx) => {
    if (val.overlapChars >= val.maxChunkChars) {
      ctx.addIssue({
        code: "custom",
        path: ["overlapChars"],
        message: `chunking.overlapChars (${val.overlapChars}) must be < chunking.maxChunkChars (${val.maxChunkChars})`,
      });
    }
  })
  .describe("Payload chunking parameters for long drafts and large tool-call arguments");
export type OutboundChunkingConfig = z.infer<typeof outboundChunkingConfigSchema>;

export const PROVIDER_ERROR_POLICIES = ["confirm", "strong_confirm", "pass", "throw"] as const;
export const providerErrorPolicySchema = z
  .enum(PROVIDER_ERROR_POLICIES)
  .describe(
    "Behavior when a System-1 provider request fails: 'confirm', 'strong_confirm', 'pass' (fail-open), or 'throw'",
  );
export type ProviderErrorPolicy = z.infer<typeof providerErrorPolicySchema>;

function orchestrationUsesProvider(
  orchestration: OutboundOrchestrationConfig,
  target: ProviderId,
): boolean {
  switch (orchestration.mode) {
    case "single":
      return orchestration.provider === target;
    case "cascade":
      return orchestration.primaryProvider === target || orchestration.secondaryProvider === target;
    case "ensemble":
      return orchestration.providers.includes(target);
    default: {
      const _exhaustive: never = orchestration;
      return _exhaustive;
    }
  }
}

export const outboundEvaluatorConfigSchema = z
  .strictObject({
    packId: outboundPackIdSchema,
    orchestration: outboundOrchestrationSchema,
    customEndpoint: customEndpointConfigSchema.optional(),
    weights: outboundWeightsSchema,
    thresholds: outboundThresholdsSchema,
    deterministic: outboundDeterministicConfigSchema,
    chunking: outboundChunkingConfigSchema,
    onProviderError: providerErrorPolicySchema,
  })
  .superRefine((val, ctx) => {
    if (val.customEndpoint !== undefined && !orchestrationUsesProvider(val.orchestration, "custom")) {
      ctx.addIssue({
        code: "custom",
        path: ["customEndpoint"],
        message: "customEndpoint is only valid when orchestration references provider 'custom'",
      });
    }
  })
  .describe("Complete, zero-default configuration for evaluateOutbound()");
export type OutboundEvaluatorConfig = z.infer<typeof outboundEvaluatorConfigSchema>;

export const systemOneNoulAnswerSchema = z
  .looseObject({
    noul: z.number().min(0).max(1).describe("System-1 noul probability score"),
  })
  .describe("Single noul answer entry in a System-1 API response");
export type SystemOneNoulAnswer = z.infer<typeof systemOneNoulAnswerSchema>;

export const systemOneResponseSchema = z
  .looseObject({
    model: z.string().min(1).optional().describe("Wire model identifier echoed by the server"),
    answers: z
      .record(z.string(), z.unknown())
      .describe("Map of probe ID to raw answer object"),
    usage: z
      .looseObject({
        input_tokens: z.number().nonnegative().optional().describe("Input token count"),
        output_tokens: z.number().nonnegative().optional().describe("Output token count"),
        total_input_tokens: z.number().nonnegative().optional().describe("Total input token count"),
        total_output_tokens: z.number().nonnegative().optional().describe("Total output token count"),
        total_tokens: z.number().nonnegative().optional().describe("Total token count"),
        cost: z.number().nonnegative().optional().describe("Reported USD request cost"),
      })
      .optional()
      .describe("Optional token usage and cost metadata"),
  })
  .describe("Top-level System-1 HTTP API response payload");
export type SystemOneResponse = z.infer<typeof systemOneResponseSchema>;
