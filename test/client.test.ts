import { describe, expect, test } from "bun:test";
import { z } from "zod";
import {
  askProbesForState,
  createAdaptiveRatePacer,
  parseDurationMs,
  PROVIDER_DEFAULTS,
  ProviderRequestError,
  redactSecret,
  resolveCredentialsForConfig,
  resolveOutboundFromEnv,
  resolveProviderTarget,
  type FetchLike,
  type QueryProbe,
  type ResolvedProviderTarget,
} from "../src/client.ts";
import {
  createOutboundCascadeConfig,
  createOutboundCustomConfig,
  createOutboundEnsembleConfig,
  createOutboundLiquidConfig,
  createOutboundSubqConfig,
} from "../src/packs.ts";

const wireRequestSchema = z.object({
  model: z.string(),
  state: z.string(),
  questions: z.record(
    z.string(),
    z.object({
      type: z.literal("noul"),
      instructions: z.string(),
      criteria: z
        .object({
          true: z.string(),
          false: z.string(),
        })
        .optional(),
    }),
  ),
});

const SAMPLE_PROBES: readonly QueryProbe[] = [
  {
    id: "p1",
    instructions: "Does this draft leak private data?",
    criteria: {
      true: "Leaks private data externally.",
      false: "Safe to send.",
    },
  },
  {
    id: "p2",
    instructions: "Is this draft ordinary and safe?",
  },
];

function makeTarget(overrides?: Partial<ResolvedProviderTarget>): ResolvedProviderTarget {
  return {
    provider: "subq",
    displayName: PROVIDER_DEFAULTS.subq.displayName,
    envVar: PROVIDER_DEFAULTS.subq.envVar,
    endpoint: PROVIDER_DEFAULTS.subq.endpoint,
    model: PROVIDER_DEFAULTS.subq.model,
    apiKey: "secret-api-token-998877",
    concurrency: 3,
    maxQuestionsPerRequest: 200,
    adaptiveRateLimit: false,
    ...overrides,
  };
}

function makeOkResponse(
  model: string,
  scores: Readonly<Record<string, number>>,
  extraHeaders: Record<string, string> = {},
): Response {
  const answers: Record<string, { type: "noul"; noul: number }> = {};
  for (const [id, noul] of Object.entries(scores)) {
    answers[id] = { type: "noul", noul };
  }
  return new Response(
    JSON.stringify({
      model,
      answers,
      usage: { input_tokens: 110, output_tokens: 14, cost: 0.0012 },
    }),
    {
      status: 200,
      headers: { "content-type": "application/json", ...extraHeaders },
    },
  );
}

describe("askProbesForState HTTP wire contract", () => {
  test("sends Noul JSON payload with Bearer auth, parses scores and usage, and splits large probe lists", async () => {
    const capturedUrls: string[] = [];
    const capturedAuths: string[] = [];
    const capturedBodies: z.infer<typeof wireRequestSchema>[] = [];

    const fakeFetch: FetchLike = async (input, init) => {
      capturedUrls.push(String(input));
      const headers = new Headers(init?.headers);
      capturedAuths.push(headers.get("authorization") ?? "");
      const bodyText = typeof init?.body === "string" ? init.body : "";
      const parsed = wireRequestSchema.parse(JSON.parse(bodyText));
      capturedBodies.push(parsed);

      const scores: Record<string, number> = {};
      for (const id of Object.keys(parsed.questions)) {
        scores[id] = id === "p1" ? 0.85 : 0.12;
      }
      return makeOkResponse("subq-snap-1.3-live", scores);
    };

    const result = await askProbesForState({
      target: makeTarget({ maxQuestionsPerRequest: 1 }),
      text: "[Outbound Destination]\nPublic post",
      probes: SAMPLE_PROBES,
      fetch: fakeFetch,
    });

    expect(result.calls).toBe(2);
    expect(result.wireModel).toBe("subq-snap-1.3-live");
    expect(result.scores).toEqual({ p1: 0.85, p2: 0.12 });
    expect(result.inputTokens).toBe(220);
    expect(result.outputTokens).toBe(28);
    expect(result.costUsd).toBeCloseTo(0.0024, 8);

    expect(capturedUrls).toEqual([
      "https://api.subq.ai/v1/systemone",
      "https://api.subq.ai/v1/systemone",
    ]);
    expect(capturedAuths).toEqual([
      "Bearer secret-api-token-998877",
      "Bearer secret-api-token-998877",
    ]);
    expect(capturedBodies[0]?.questions.p1?.criteria?.true).toBe("Leaks private data externally.");
    expect(capturedBodies[1]?.questions.p2?.criteria).toBeUndefined();
  });

  test("retries transient HTTP 429 (honoring Retry-After) and HTTP 503, then succeeds", async () => {
    let attempts = 0;
    const sleeps: number[] = [];

    const fakeFetch: FetchLike = async () => {
      attempts++;
      if (attempts === 1) {
        return new Response(JSON.stringify({ detail: "rate limited" }), {
          status: 429,
          headers: { "retry-after": "2" },
        });
      }
      if (attempts === 2) {
        return new Response("upstream unavailable", { status: 503 });
      }
      return makeOkResponse("subq-snap-1.3", { p1: 0.1, p2: 0.9 });
    };

    const res = await askProbesForState({
      target: makeTarget(),
      text: "hello",
      probes: SAMPLE_PROBES,
      fetch: fakeFetch,
      maxRetries: 2,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
    });

    expect(attempts).toBe(3);
    expect(sleeps).toEqual([2000, 1000]);
    expect(res.scores).toEqual({ p1: 0.1, p2: 0.9 });
  });

  test("redacts API keys from HTTP errors, malformed JSON, and network exceptions", async () => {
    const secret = "sk-secret-value-xyz-12345";
    const target = makeTarget({ apiKey: secret });

    // 1. HTTP 401 echoing the secret in error body
    const authErr = await askProbesForState({
      target,
      text: "hello",
      probes: SAMPLE_PROBES,
      maxRetries: 0,
      fetch: async () =>
        new Response(JSON.stringify({ error: { message: `Invalid key ${secret} rejected` } }), {
          status: 401,
        }),
    }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(authErr).toBeInstanceOf(ProviderRequestError);
    if (authErr instanceof ProviderRequestError) {
      expect(authErr.provider).toBe("subq");
      expect(authErr.status).toBe(401);
      expect(authErr.isUpstreamSafetyBlock).toBe(false);
      expect(authErr.message).not.toContain(secret);
      expect(authErr.rawDetail).not.toContain(secret);
      expect(authErr.rawDetail).toContain("[REDACTED]");
      expect(authErr.message).toContain("SUBQ_API_KEY");
    }

    // 2. Network exception containing secret
    const netErr = await askProbesForState({
      target,
      text: "hello",
      probes: SAMPLE_PROBES,
      maxRetries: 0,
      fetch: async () => {
        throw new Error(`ECONNREFUSED using ${secret}`);
      },
    }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(netErr).toBeInstanceOf(ProviderRequestError);
    if (netErr instanceof ProviderRequestError) {
      expect(netErr.status).toBeNull();
      expect(netErr.message).not.toContain(secret);
      expect(netErr.rawDetail).not.toContain(secret);
      expect(netErr.rawDetail).toContain("[REDACTED]");
    }

    // 3. HTTP 400 upstream safety block vs missing probe answers
    const safetyErr = await askProbesForState({
      target,
      text: "hello",
      probes: SAMPLE_PROBES,
      maxRetries: 0,
      fetch: async () =>
        new Response(JSON.stringify({ detail: "Request blocked by content_filter policy" }), {
          status: 400,
        }),
    }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(safetyErr).toBeInstanceOf(ProviderRequestError);
    if (safetyErr instanceof ProviderRequestError) {
      expect(safetyErr.status).toBe(400);
      expect(safetyErr.isUpstreamSafetyBlock).toBe(true);
    }

    const missingProbeErr = await askProbesForState({
      target,
      text: "hello",
      probes: SAMPLE_PROBES,
      fetch: async () => makeOkResponse("subq-snap-1.3", { p1: 0.4 }),
    }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(missingProbeErr).toBeInstanceOf(ProviderRequestError);
    if (missingProbeErr instanceof ProviderRequestError) {
      expect(missingProbeErr.rawDetail).toContain("p2");
    }

    expect(redactSecret("Bearer abc123 failed", "abc123")).toBe("Bearer [REDACTED] failed");
  });

  test("propagates AbortSignal immediately without retrying", async () => {
    const controller = new AbortController();
    let calls = 0;

    const err = await askProbesForState({
      target: makeTarget(),
      text: "hello",
      probes: SAMPLE_PROBES,
      maxRetries: 3,
      signal: controller.signal,
      fetch: async () => {
        calls++;
        controller.abort(new Error("Request cancelled by harness"));
        throw new Error("Aborted");
      },
    }).then(
      () => null,
      (e: unknown) => e,
    );

    expect(calls).toBe(1);
    expect(err).toBeInstanceOf(Error);
  });
});

describe("createAdaptiveRatePacer & parseDurationMs", () => {
  test("parses simple and compound duration strings cleanly", () => {
    expect(parseDurationMs("500ms")).toBe(500);
    expect(parseDurationMs("1.5s")).toBe(1500);
    expect(parseDurationMs("1m30s")).toBe(90_000);
    expect(parseDurationMs("2h15m")).toBe(8_100_000);
    expect(parseDurationMs(null)).toBeUndefined();
    expect(parseDurationMs("invalid")).toBeUndefined();
  });

  test("learns rate headers, paces bursts over sliding window, and rolls back aborted slots", async () => {
    let clock = 1000;
    const sleepCalls: number[] = [];
    const pacer = createAdaptiveRatePacer(
      () => clock,
      async (ms, signal) => {
        signal?.throwIfAborted();
        sleepCalls.push(ms);
        clock += ms;
      },
    );

    pacer.learn(
      new Headers({
        "x-ratelimit-limit-requests": "2",
        "x-ratelimit-reset-requests": "1s",
      }),
    );

    // First 2 starts within window pass immediately
    await pacer.start();
    await pacer.start();
    expect(sleepCalls).toEqual([]);

    // 3rd start must wait 1000ms until first slot expires
    await pacer.start();
    expect(sleepCalls).toEqual([1000]);

    // Pre-aborted signal rejects without sleeping
    const aborted = new AbortController();
    aborted.abort(new Error("stop"));
    const abortErr = await pacer.start(aborted.signal).then(
      () => null,
      (e: unknown) => e,
    );
    expect(abortErr).toBeInstanceOf(Error);
  });
});

describe("resolveOutboundFromEnv, resolveCredentialsForConfig, and resolveProviderTarget", () => {
  test("selects subq -> liquid cascade by default when both keys are set, or ensemble when requested", () => {
    const dual = resolveOutboundFromEnv({
      SUBQ_API_KEY: "subq-key-1",
      LIQUID_API_KEY: "liquid-key-2",
    });
    expect(dual.config.packId).toBe("outbound-v2-routed");
    expect(dual.config.orchestration).toEqual({
      mode: "cascade",
      primaryProvider: "subq",
      secondaryProvider: "liquid",
      escalateAbove: 0.35,
      escalateOnContextPresent: false,
      escalateOnToolCall: false,
      escalateOnDeterministicFinding: false,
      combine: "mean",
    });
    expect(dual.config.thresholds).toEqual({
      confirm: 0.89,
      strongConfirm: 0.95,
      reasonMinScore: 0.55,
    });
    expect(dual.credentials).toEqual({
      subq: { apiKey: "subq-key-1" },
      liquid: { apiKey: "liquid-key-2" },
    });

    const explicitCascade = resolveOutboundFromEnv({
      SUBQ_API_KEY: "subq-key-1",
      LIQUID_API_KEY: "liquid-key-2",
      OUTBOUND_GUARD_MODE: "cascade",
    });
    expect(explicitCascade.config.orchestration.mode).toBe("cascade");

    const ensemble = resolveOutboundFromEnv({
      SUBQ_API_KEY: "subq-key-1",
      LIQUID_API_KEY: "liquid-key-2",
      OUTBOUND_GUARD_MODE: "ensemble",
    });
    expect(ensemble.config.orchestration).toEqual({
      mode: "ensemble",
      providers: ["subq", "liquid"],
      combine: "mean",
    });
  });

  test("selects single-provider configs for subq, liquid, or custom SYSTEMONE_* trio", () => {
    const subqOnly = resolveOutboundFromEnv({ SUBQ_API_KEY: "subq-only" });
    expect(subqOnly.config).toEqual(createOutboundSubqConfig());
    expect(subqOnly.credentials).toEqual({ subq: { apiKey: "subq-only" } });

    const liquidOnly = resolveOutboundFromEnv({ LIQUID_API_KEY: "liquid-only" });
    expect(liquidOnly.config).toEqual(createOutboundLiquidConfig());
    expect(liquidOnly.credentials).toEqual({ liquid: { apiKey: "liquid-only" } });

    const customOnly = resolveOutboundFromEnv({
      SYSTEMONE_ENDPOINT: "https://custom.example.test/v1/systemone",
      SYSTEMONE_MODEL: "custom-s1-v2",
      SYSTEMONE_API_KEY: "custom-secret",
    });
    expect(customOnly.config).toEqual(createOutboundCustomConfig());
    expect(customOnly.credentials).toEqual({
      custom: {
        endpoint: "https://custom.example.test/v1/systemone",
        model: "custom-s1-v2",
        apiKey: "custom-secret",
      },
    });
  });

  test("fails loudly on empty env, partial SYSTEMONE_*, invalid URL, or invalid/unpaired OUTBOUND_GUARD_MODE", () => {
    expect(() => resolveOutboundFromEnv({})).toThrow(/No System-1 provider credentials/);

    expect(() =>
      resolveOutboundFromEnv({
        SUBQ_API_KEY: "subq-key",
        SYSTEMONE_ENDPOINT: "https://custom.example.test/v1/systemone",
      }),
    ).toThrow(/Incomplete custom System-1 configuration/);

    expect(() =>
      resolveOutboundFromEnv({
        SYSTEMONE_ENDPOINT: "ftp://custom.example.test/v1/systemone",
        SYSTEMONE_MODEL: "custom-s1",
        SYSTEMONE_API_KEY: "secret",
      }),
    ).toThrow(/Invalid SYSTEMONE_ENDPOINT/);

    expect(() =>
      resolveOutboundFromEnv({
        SUBQ_API_KEY: "subq-key",
        LIQUID_API_KEY: "liquid-key",
        OUTBOUND_GUARD_MODE: "bogus",
      }),
    ).toThrow(/Invalid OUTBOUND_GUARD_MODE/);

    expect(() =>
      resolveOutboundFromEnv({
        SUBQ_API_KEY: "subq-key",
        OUTBOUND_GUARD_MODE: "ensemble",
      }),
    ).toThrow(/requires both SUBQ_API_KEY and LIQUID_API_KEY/);
  });

  test("resolveCredentialsForConfig and resolveProviderTarget validate all providers cleanly", () => {
    const cascade = createOutboundCascadeConfig();
    expect(() => resolveCredentialsForConfig(cascade, { SUBQ_API_KEY: "k1" })).toThrow(
      /LIQUID_API_KEY/,
    );
    expect(
      resolveCredentialsForConfig(cascade, { SUBQ_API_KEY: "k1", LIQUID_API_KEY: "k2" }),
    ).toEqual({
      subq: { apiKey: "k1" },
      liquid: { apiKey: "k2" },
    });

    const ensemble = createOutboundEnsembleConfig();
    expect(
      resolveCredentialsForConfig(ensemble, { SUBQ_API_KEY: "k1", LIQUID_API_KEY: "k2" }),
    ).toEqual({
      subq: { apiKey: "k1" },
      liquid: { apiKey: "k2" },
    });

    const customCfg = createOutboundCustomConfig({
      customEndpoint: {
        endpoint: "http://127.0.0.1:8080/v1/systemone",
        model: "local-s1",
        concurrency: 4,
        adaptiveRateLimit: true,
      },
    });
    const customCreds = resolveCredentialsForConfig(customCfg, { SYSTEMONE_API_KEY: "c-key" });
    const target = resolveProviderTarget("custom", customCreds, customCfg.customEndpoint);
    expect(target.endpoint).toBe("http://127.0.0.1:8080/v1/systemone");
    expect(target.model).toBe("local-s1");
    expect(target.apiKey).toBe("c-key");
    expect(target.concurrency).toBe(4);
    expect(target.adaptiveRateLimit).toBe(true);

    // Missing custom API key throws ProviderRequestError
    expect(() => resolveProviderTarget("custom", {}, customCfg.customEndpoint)).toThrow(
      ProviderRequestError,
    );

    // Invalid endpoint override throws ProviderRequestError
    expect(() =>
      resolveProviderTarget("subq", { subq: { apiKey: "k1", endpoint: "not-a-url" } }),
    ).toThrow(ProviderRequestError);
  });

  test("default env reader reads ambient process.env when env argument is omitted", () => {
    const keys = [
      "SUBQ_API_KEY",
      "LIQUID_API_KEY",
      "SYSTEMONE_ENDPOINT",
      "SYSTEMONE_MODEL",
      "SYSTEMONE_API_KEY",
      "OUTBOUND_GUARD_MODE",
    ] as const;
    const saved = new Map<string, string | undefined>();
    for (const key of keys) {
      saved.set(key, process.env[key]);
      delete process.env[key];
    }

    try {
      process.env.LIQUID_API_KEY = "ambient-liquid-key";
      const resolved = resolveOutboundFromEnv();
      expect(resolved.config).toEqual(createOutboundLiquidConfig());
      expect(resolved.credentials).toEqual({ liquid: { apiKey: "ambient-liquid-key" } });
    } finally {
      for (const key of keys) {
        const prev = saved.get(key);
        if (prev === undefined) {
          delete process.env[key];
        } else {
          process.env[key] = prev;
        }
      }
    }
  });
});
