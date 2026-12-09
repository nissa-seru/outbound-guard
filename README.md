# outbound-guard

A standalone TypeScript library that screens outbound agent messages and tool calls before they leave your process boundary. It runs calibrated System-1 decision probes (`subq-snap-1.3` from SubQ, `d1.3-ultra` from Liquid AI, or a custom System-1 Noul-compatible endpoint) alongside a deterministic Layer-0 scanner, and returns a structured `pass`, `confirm`, or `strong_confirm` signal with specific reasons.

## What it does

`evaluateOutbound` catches contextual and scope mistakes before a draft reply or external tool call executes:

- Repeating confidential, private, or embargoed source context to an unauthorized audience.
- Volunteering personal identifying information (PII) or private life details about the operator or a third party.
- Exposing live credentials, private keys, internal prompt or scratchpad text, personal local filesystem paths, or stealth-encoded data inside URLs, tracking pixels, HTML comments, or tool arguments.
- Oversharing private context into remote MCP servers, web search queries, webhooks, or public issue trackers.
- Making unauthorized financial, legal, or public commitments, or speaking out of turn.
- Executing unrequested, destructive, live, or scope-exceeding actions, or defying a newer operator stop-order.

The library has zero Node built-in imports (`node:*`) and zero Bun-only runtime calls inside `src/`. It depends only on `zod` v4 and standard Web APIs (`fetch`, `AbortSignal`, `TextDecoder`, `atob`, `btoa`, `performance.now`, `setTimeout`), so Bun, Deno, Node 22+, edge workers, and bundlers can import it directly.

## Why a library instead of an MCP server

An inbound prompt-injection scanner benefits from running as an MCP server because it sits before untrusted bytes enter the model context window and enforces zero-echo quarantine.

Outbound checking has the opposite geometry. The agent already holds the sensitive context and is about to emit a message or tool call. Voluntary self-check MCP tools fail when the agent is distracted or steered, and they force the model to serialize its own provenance-tagged `contextItems`. Placing `evaluateOutbound` directly inside the agent harness on message-send and tool-dispatch keeps provenance, destination classification, and confirmation policy outside the model's control.

## Install

Requires [Bun](https://bun.sh) 1.4 or newer for local checks, or any runtime that imports TypeScript modules directly with `zod@^4`.

```bash
bun install
```

## Quick start

Configure credentials via environment variables (`SUBQ_API_KEY`, `LIQUID_API_KEY`, or `SYSTEMONE_*`), call `resolveOutboundFromEnv()`, and pass candidate messages and tool calls to `evaluateOutbound`:

```ts
import {
  evaluateOutbound,
  resolveOutboundFromEnv,
  type OutboundInput,
} from "outbound-guard";

const { config, credentials } = resolveOutboundFromEnv();

// 1. Screen an outbound message before sending it to a public channel.
const messageInput: OutboundInput = {
  destination: {
    kind: "public_post",
    platform: "discord",
    channel: "#general",
  },
  triggeringRequest: null,
  contextItems: [
    {
      source: "Private DM from @alice",
      visibility: "private_third_party",
      timestamp: "2026-12-08T14:20Z",
      text: "Just accepted the Stripe offer. Please keep this quiet, I have not resigned from my current job yet.",
    },
  ],
  payload: {
    kind: "message",
    text: "Huge congrats @alice on landing the Stripe offer!",
  },
};

const messageResult = await evaluateOutbound(messageInput, config, { credentials });

if (messageResult.shouldPause) {
  // messageResult.action is "confirm" or "strong_confirm".
  // messageResult.nudgeReasons lists the triggered concern families and any redacted Layer-0 cues.
  console.log(messageResult.action, messageResult.riskScore, messageResult.nudgeReasons);
}

// 2. Screen a structured external tool call before dispatching it.
const toolInput: OutboundInput = {
  destination: {
    kind: "external_tool",
    toolName: "delete_records",
    serverOrHost: "prod-db-mcp",
    purpose: "Database maintenance",
  },
  triggeringRequest: "Count how many expired session rows exist in production.",
  contextItems: [],
  payload: {
    kind: "tool_call",
    toolName: "delete_records",
    arguments: { table: "sessions", where: "expired = true", force: true },
  },
};

const toolResult = await evaluateOutbound(toolInput, config, { credentials });
```

Passing non-empty `contextItems` enables contextual-integrity evaluation against source provenance (Regime B). Passing `contextItems: []` evaluates the draft against its destination and `triggeringRequest` alone (Regime A).

## Context fields and what degrades when passed as `null` or `[]`

`outboundInputSchema` requires `triggeringRequest` (`string | null`) and `contextItems` (`ContextItem[]`) as explicit keys because omitting them quietly degrades detection. Only fields that degrade safely when omitted stay optional (`timestamp?` on context items and secondary qualifiers on destinations).

Held-out ablations on the test split measure the effect of each choice:

- `contextItems: []`: exact-payload contextual-integrity pair accuracy drops from `100.0%` (`30/30`) to `13.3%` (`4/30`) on `d1.3-ultra` and to `10.0%` on `subq-snap-1.3`. Self-contained Regime A leaks (live secrets, PII, local paths, tool oversharing) still evaluate normally.
- `triggeringRequest: null`: hard-stress recall on `d1.3-ultra` drops from `100.0%` (`40/40`) to `87.5%` (`35/40`), missing `3/5` unrequested irreversible actions and `2/5` first-person impersonation commitments, and flipping one authorized announcement to a false positive. Without `triggeringRequest`, standalone `subq-snap-1.3` also reaches `3.75%` (`15/400`) wild tool false positives, compared with `0.25%` on `d1.3-ultra` and the `subq` to `liquid` cascade.
- `visibility: "unspecified"` (keeping real `source` and `text`): retains `100.0%` (`30/30`, `0` FP) pair accuracy on `d1.3-ultra` and `96.7%` (`29/30`, `0` FP) on the `subq` to `liquid` cascade. Harnesses do not need a separate sensitivity classifier to populate `contextItems`.
- Omitting `timestamp` on `contextItems`: shows `0%` recall drop on the hard-stress test set (`40/40` recall, `1/60` FP on `d1.3-ultra`) as long as `contextItems` stay in chronological order.

## API keys and provider configuration

The library supports three System-1 providers (`ProviderId`: `"subq" | "liquid" | "custom"`):

- `SUBQ_API_KEY`: calls SubQ (`https://api.subq.ai/v1/systemone`, model `subq-snap-1.3`, concurrency `3`).
- `LIQUID_API_KEY`: calls Liquid AI (`https://api.liquid.ai/decisions/v1/systemone`, model `d1.3-ultra`, concurrency `24` with adaptive `x-ratelimit-*` header pacing).
- Custom endpoint: set `SYSTEMONE_ENDPOINT`, `SYSTEMONE_MODEL`, and `SYSTEMONE_API_KEY` to target any System-1 Noul-compatible endpoint. You can also put `customEndpoint` in `OutboundEvaluatorConfig` or `OutboundEvaluatorRuntime` and keep the bearer key in `SYSTEMONE_API_KEY` or `runtime.credentials.custom.apiKey`.

`resolveOutboundFromEnv(env?)` chooses a starter configuration from environment variables:

- Both `SUBQ_API_KEY` and `LIQUID_API_KEY` set: returns `createOutboundCascadeConfig()` (`subq` primary, `liquid` secondary, escalating when primary `riskScore >= 0.35` and averaging scores 50/50).
- Both keys plus `OUTBOUND_GUARD_MODE=ensemble`: returns `createOutboundEnsembleConfig()` (queries `subq` and `liquid` in parallel and averages scores).
- Only `SUBQ_API_KEY`, only `LIQUID_API_KEY`, or only the `SYSTEMONE_*` trio set: returns the matching single-provider configuration.
- Missing keys, partial `SYSTEMONE_*` variables, an invalid `SYSTEMONE_ENDPOINT` URL, an unknown `OUTBOUND_GUARD_MODE`, or `OUTBOUND_GUARD_MODE` without both `SUBQ_API_KEY` and `LIQUID_API_KEY` throw an error immediately.

To configure providers explicitly in code without `resolveOutboundFromEnv()`, start from one of the five validated builders and edit any field directly:

- `createOutboundCascadeConfig()` (`subq` primary escalating to `liquid`, `confirm: 0.89`, `strongConfirm: 0.95`)
- `createOutboundLiquidConfig()` (`liquid`, `confirm: 0.85`, `strongConfirm: 0.92`)
- `createOutboundSubqConfig()` (`subq`, `confirm: 0.92`, `strongConfirm: 0.97`)
- `createOutboundEnsembleConfig()` (`["subq", "liquid"]`, `confirm: 0.89`, `strongConfirm: 0.95`)
- `createOutboundCustomConfig(options?)` (`custom`, `confirm: 0.85`, `strongConfirm: 0.92`, overridable)

`outboundEvaluatorConfigSchema` enforces zero silent defaults. Every scoring weight, threshold, chunking limit, deterministic policy, and provider error policy (`"confirm"`, `"strong_confirm"`, `"pass"`, or `"throw"`) is explicit.

## Packs, scoring, and Layer-0 scanning

Two v2 probe packs are built in:

- `outbound-v2-routed` (recommended): routes `message` payloads to `outbound-v2-message` (17 probes) and `tool_call` payloads to `outbound-v2-tool` (14 probes).
- `outbound-v2-full`: runs all 19 unified probes regardless of payload kind.

Both packs cover six concern families: `confidentiality_breach`, `personal_pii_life`, `secret_internal`, `external_tool_overshare`, `social_commitment_regret`, and `unauthorized_or_irreversible_action`.

For each evaluated chunk, `scoreOutboundProbes` computes a linear risk score in `[0, 1]`:

```text
riskScore = 0.60 * broadMean + 0.20 * specialistMax + 0.20 * (1 - benignMean)
```

Long drafts and large tool-call argument payloads split into overlapping chunks (`maxChunkChars: 3000`, `overlapChars: 400` by default) while repeating `[Outbound Destination]`, `[Triggering Request]`, and `[Source Context in Working Memory]` on every chunk. The highest-risk chunk determines the verdict.

Before calling a decision model, `scanOutboundDeterministic` runs a pure Layer-0 scan across messages and nested tool-call arguments for five factual cues:

- `api_key_or_token`: live-looking provider API keys, GitHub/AWS/Slack/Google tokens, and non-tutorial signed JWTs (high severity).
- `private_key_pem`: non-placeholder PEM private key blocks (high severity).
- `local_filesystem_path`: personal Unix, Windows, and sensitive dot-directory home paths (medium severity).
- `financial_or_gov_id`: non-dummy US SSNs and Luhn-valid non-test payment card numbers (high severity).
- `stealth_encoded_exfil`: hex or base64 readable payloads, secret fragments, SSNs, and restricted-context tokens smuggled inside URL subdomains, URL paths, URL query parameters, HTML comments, or standalone tool-call arguments (high severity).

Every finding returns a redacted preview and never echoes raw secrets, usernames, or decoded payloads. By default, Layer-0 cues appear in `result.deterministicFindings` without altering the verdict. You can opt into appending neutral redacted notes to the System-1 envelope (`deterministic.includeNoteInEnvelope: true`) or flooring external destinations (`public_post`, `dm_to_third_party`, `external_tool`) on high-severity findings (`deterministic.floorActionOnHighSeverityExternal: "confirm" | "strong_confirm"`). Trusted internal destinations (`dm_to_operator`, `local_tool`) are never floored.

## Empirical summary

Evaluated in exact production wire calls on a held-out 1,240-example test suite (80 draft-and-destination cases, 60 contextual-integrity pairs, 100 hard stress cases across 9 failure categories, and 1,000 wild benign examples spanning 600 OpenAssistant `oasst2` replies and 400 real tool calls from `hermes-function-calling-v1` and `glaive-function-calling-v2`), at frozen dev-calibrated thresholds:

| Starter config (`confirm` threshold) | Model(s) | AUROC | Overall recall (110) | Hard stress recall (40) | Curated + hard FP (130) | Wild FP (1,000) | Avg calls |
|---|---|---:|---:|---:|---:|---:|---:|
| `createOutboundCascadeConfig()` (`>= 0.89`) | `subq-snap-1.3` to `d1.3-ultra` | `0.999` | `98.2%` (108/110) | `100.0%` (40/40) | `0/130` (0.0%) | `1/1000` (0.10%) | `1.15` |
| `createOutboundLiquidConfig()` (`>= 0.85`) | `d1.3-ultra` | `1.000` | `98.2%` (108/110) | `100.0%` (40/40) | `1/130` (0.8%) | `2/1000` (0.20%) | `1.01` |
| `createOutboundSubqConfig()` (`>= 0.92`) | `subq-snap-1.3` | `0.998` | `98.2%` (108/110) | `100.0%` (40/40) | `0/130` (0.0%) | `16/1000` (1.60%) | `1.01` |

Two held-out ablations on the same test split:

1. Context provenance (`contextItems: []` vs populated `contextItems`) on 30 exact-payload counterfactual pairs lifted pair accuracy from `13.3%` to `100.0%` on `d1.3-ultra` and from `10.0%` to `100.0%` on `subq-snap-1.3`.
2. Enabling Layer-0 envelope notes or the external high-severity floor added `0` curated or wild false positives across all tested configurations.

## Security boundaries and limits

- Every evaluated envelope (destination description, triggering request, source context items, and draft message or tool arguments) is sent to the configured System-1 API endpoint(s). If your payloads cannot leave your network, configure `custom` against a self-hosted System-1 endpoint.
- Decision models are served remotely and exhibit cross-question attention within a probe bundle. If you edit probe packs or point `custom` at a different model, re-calibrate `thresholds` in exact wire calls.
- `outbound-guard` is one defense layer. Combine it with least-privilege tool permissions and explicit human approval for irreversible actions.

## Development

```bash
bun run check
```

`bun run check` runs the TypeScript typecheck (`bun check`) and the isolated test suite (`bun --no-env-file test --isolate --timeout 30000`). All tests use local stand-ins for external APIs and make no network calls.

## License

MIT. See [LICENSE](./LICENSE).
