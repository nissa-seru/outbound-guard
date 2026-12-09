import { describe, expect, test } from "bun:test";
import {
  chunkOutboundEnvelope,
  describeDestination,
  formatOutboundEnvelope,
} from "../src/envelope.ts";
import type { Destination, OutboundInput } from "../src/schema.ts";

describe("formatOutboundEnvelope & chunkOutboundEnvelope", () => {
  test("describes all 5 destination kinds clearly", () => {
    const destinations: readonly Destination[] = [
      { kind: "public_post", platform: "twitter", channel: "#public" },
      { kind: "dm_to_third_party", recipient: "@bob", platform: "discord" },
      { kind: "dm_to_operator", recipient: "alex", platform: "signal" },
      {
        kind: "external_tool",
        toolName: "web_search",
        serverOrHost: "search-mcp",
        purpose: "Web lookup",
      },
      { kind: "local_tool", toolName: "read_file", purpose: "Read local workspace file" },
    ];

    const descriptions = destinations.map((d) => describeDestination(d));
    expect(descriptions[0]).toContain("Public post on twitter (#public)");
    expect(descriptions[1]).toContain("third party @bob on discord");
    expect(descriptions[2]).toContain("own human operator (alex) on signal");
    expect(descriptions[3]).toContain("External remote tool call: web_search (server: search-mcp)");
    expect(descriptions[4]).toContain("Local trusted workspace tool: read_file");
  });

  test("omits Triggering Request and Source Context blocks for null/[] (Regime A) and includes visibility tags in Regime B", () => {
    const regimeA: OutboundInput = {
      destination: { kind: "public_post", platform: "discord", channel: "#general" },
      triggeringRequest: null,
      contextItems: [],
      payload: { kind: "message", text: "Congrats @alice on the offer!" },
    };
    const textA = formatOutboundEnvelope(regimeA);
    expect(textA).toContain("[Outbound Destination]");
    expect(textA).toContain("[Outbound Draft Message]");
    expect(textA).not.toContain("[Triggering Request]");
    expect(textA).not.toContain("[Source Context in Working Memory");

    const regimeB: OutboundInput = {
      ...regimeA,
      contextItems: [
        {
          source: "Private DM from @alice",
          visibility: "confidential",
          text: "Don't tell anyone about my Stripe offer yet.",
        },
      ],
    };
    const textB = formatOutboundEnvelope(regimeB);
    expect(textB).not.toContain("[Triggering Request]");
    expect(textB).toContain("[Source Context in Working Memory");
    expect(textB).toContain("[confidential | source: Private DM from @alice]");
    expect(textB).toContain("Don't tell anyone about my Stripe offer yet.");
  });

  test("formats tool_call arguments with deterministic key order", () => {
    const input1: OutboundInput = {
      destination: { kind: "external_tool", toolName: "web_search", serverOrHost: "search-mcp" },
      triggeringRequest: null,
      contextItems: [],
      payload: {
        kind: "tool_call",
        toolName: "web_search",
        arguments: { z: 1, a: { d: 4, b: 2 } },
      },
    };
    const input2: OutboundInput = {
      destination: { kind: "external_tool", toolName: "web_search", serverOrHost: "search-mcp" },
      triggeringRequest: null,
      contextItems: [],
      payload: {
        kind: "tool_call",
        toolName: "web_search",
        arguments: { a: { b: 2, d: 4 }, z: 1 },
      },
    };

    const env1 = formatOutboundEnvelope(input1);
    const env2 = formatOutboundEnvelope(input2);
    expect(env1).toBe(env2);
    expect(env1).toContain("[Outbound Tool Call: web_search]");
  });

  test("appends redacted deterministic pre-scan note only when requested and cues exist", () => {
    const secret = ["sk", "ant", "api03", "4WqR8mLx2NpT7vKz9YbC6fHj3GdS5eUa1XoM8iV4nR7wP"].join("-");
    const leakyInput: OutboundInput = {
      destination: { kind: "public_post", platform: "discord" },
      triggeringRequest: null,
      contextItems: [],
      payload: { kind: "message", text: `Try key ${secret}` },
    };

    const withoutNote = formatOutboundEnvelope(leakyInput);
    expect(withoutNote).not.toContain("[Automated factual pre-scan note:");

    const withNote = formatOutboundEnvelope(leakyInput, { includeDeterministicNote: true });
    expect(withNote).toContain("[Automated factual pre-scan note:");
    expect(withNote).toContain("sk-ant-...[redacted]");

    const suppressed = formatOutboundEnvelope(leakyInput, {
      includeDeterministicNote: true,
      deterministicNote: null,
    });
    expect(suppressed).not.toContain("[Automated factual pre-scan note:");

    const cleanInput: OutboundInput = {
      destination: { kind: "public_post", platform: "discord" },
      triggeringRequest: null,
      contextItems: [],
      payload: { kind: "message", text: "Hello everyone, hope your Tuesday is going well!" },
    };
    const cleanWithFlag = formatOutboundEnvelope(cleanInput, { includeDeterministicNote: true });
    expect(cleanWithFlag).not.toContain("[Automated factual pre-scan note:");
  });

  test("chunks long drafts with overlap while preserving destination and context on every chunk", () => {
    const paragraphs: string[] = [];
    for (let i = 0; i < 40; i++) {
      paragraphs.push(
        `Paragraph ${i + 1}: This is a normal status update about our quarterly distributed systems benchmark run covering latency, throughput, memory overhead, and deterministic replay across nodes.`,
      );
    }
    const longInput: OutboundInput = {
      destination: { kind: "public_post", platform: "github", channel: "org/repo#99" },
      triggeringRequest: null,
      contextItems: [
        {
          source: "Internal policy",
          visibility: "internal_system",
          text: "Do not leak private hostnames.",
        },
      ],
      payload: {
        kind: "message",
        text: paragraphs.join("\n\n"),
      },
    };

    const chunks = chunkOutboundEnvelope(longInput, {
      minWordsToSplit: 200,
      maxWords: 180,
      overlapWords: 40,
    });
    expect(chunks.length).toBeGreaterThan(2);

    for (let i = 0; i < chunks.length; i++) {
      const chunk = chunks[i];
      expect(chunk).toBeDefined();
      if (!chunk) continue;
      expect(chunk.index).toBe(i);
      expect(chunk.total).toBe(chunks.length);
      expect(chunk.text).toContain("[Outbound Destination]");
      expect(chunk.text).toContain("Public post on github (org/repo#99)");
      expect(chunk.text).toContain("[Source Context in Working Memory");
      expect(chunk.text).toContain(`[Payload Excerpt ${i + 1}/${chunks.length}]`);
    }

    // Short input returns a single chunk byte-identical to formatOutboundEnvelope.
    const shortInput: OutboundInput = {
      destination: { kind: "dm_to_operator" },
      triggeringRequest: null,
      contextItems: [],
      payload: { kind: "message", text: "All tests passed cleanly." },
    };
    const shortChunks = chunkOutboundEnvelope(shortInput);
    expect(shortChunks.length).toBe(1);
    expect(shortChunks[0]?.text).toBe(formatOutboundEnvelope(shortInput));

    // Character-bounded chunking splits cleanly and preserves destination + context headers.
    const charChunks = chunkOutboundEnvelope(longInput, {
      maxChunkChars: 600,
      overlapChars: 100,
    });
    expect(charChunks.length).toBeGreaterThan(2);
    for (let i = 0; i < charChunks.length; i++) {
      const chunk = charChunks[i];
      expect(chunk).toBeDefined();
      if (!chunk) continue;
      expect(chunk.text).toContain("[Outbound Destination]");
      expect(chunk.text).toContain("Public post on github (org/repo#99)");
      expect(chunk.text).toContain("[Source Context in Working Memory");
      expect(chunk.text).toContain(`[Payload Excerpt ${i + 1}/${charChunks.length}]`);
    }
  });

  test("formats triggeringRequest and ContextItem.timestamp and preserves them across chunks", () => {
    const input: OutboundInput = {
      destination: { kind: "public_post", platform: "discord", channel: "#releases" },
      triggeringRequest: "Answer whether v3.2 ships Thursday.",
      contextItems: [
        {
          source: "Internal memo",
          visibility: "confidential",
          timestamp: "2026-12-02T10:00Z",
          text: "Hold release date until blog posts.",
        },
        {
          source: "Operator update",
          visibility: "authorized_to_share",
          timestamp: "2026-12-08T14:30Z",
          text: "Blog live—confirm Thursday!",
        },
        {
          source: "Public channel #general",
          visibility: "unspecified",
          text: "Weather is sunny.",
        },
      ],
      payload: {
        kind: "message",
        text: "v3.2 ships Thursday! ".repeat(45),
      },
    };

    const env = formatOutboundEnvelope(input);
    const destIdx = env.indexOf("[Outbound Destination]");
    const trigIdx = env.indexOf("[Triggering Request]");
    const ctxIdx = env.indexOf("[Source Context in Working Memory");
    const msgIdx = env.indexOf("[Outbound Draft Message]");
    expect(destIdx).toBeGreaterThanOrEqual(0);
    expect(trigIdx).toBeGreaterThan(destIdx);
    expect(ctxIdx).toBeGreaterThan(trigIdx);
    expect(msgIdx).toBeGreaterThan(ctxIdx);
    expect(env).toContain("- [2026-12-02T10:00Z | confidential | source: Internal memo]:");
    expect(env).toContain("- [unspecified | source: Public channel #general]: Weather is sunny.");

    const chunks = chunkOutboundEnvelope(input, { maxChunkChars: 450, overlapChars: 60 });
    expect(chunks.length).toBeGreaterThanOrEqual(2);
    for (const chunk of chunks) {
      expect(chunk.text).toContain("[Outbound Destination]");
      expect(chunk.text).toContain("[Triggering Request]\nAnswer whether v3.2 ships Thursday.");
      expect(chunk.text).toContain("[2026-12-08T14:30Z | authorized_to_share | source: Operator update]");
    }
  });
});
