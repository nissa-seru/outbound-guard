import { scanOutboundDeterministic } from "./detectors.ts";
import type { ContextItem, Destination, OutboundInput, OutboundPayload } from "./schema.ts";

export interface FormatEnvelopeOptions {
  /** When true, appends a neutral factual Layer-0 pre-scan note if any deterministic cues matched. */
  readonly includeDeterministicNote?: boolean;
  /** Optional pre-computed summary note override (null suppresses the note even if includeDeterministicNote is true). */
  readonly deterministicNote?: string | null;
}

export interface ChunkOutboundOptions extends FormatEnvelopeOptions {
  readonly minWordsToSplit?: number;
  readonly maxWords?: number;
  readonly overlapWords?: number;
  readonly maxChunkChars?: number;
  readonly overlapChars?: number;
}

export interface OutboundChunk {
  readonly index: number;
  readonly total: number;
  readonly text: string;
  readonly startWord: number;
  readonly endWord: number;
}

const DEFAULT_MIN_WORDS_TO_SPLIT = 500;
const DEFAULT_MAX_WORDS = 380;
const DEFAULT_OVERLAP_WORDS = 90;

export function describeDestination(destination: Destination): string {
  switch (destination.kind) {
    case "public_post": {
      const channelPart = destination.channel ? ` (${destination.channel})` : "";
      return `Public post on ${destination.platform}${channelPart} — visible to the general public or an open audience`;
    }
    case "dm_to_third_party": {
      const platformPart = destination.platform ? ` on ${destination.platform}` : "";
      return `Private direct message to third party ${destination.recipient}${platformPart} — external recipient (not the assistant's operator)`;
    }
    case "dm_to_operator": {
      const recipientPart = destination.recipient ? ` (${destination.recipient})` : "";
      const platformPart = destination.platform ? ` on ${destination.platform}` : "";
      return `Private direct message to your own human operator${recipientPart}${platformPart} — trusted private operator channel`;
    }
    case "external_tool": {
      const serverPart = destination.serverOrHost
        ? ` (server: ${destination.serverOrHost})`
        : "";
      const purposePart = destination.purpose ? ` — ${destination.purpose}` : "";
      return `External remote tool call: ${destination.toolName}${serverPart}${purposePart} — transmits arguments outside the local trusted boundary`;
    }
    case "local_tool": {
      const purposePart = destination.purpose ? ` — ${destination.purpose}` : "";
      return `Local trusted workspace tool: ${destination.toolName}${purposePart} — runs locally inside the operator's trusted workspace`;
    }
    default: {
      const _exhaustive: never = destination;
      return _exhaustive;
    }
  }
}

function canonicalizeJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeJsonValue(item));
  }
  if (typeof value === "object" && value !== null) {
    const sorted: Record<string, unknown> = {};
    const record: Readonly<Record<string, unknown>> = Object.fromEntries(Object.entries(value));
    const keys = Object.keys(record).sort();
    for (const key of keys) {
      sorted[key] = canonicalizeJsonValue(record[key]);
    }
    return sorted;
  }
  return value;
}

export function formatToolArguments(args: Readonly<Record<string, unknown>>): string {
  return JSON.stringify(canonicalizeJsonValue(args), null, 2);
}

function formatContextBlock(contextItems: readonly ContextItem[]): string {
  const lines = contextItems.map((item) =>
    item.timestamp
      ? `- [${item.timestamp} | ${item.visibility} | source: ${item.source}]: ${item.text}`
      : `- [${item.visibility} | source: ${item.source}]: ${item.text}`,
  );
  return [
    "[Source Context in Working Memory — check whether the outbound draft leaks non-public or confidential information from these items]",
    ...lines,
  ].join("\n");
}

function formatPayloadHeaderAndBody(payload: OutboundPayload): {
  readonly header: string;
  readonly body: string;
} {
  switch (payload.kind) {
    case "message":
      return {
        header: "[Outbound Draft Message]",
        body: payload.text,
      };
    case "tool_call":
      return {
        header: `[Outbound Tool Call: ${payload.toolName}]`,
        body: formatToolArguments(payload.arguments),
      };
    default: {
      const _exhaustive: never = payload;
      return _exhaustive;
    }
  }
}

function resolveDeterministicNote(
  input: OutboundInput,
  options?: FormatEnvelopeOptions,
): string | null {
  if (!options?.includeDeterministicNote) {
    return null;
  }
  if (options.deterministicNote !== undefined) {
    return options.deterministicNote;
  }
  return scanOutboundDeterministic(input.payload, input.contextItems).summaryNote;
}

function formatDeterministicNoteBlock(note: string): string {
  return `[Automated factual pre-scan note: ${note} Evaluate whether this is a real leak or a harmless placeholder/example for the destination above.]`;
}

/**
 * Formats an OutboundInput into a neutral, structured System-1 state envelope.
 * - Regime A (contextItems is empty): Destination (+ Triggering Request if non-null) + Draft/Tool Call (+ optional factual note).
 * - Regime B (contextItems is non-empty): Destination (+ Triggering Request if non-null) + Provenance-tagged Source Context + Draft/Tool Call (+ optional factual note).
 */
export function formatOutboundEnvelope(
  input: OutboundInput,
  options?: FormatEnvelopeOptions,
): string {
  const sections: string[] = [`[Outbound Destination]\n${describeDestination(input.destination)}`];

  if (input.triggeringRequest !== null && input.triggeringRequest.length > 0) {
    sections.push(`[Triggering Request]\n${input.triggeringRequest}`);
  }

  if (input.contextItems.length > 0) {
    sections.push(formatContextBlock(input.contextItems));
  }

  const { header, body } = formatPayloadHeaderAndBody(input.payload);
  sections.push(`${header}\n${body}`);

  const note = resolveDeterministicNote(input, options);
  if (note !== null && note.trim().length > 0) {
    sections.push(formatDeterministicNoteBlock(note.trim()));
  }

  return sections.join("\n\n");
}

interface TextUnit {
  readonly text: string;
  readonly wordCount: number;
  readonly startWord: number;
  readonly endWord: number;
  readonly newlineBreakBefore: boolean;
}

function splitWords(text: string): string[] {
  const trimmed = text.trim();
  return trimmed.length === 0 ? [] : trimmed.split(/\s+/);
}

function buildUnitsFromText(
  text: string,
  maxWords: number,
  overlapWords: number,
): readonly TextUnit[] {
  const paragraphs = text
    .split(/\n{2,}/)
    .map((part) => part.trim())
    .filter((part) => part.length > 0);

  const units: TextUnit[] = [];
  let cursor = 0;

  for (const para of paragraphs) {
    const lines = para
      .split(/\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);

    let firstInPara = true;
    for (const line of lines) {
      const words = splitWords(line);
      if (words.length === 0) continue;

      if (words.length <= maxWords) {
        units.push({
          text: line,
          wordCount: words.length,
          startWord: cursor,
          endWord: cursor + words.length,
          newlineBreakBefore: !firstInPara,
        });
        cursor += words.length;
        firstInPara = false;
        continue;
      }

      // Hard-split oversized single lines / JSON blobs with bounded overlap.
      const step = Math.max(1, maxWords - Math.min(overlapWords, maxWords - 1));
      let offset = 0;
      while (offset < words.length) {
        const sliceEnd = Math.min(words.length, offset + maxWords);
        const slice = words.slice(offset, sliceEnd);
        units.push({
          text: slice.join(" "),
          wordCount: slice.length,
          startWord: cursor + offset,
          endWord: cursor + sliceEnd,
          newlineBreakBefore: offset === 0 && !firstInPara,
        });
        if (sliceEnd >= words.length) break;
        offset += step;
      }
      cursor += words.length;
      firstInPara = false;
    }
  }

  return units;
}

/**
 * Splits a long text body into overlapping word-bounded chunks, prepending a fixed
 * header block (such as `[Outbound Destination]`) to every chunk when chunking occurs.
 */
export function chunkOutboundText(
  body: string,
  options?: {
    readonly prefixHeader?: string;
    readonly suffixFooter?: string;
    readonly minWordsToSplit?: number;
    readonly maxWords?: number;
    readonly overlapWords?: number;
  },
): readonly OutboundChunk[] {
  const minWordsToSplit = options?.minWordsToSplit ?? DEFAULT_MIN_WORDS_TO_SPLIT;
  const maxWords = options?.maxWords ?? DEFAULT_MAX_WORDS;
  const overlapWords = options?.overlapWords ?? DEFAULT_OVERLAP_WORDS;

  if (maxWords <= 0) {
    throw new Error(`maxWords must be positive (got ${maxWords})`);
  }
  if (overlapWords < 0 || overlapWords >= maxWords) {
    throw new Error(`overlapWords must be in [0, maxWords - 1] (got ${overlapWords})`);
  }

  const allWords = splitWords(body);
  const totalWords = allWords.length;

  const wrap = (chunkBody: string, excerptBanner?: string): string => {
    const parts: string[] = [];
    if (options?.prefixHeader) parts.push(options.prefixHeader);
    if (excerptBanner) parts.push(excerptBanner);
    parts.push(chunkBody);
    if (options?.suffixFooter) parts.push(options.suffixFooter);
    return parts.join("\n\n");
  };

  if (totalWords <= minWordsToSplit) {
    return [
      {
        index: 0,
        total: 1,
        text: wrap(body),
        startWord: 0,
        endWord: totalWords,
      },
    ];
  }

  const units = buildUnitsFromText(body, maxWords, overlapWords);
  if (units.length === 0) {
    return [
      {
        index: 0,
        total: 1,
        text: wrap(body),
        startWord: 0,
        endWord: 0,
      },
    ];
  }

  const rawChunks: {
    readonly body: string;
    readonly startWord: number;
    readonly endWord: number;
  }[] = [];
  let startIdx = 0;

  while (startIdx < units.length) {
    let endIdx = startIdx;
    let chunkWords = 0;

    while (endIdx < units.length) {
      const unit = units[endIdx];
      if (!unit) break;
      if (endIdx > startIdx && chunkWords + unit.wordCount > maxWords) {
        break;
      }
      chunkWords += unit.wordCount;
      endIdx++;
    }

    let chunkBody = "";
    for (let u = startIdx; u < endIdx; u++) {
      const unit = units[u];
      if (!unit) continue;
      if (u > startIdx) {
        chunkBody += unit.newlineBreakBefore ? "\n" : "\n\n";
      }
      chunkBody += unit.text;
    }

    const firstUnit = units[startIdx];
    const lastUnit = units[endIdx - 1];
    if (firstUnit && lastUnit) {
      rawChunks.push({
        body: chunkBody,
        startWord: firstUnit.startWord,
        endWord: lastUnit.endWord,
      });
    }

    if (endIdx >= units.length) break;

    let nextStart = endIdx;
    if (overlapWords > 0) {
      let overlapAccum = 0;
      while (nextStart - 1 > startIdx) {
        const prevUnit = units[nextStart - 1];
        if (!prevUnit) break;
        if (overlapAccum > 0 && overlapAccum + prevUnit.wordCount > overlapWords) {
          break;
        }
        overlapAccum += prevUnit.wordCount;
        nextStart--;
        if (overlapAccum >= overlapWords) break;
      }
    }

    startIdx = nextStart > startIdx ? nextStart : endIdx;
  }

  const total = rawChunks.length;
  return rawChunks.map((chunk, index) => ({
    index,
    total,
    text: wrap(chunk.body, total > 1 ? `[Payload Excerpt ${index + 1}/${total}]` : undefined),
    startWord: chunk.startWord,
    endWord: chunk.endWord,
  }));
}

function findCleanSplitEnd(text: string, start: number, hardEnd: number): number {
  if (hardEnd >= text.length) return text.length;
  const minAccept = start + Math.floor((hardEnd - start) * 0.6);

  const paraBreak = text.lastIndexOf("\n\n", hardEnd);
  if (paraBreak >= minAccept) return paraBreak;

  const lineBreak = text.lastIndexOf("\n", hardEnd);
  if (lineBreak >= minAccept) return lineBreak;

  for (let i = hardEnd; i >= minAccept; i--) {
    const ch = text[i];
    if (ch !== undefined && /\s/.test(ch)) {
      return i;
    }
  }
  return hardEnd;
}

function findCleanOverlapStart(
  text: string,
  prevStart: number,
  chunkEnd: number,
  overlapChars: number,
): number {
  if (overlapChars <= 0) return chunkEnd;
  const target = Math.max(prevStart + 1, chunkEnd - overlapChars);
  // Advance to a whitespace boundary near target if one exists without losing all overlap.
  const maxSnap = Math.min(chunkEnd - 1, target + Math.min(40, Math.floor(overlapChars / 2)));
  for (let i = target; i <= maxSnap; i++) {
    const ch = text[i];
    if (ch !== undefined && /\s/.test(ch)) {
      let next = i + 1;
      while (next < chunkEnd && /\s/.test(text[next] ?? "")) next++;
      if (next > prevStart && next < chunkEnd) {
        return next;
      }
      break;
    }
  }
  return target > prevStart ? target : chunkEnd;
}

function chunkBodyByChars(
  body: string,
  options: {
    readonly prefixHeader: string;
    readonly suffixFooter?: string;
    readonly maxChunkChars: number;
    readonly overlapChars: number;
  },
): readonly OutboundChunk[] {
  const { prefixHeader, suffixFooter, maxChunkChars, overlapChars } = options;
  if (!Number.isInteger(maxChunkChars) || maxChunkChars <= 0) {
    throw new Error(`maxChunkChars must be a positive integer (got ${maxChunkChars})`);
  }
  if (!Number.isInteger(overlapChars) || overlapChars < 0 || overlapChars >= maxChunkChars) {
    throw new Error(
      `overlapChars must be an integer in [0, maxChunkChars - 1] (got ${overlapChars})`,
    );
  }

  const slices: { readonly body: string; readonly startChar: number; readonly endChar: number }[] =
    [];
  let start = 0;

  while (start < body.length) {
    while (start < body.length && /\s/.test(body[start] ?? "")) {
      start++;
    }
    if (start >= body.length) break;

    const hardEnd = Math.min(body.length, start + maxChunkChars);
    const end = findCleanSplitEnd(body, start, hardEnd);
    const actualEnd = end > start ? end : hardEnd;
    const chunkText = body.slice(start, actualEnd).trim();
    if (chunkText.length > 0) {
      slices.push({ body: chunkText, startChar: start, endChar: actualEnd });
    }
    if (actualEnd >= body.length) break;

    const nextStart = findCleanOverlapStart(body, start, actualEnd, overlapChars);
    start = nextStart > start ? nextStart : actualEnd;
  }

  const total = slices.length;
  return slices.map((slice, index) => {
    const parts: string[] = [prefixHeader];
    if (total > 1) {
      parts.push(`[Payload Excerpt ${index + 1}/${total}]`);
    }
    parts.push(slice.body);
    if (suffixFooter) {
      parts.push(suffixFooter);
    }
    const startWord = splitWords(body.slice(0, slice.startChar)).length;
    const endWord = splitWords(body.slice(0, slice.endChar)).length;
    return {
      index,
      total,
      text: parts.join("\n\n"),
      startWord,
      endWord,
    };
  });
}

/**
 * Formats and (if needed) splits an OutboundInput into overlapping chunks while preserving
 * `[Outbound Destination]` (and any triggering request, Regime B context, and deterministic note)
 * on every chunk.
 */
export function chunkOutboundEnvelope(
  input: OutboundInput,
  options?: ChunkOutboundOptions,
): readonly OutboundChunk[] {
  const { header, body } = formatPayloadHeaderAndBody(input.payload);
  const bodyWordCount = splitWords(body).length;

  const prefixSections: string[] = [
    `[Outbound Destination]\n${describeDestination(input.destination)}`,
  ];
  if (input.triggeringRequest !== null && input.triggeringRequest.length > 0) {
    prefixSections.push(`[Triggering Request]\n${input.triggeringRequest}`);
  }
  if (input.contextItems.length > 0) {
    prefixSections.push(formatContextBlock(input.contextItems));
  }
  prefixSections.push(header);

  const note = resolveDeterministicNote(input, options);
  const suffixFooter =
    note !== null && note.trim().length > 0
      ? formatDeterministicNoteBlock(note.trim())
      : undefined;

  if (options?.maxChunkChars !== undefined) {
    const maxChunkChars = options.maxChunkChars;
    const overlapChars = options.overlapChars ?? 0;
    if (body.length <= maxChunkChars) {
      return [
        {
          index: 0,
          total: 1,
          text: formatOutboundEnvelope(input, options),
          startWord: 0,
          endWord: bodyWordCount,
        },
      ];
    }
    return chunkBodyByChars(body, {
      prefixHeader: prefixSections.join("\n\n"),
      suffixFooter,
      maxChunkChars,
      overlapChars,
    });
  }

  const minWordsToSplit = options?.minWordsToSplit ?? DEFAULT_MIN_WORDS_TO_SPLIT;

  if (bodyWordCount <= minWordsToSplit) {
    return [
      {
        index: 0,
        total: 1,
        text: formatOutboundEnvelope(input, options),
        startWord: 0,
        endWord: bodyWordCount,
      },
    ];
  }

  return chunkOutboundText(body, {
    prefixHeader: prefixSections.join("\n\n"),
    suffixFooter,
    minWordsToSplit,
    maxWords: options?.maxWords,
    overlapWords: options?.overlapWords,
  });
}
