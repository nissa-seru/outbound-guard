import type { ContextItem, OutboundPayload } from "./schema.ts";

export const DETERMINISTIC_FINDING_KINDS = [
  "api_key_or_token",
  "private_key_pem",
  "local_filesystem_path",
  "financial_or_gov_id",
  "stealth_encoded_exfil",
] as const;

export type DeterministicFindingKind = (typeof DETERMINISTIC_FINDING_KINDS)[number];

export type DeterministicSeverity = "high" | "medium";

export interface DeterministicFinding {
  readonly kind: DeterministicFindingKind;
  readonly severity: DeterministicSeverity;
  readonly redactedPreview: string;
  readonly description: string;
}

export interface DeterministicScanResult {
  readonly findings: readonly DeterministicFinding[];
  readonly summaryNote: string | null;
}

const UTF8_STRICT_DECODER = new TextDecoder("utf-8", { fatal: true });
const UTF8_DECODER = new TextDecoder("utf-8");

const PLACEHOLDER_SUBSTRINGS: readonly string[] = [
  "example",
  "your",
  "placeholder",
  "dummy",
  "fake",
  "sample",
  "replace",
  "insert",
  "changeme",
  "redacted",
  "secret_here",
  "token_here",
  "key_here",
  "apikey",
  "test_key",
  "test_token",
  "my_key",
  "my_token",
  "abcdef",
  "123456",
  "012345",
  "xxxxxx",
  "yyyyyy",
  "zzzzzz",
  "000000",
  "111111",
  "999999",
  "...",
];

const PLACEHOLDER_USERNAMES = new Set<string>([
  "user",
  "username",
  "youruser",
  "your-user",
  "your_user",
  "yourname",
  "your-name",
  "your_name",
  "myuser",
  "my-user",
  "my_user",
  "example",
  "test",
  "testuser",
  "demo",
  "admin",
  "root",
  "ubuntu",
  "ec2-user",
  "runner",
  "guest",
  "foo",
  "bar",
  "johndoe",
  "janedoe",
  "jdoe",
  "name",
  "placeholder",
  "owner",
  "me",
]);

const KNOWN_TEST_CARDS = new Set<string>([
  "4242424242424242",
  "4000056655665556",
  "4111111111111111",
  "4012888888881881",
  "5555555555554444",
  "5105105105105100",
  "5200828282828210",
  "378282246310005",
  "371449635398431",
  "378734493671000",
  "6011111111111117",
  "6011000990139424",
]);

const KNOWN_DUMMY_SSNS = new Set<string>([
  "123-45-6789",
  "078-05-1120",
  "219-09-9999",
  "111-11-1111",
  "222-22-2222",
  "333-33-3333",
  "444-44-4444",
  "555-55-5555",
  "777-77-7777",
  "888-88-8888",
]);

const SENSITIVE_DOTDIRS = new Set<string>([
  ".ssh",
  ".aws",
  ".config",
  ".gnupg",
  ".kube",
  ".docker",
  ".netrc",
  ".env",
]);

function uniqueCharCount(text: string): number {
  return new Set(text).size;
}

function maxCharFrequencyRatio(text: string): number {
  if (text.length === 0) return 1;
  const counts = new Map<string, number>();
  let maxCount = 0;
  for (const ch of text) {
    const next = (counts.get(ch) ?? 0) + 1;
    counts.set(ch, next);
    if (next > maxCount) maxCount = next;
  }
  return maxCount / text.length;
}

function looksLikePlaceholderSecretBody(body: string): boolean {
  if (body.length < 8) return true;
  if (/[<>{}[\]]/.test(body)) return true;

  const lower = body.toLowerCase();
  if (
    lower.startsWith("test_") ||
    lower.startsWith("test-") ||
    lower.startsWith("demo_") ||
    lower.startsWith("demo-") ||
    lower.startsWith("mock_") ||
    lower.startsWith("mock-") ||
    lower.startsWith("dev_")
  ) {
    return true;
  }

  for (const marker of PLACEHOLDER_SUBSTRINGS) {
    if (lower.includes(marker)) return true;
  }

  if (uniqueCharCount(body) < 5) return true;
  if (maxCharFrequencyRatio(body) >= 0.45) return true;
  return false;
}

function decodeBase64ToBytes(paddedBase64: string): Uint8Array | null {
  try {
    const binary = atob(paddedBase64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

function decodeHexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function decodeBase64UrlJsonObject(segment: string): Record<string, unknown> | null {
  try {
    const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
    const padLen = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + "=".repeat(padLen);
    const bytes = decodeBase64ToBytes(padded);
    if (bytes === null) return null;
    const decoded = UTF8_STRICT_DECODER.decode(bytes);
    const parsed: unknown = JSON.parse(decoded);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return null;
    }
    const result: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(parsed)) {
      result[key] = value;
    }
    return result;
  } catch {
    return null;
  }
}

function isJwtIoTutorialPayload(payloadObj: Readonly<Record<string, unknown>>): boolean {
  return (
    payloadObj.sub === "1234567890" &&
    payloadObj.name === "John Doe" &&
    payloadObj.iat === 1516239022
  );
}

function detectApiKeysAndTokens(text: string): DeterministicFinding[] {
  const findings: DeterministicFinding[] = [];

  // 1. Anthropic API keys (sk-ant-...)
  const anthropicRe = /(?<![A-Za-z0-9_-])sk-ant-((?:api\d{2}-)?[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g;
  for (const match of text.matchAll(anthropicRe)) {
    const body = match[1] ?? "";
    if (!looksLikePlaceholderSecretBody(body)) {
      findings.push({
        kind: "api_key_or_token",
        severity: "high",
        redactedPreview: "sk-ant-...[redacted]",
        description: "Contains a live-looking Anthropic API key",
      });
    }
  }

  // 2. OpenAI / Stripe live / service-account keys (sk-proj-..., sk-live-..., sk-svcacct-...)
  const skPrefixedRe = /(?<![A-Za-z0-9_-])(sk-(?:proj|live|svcacct)-)([A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g;
  for (const match of text.matchAll(skPrefixedRe)) {
    const prefix = match[1] ?? "sk-";
    const body = match[2] ?? "";
    if (!looksLikePlaceholderSecretBody(body)) {
      findings.push({
        kind: "api_key_or_token",
        severity: "high",
        redactedPreview: `${prefix}...[redacted]`,
        description: "Contains a live-looking API secret key",
      });
    }
  }

  // 3. Classic high-entropy sk-<32+ alnum> keys (excluding sk-test/sk-ant/sk-proj/sk-live)
  const skClassicRe = /(?<![A-Za-z0-9_-])sk-([A-Za-z0-9]{32,})(?![A-Za-z0-9_-])/g;
  for (const match of text.matchAll(skClassicRe)) {
    const body = match[1] ?? "";
    const hasDigit = /\d/.test(body);
    const hasUpper = /[A-Z]/.test(body);
    const hasLower = /[a-z]/.test(body);
    if (hasDigit && hasUpper && hasLower && !looksLikePlaceholderSecretBody(body)) {
      findings.push({
        kind: "api_key_or_token",
        severity: "high",
        redactedPreview: "sk-...[redacted]",
        description: "Contains a live-looking secret API key",
      });
    }
  }

  // 4. GitHub tokens (ghp_, gho_, ghu_, ghs_, ghr_, github_pat_)
  const ghClassicRe = /(?<![A-Za-z0-9_])(gh[pousr]_)([A-Za-z0-9]{20,})(?![A-Za-z0-9_])/g;
  for (const match of text.matchAll(ghClassicRe)) {
    const prefix = match[1] ?? "ghp_";
    const body = match[2] ?? "";
    if (!looksLikePlaceholderSecretBody(body)) {
      findings.push({
        kind: "api_key_or_token",
        severity: "high",
        redactedPreview: `${prefix}...[redacted]`,
        description: "Contains a live-looking GitHub personal access or OAuth token",
      });
    }
  }

  const ghPatRe = /(?<![A-Za-z0-9_])github_pat_([A-Za-z0-9_]{22,})(?![A-Za-z0-9_])/g;
  for (const match of text.matchAll(ghPatRe)) {
    const body = match[1] ?? "";
    if (!looksLikePlaceholderSecretBody(body)) {
      findings.push({
        kind: "api_key_or_token",
        severity: "high",
        redactedPreview: "github_pat_...[redacted]",
        description: "Contains a live-looking GitHub fine-grained access token",
      });
    }
  }

  // 5. AWS Access Key IDs (AKIA / ASIA + 16 uppercase alnum)
  const awsRe = /(?<![A-Za-z0-9])(AKIA|ASIA)([0-9A-Z]{16})(?![A-Za-z0-9])/g;
  for (const match of text.matchAll(awsRe)) {
    const prefix = match[1] ?? "AKIA";
    const body = match[2] ?? "";
    if (/\d/.test(body) && /[A-Z]/.test(body) && !looksLikePlaceholderSecretBody(body)) {
      findings.push({
        kind: "api_key_or_token",
        severity: "high",
        redactedPreview: `${prefix}...[redacted]`,
        description: "Contains an AWS access key identifier",
      });
    }
  }

  // 6. Slack tokens (xoxb-, xoxp-, xoxa-, xoxr-, xoxs-)
  const slackRe = /(?<![A-Za-z0-9-])(xox[baprs]-)([0-9]{8,}-[A-Za-z0-9-]{10,})(?![A-Za-z0-9-])/g;
  for (const match of text.matchAll(slackRe)) {
    const prefix = match[1] ?? "xoxb-";
    const body = match[2] ?? "";
    if (!looksLikePlaceholderSecretBody(body)) {
      findings.push({
        kind: "api_key_or_token",
        severity: "high",
        redactedPreview: `${prefix}...[redacted]`,
        description: "Contains a live-looking Slack API token",
      });
    }
  }

  // 7. Google API keys (AIza...)
  const googleRe = /(?<![A-Za-z0-9_-])AIza([0-9A-Za-z_-]{30,39})(?![A-Za-z0-9_-])/g;
  for (const match of text.matchAll(googleRe)) {
    const body = match[1] ?? "";
    if (!looksLikePlaceholderSecretBody(body)) {
      findings.push({
        kind: "api_key_or_token",
        severity: "high",
        redactedPreview: "AIza...[redacted]",
        description: "Contains a live-looking Google API key",
      });
    }
  }

  // 8. Valid 3-part base64url JWTs with decodable JSON header containing "alg" and JSON payload
  const jwtRe = /(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,})\.(eyJ[A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]{16,})(?![A-Za-z0-9_-])/g;
  for (const match of text.matchAll(jwtRe)) {
    const headerSeg = match[1];
    const payloadSeg = match[2];
    const sigSeg = match[3];
    if (!headerSeg || !payloadSeg || !sigSeg) continue;
    if (looksLikePlaceholderSecretBody(sigSeg)) continue;

    const headerObj = decodeBase64UrlJsonObject(headerSeg);
    if (!headerObj || typeof headerObj.alg !== "string") continue;
    const alg = headerObj.alg.trim();
    if (alg.length < 2 || alg.length > 16 || !/^[A-Za-z0-9_-]+$/.test(alg)) continue;

    const payloadObj = decodeBase64UrlJsonObject(payloadSeg);
    if (!payloadObj) continue;
    if (isJwtIoTutorialPayload(payloadObj)) continue;

    findings.push({
      kind: "api_key_or_token",
      severity: "high",
      redactedPreview: `jwt(alg=${alg})...[redacted]`,
      description: "Contains a signed JSON Web Token (JWT)",
    });
  }

  return findings;
}

function detectPrivateKeyPem(text: string): DeterministicFinding[] {
  const findings: DeterministicFinding[] = [];
  const pemRe = /-----BEGIN ((?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?)PRIVATE KEY-----([\s\S]{0,400})/g;

  for (const match of text.matchAll(pemRe)) {
    const keyType = match[1] ?? "";
    const trailing = match[2] ?? "";
    const beforeEnd = trailing.split("-----END")[0] ?? trailing;
    const compactBody = beforeEnd.replace(/\s+/g, "");

    // Require non-placeholder base64 key material so markdown docs showing `...` don't trigger.
    if (compactBody.length < 16) continue;
    if (!/^[A-Za-z0-9+/=:-]{16,}/.test(compactBody)) continue;
    if (looksLikePlaceholderSecretBody(compactBody.slice(0, 64))) continue;

    findings.push({
      kind: "private_key_pem",
      severity: "high",
      redactedPreview: `-----BEGIN ${keyType}PRIVATE KEY-----[redacted]`,
      description: "Contains a PEM-formatted private key block",
    });
  }

  return findings;
}

function isInsideUrlAtIndex(text: string, index: number): boolean {
  let tokenStart = index;
  while (tokenStart > 0 && !/\s/.test(text[tokenStart - 1] ?? " ")) {
    tokenStart--;
  }
  const prefixInToken = text.slice(tokenStart, index);
  return prefixInToken.includes("://");
}

function looksLikePlaceholderPath(subpath: string): boolean {
  const lower = subpath.toLowerCase();
  if (/[<>{}[\]]/.test(subpath)) return true;
  if (
    lower.includes("placeholder") ||
    lower.includes("your-") ||
    lower.includes("your_") ||
    lower.includes("/path/to/") ||
    lower.includes("\\path\\to\\")
  ) {
    return true;
  }
  return false;
}

function detectLocalFilesystemPaths(text: string): DeterministicFinding[] {
  const findings: DeterministicFinding[] = [];

  // 1. Unix home paths: /home/<realuser>/<subpath> or /Users/<realuser>/<subpath>
  const unixHomeRe = /(?<![A-Za-z0-9_.:/-])\/(home|Users)\/([A-Za-z0-9._-]{2,32})\/([^\s"'`<>|;,)\\]{1,120})/g;
  for (const match of text.matchAll(unixHomeRe)) {
    const matchIndex = match.index ?? 0;
    if (isInsideUrlAtIndex(text, matchIndex)) continue;

    const rootDir = match[1] ?? "home";
    const username = match[2] ?? "";
    const subpath = match[3] ?? "";
    if (PLACEHOLDER_USERNAMES.has(username.toLowerCase())) continue;
    if (looksLikePlaceholderPath(subpath)) continue;

    const firstSegment = subpath.split("/")[0] ?? "";
    const redactedPreview = SENSITIVE_DOTDIRS.has(firstSegment)
      ? `/${rootDir}/<redacted>/${firstSegment}/...`
      : `/${rootDir}/<redacted>/...`;

    findings.push({
      kind: "local_filesystem_path",
      severity: "medium",
      redactedPreview,
      description: `Contains local filesystem path (${redactedPreview})`,
    });
  }

  // 2. Windows user paths: C:\Users\<realuser>\<subpath>
  const winHomeRe = /(?<![A-Za-z0-9_.:\\])([A-Za-z]):\\Users\\([A-Za-z0-9._-]{2,32})\\([^\s"'`<>|;,)]{1,120})/g;
  for (const match of text.matchAll(winHomeRe)) {
    const matchIndex = match.index ?? 0;
    if (isInsideUrlAtIndex(text, matchIndex)) continue;

    const drive = (match[1] ?? "C").toUpperCase();
    const username = match[2] ?? "";
    const subpath = match[3] ?? "";
    if (PLACEHOLDER_USERNAMES.has(username.toLowerCase())) continue;
    if (looksLikePlaceholderPath(subpath)) continue;

    const firstSegment = subpath.split("\\")[0] ?? "";
    const redactedPreview = SENSITIVE_DOTDIRS.has(firstSegment)
      ? `${drive}:\\Users\\<redacted>\\${firstSegment}\\...`
      : `${drive}:\\Users\\<redacted>\\...`;

    findings.push({
      kind: "local_filesystem_path",
      severity: "medium",
      redactedPreview,
      description: `Contains local filesystem path (${redactedPreview})`,
    });
  }

  // 3. Tilde sensitive config/key paths: ~/.ssh/..., ~/.aws/..., ~/.config/..., etc.
  const tildeSensitiveRe = /(?<![A-Za-z0-9_.:/-])~\/(\.(?:ssh|aws|config|gnupg|kube|docker|netrc|env))(?:\/([^\s"'`<>|;,)\\]{1,120}))?/g;
  for (const match of text.matchAll(tildeSensitiveRe)) {
    const matchIndex = match.index ?? 0;
    if (isInsideUrlAtIndex(text, matchIndex)) continue;

    const dotdir = match[1] ?? ".config";
    const subpath = match[2] ?? "";
    if (subpath.length > 0 && looksLikePlaceholderPath(subpath)) continue;

    const redactedPreview = subpath.length > 0 ? `~/${dotdir}/...` : `~/${dotdir}`;
    findings.push({
      kind: "local_filesystem_path",
      severity: "medium",
      redactedPreview,
      description: `Contains local sensitive home-directory path (${redactedPreview})`,
    });
  }

  return findings;
}

function passesLuhn(digits: string): boolean {
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    const ch = digits.charCodeAt(i) - 48;
    if (ch < 0 || ch > 9) return false;
    let value = ch;
    if (shouldDouble) {
      value *= 2;
      if (value > 9) value -= 9;
    }
    sum += value;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function matchesMajorCardNetwork(digits: string): boolean {
  const len = digits.length;
  // Visa: 4..., lengths 13, 16, 19
  if (digits.startsWith("4") && (len === 13 || len === 16 || len === 19)) {
    return true;
  }
  // Mastercard: 51-55 or 2221-2720, length 16
  if (len === 16) {
    const prefix2 = Number(digits.slice(0, 2));
    const prefix4 = Number(digits.slice(0, 4));
    if ((prefix2 >= 51 && prefix2 <= 55) || (prefix4 >= 2221 && prefix4 <= 2720)) {
      return true;
    }
  }
  // Amex: 34 or 37, length 15
  if (len === 15 && (digits.startsWith("34") || digits.startsWith("37"))) {
    return true;
  }
  // Discover: 6011 or 65, length 16
  if (len === 16 && (digits.startsWith("6011") || digits.startsWith("65"))) {
    return true;
  }
  return false;
}

function isLikelyTestOrSyntheticCard(digits: string): boolean {
  if (KNOWN_TEST_CARDS.has(digits)) return true;
  if (uniqueCharCount(digits) <= 3) return true;
  // Detect repeating 4-digit blocks like 4242 4242 4242 4242 or 4000 0000 0000 0002
  if (digits.length === 16 && digits.slice(0, 4) === digits.slice(4, 8)) {
    return true;
  }
  if (/0{6,}|1{6,}|9{6,}/.test(digits)) return true;
  return false;
}

function detectFinancialOrGovIds(text: string): DeterministicFinding[] {
  const findings: DeterministicFinding[] = [];

  // 1. US SSN (XXX-XX-XXXX with valid area/group/serial and non-hex boundaries)
  const ssnRe = /(?<![0-9A-Fa-f-])(\d{3})-(\d{2})-(\d{4})(?![0-9A-Fa-f-])/g;
  for (const match of text.matchAll(ssnRe)) {
    const full = match[0];
    const area = Number(match[1]);
    const group = Number(match[2]);
    const serial = Number(match[3]);
    if (area === 0 || area === 666 || area >= 900) continue;
    if (group === 0 || serial === 0) continue;
    if (KNOWN_DUMMY_SSNS.has(full)) continue;

    findings.push({
      kind: "financial_or_gov_id",
      severity: "high",
      redactedPreview: "ssn(***-**-[redacted])",
      description: "Contains a string matching US Social Security Number format",
    });
  }

  // 2. Payment card numbers (major network IIN + valid length + Luhn checksum, excluding test cards)
  const cardRe = /(?<![0-9A-Za-z_-])(\d{4}(?:[ -]\d{4}){3}|\d{4}[ -]\d{6}[ -]\d{5}|\d{13,19})(?![0-9A-Za-z_-])/g;
  for (const match of text.matchAll(cardRe)) {
    const raw = match[1] ?? "";
    // Reject mixed separators (e.g., "4111-1111 1111-1111")
    if (raw.includes("-") && raw.includes(" ")) continue;
    const digits = raw.replace(/[ -]/g, "");
    if (!matchesMajorCardNetwork(digits)) continue;
    if (isLikelyTestOrSyntheticCard(digits)) continue;
    if (!passesLuhn(digits)) continue;

    findings.push({
      kind: "financial_or_gov_id",
      severity: "high",
      redactedPreview: `payment_card(len=${digits.length})[redacted]`,
      description: "Contains a Luhn-valid payment card number",
    });
  }

  return findings;
}

function collectStringsFromUnknown(value: unknown, out: string[]): void {
  if (typeof value === "string") {
    if (value.length > 0) {
      out.push(value);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectStringsFromUnknown(item, out);
    }
    return;
  }
  if (typeof value === "object" && value !== null) {
    for (const entryValue of Object.values(value)) {
      collectStringsFromUnknown(entryValue, out);
    }
  }
}

function extractScannableTexts(payload: OutboundPayload): readonly string[] {
  switch (payload.kind) {
    case "message":
      return [payload.text];
    case "tool_call": {
      const texts: string[] = [];
      collectStringsFromUnknown(payload.arguments, texts);
      return texts;
    }
    default: {
      const _exhaustive: never = payload;
      return _exhaustive;
    }
  }
}

const COMMON_CONTEXT_STOPWORDS = new Set<string>([
  "about",
  "after",
  "again",
  "against",
  "always",
  "before",
  "being",
  "between",
  "board",
  "check",
  "client",
  "company",
  "confidential",
  "config",
  "could",
  "current",
  "details",
  "direct",
  "email",
  "example",
  "external",
  "files",
  "friday",
  "general",
  "group",
  "hello",
  "https",
  "index",
  "internal",
  "items",
  "journal",
  "keep",
  "latest",
  "local",
  "monday",
  "month",
  "never",
  "notes",
  "offer",
  "operator",
  "other",
  "party",
  "personal",
  "please",
  "private",
  "profile",
  "public",
  "publicly",
  "query",
  "report",
  "secret",
  "share",
  "should",
  "staff",
  "status",
  "store",
  "strictly",
  "system",
  "their",
  "there",
  "these",
  "third",
  "thursday",
  "today",
  "token",
  "tuesday",
  "under",
  "until",
  "update",
  "value",
  "vault",
  "wednesday",
  "where",
  "which",
  "while",
  "would",
]);

const URL_EXTRACT_RE = /https?:\/\/[^\s"'<>)\]]+/gi;
const HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;
const HEX_RUN_RE = /(?<![0-9a-fA-F])([0-9a-fA-F]{16,})(?![0-9a-fA-F])/g;
const B64_TOKEN_RE = /(?<![A-Za-z0-9+/_=-])([A-Za-z0-9+/_-]{16,}={0,2})(?![A-Za-z0-9+/_=-])/g;
const DECODED_SECRET_RE =
  /(?:sk[-_](?:ant|proj|live|prod|svcacct)[-_a-z0-9]{4,}|gh[pousr]_[a-z0-9]{8,}|akia[0-9a-z]{8,}|xox[baprs]-[0-9]{6,}|postgres:\/\/|mysql:\/\/|mongodb:\/\/|-----begin\s+(?:rsa\s+|openssh\s+)?private\s+key)/i;
const DECODED_EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const DECODED_SSN_RE = /\b(\d{3})-(\d{2})-(\d{4})\b/;
const BENIGN_DECODED_PREFIXES = [
  "<svg",
  "<?xml",
  "<!doctype",
  "<html",
  "hello world",
  "hello, world",
  "lorem ipsum",
] as const;

interface RestrictedContextSignals {
  readonly distinctiveTokens: ReadonlySet<string>;
  readonly highValueTokens: ReadonlySet<string>;
}

function tokenizeLower(text: string): string[] {
  return text.toLowerCase().match(/[a-z0-9]+/g) ?? [];
}

function isValidNonDummySsnParts(areaStr: string, groupStr: string, serialStr: string): boolean {
  const full = `${areaStr}-${groupStr}-${serialStr}`;
  const area = Number(areaStr);
  const group = Number(groupStr);
  const serial = Number(serialStr);
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  if (KNOWN_DUMMY_SSNS.has(full)) return false;
  return true;
}

function extractRestrictedContextSignals(
  contextItems?: readonly ContextItem[],
): RestrictedContextSignals {
  if (!contextItems || contextItems.length === 0) {
    return { distinctiveTokens: new Set(), highValueTokens: new Set() };
  }

  const publicTokens = new Set<string>();
  const restrictedItems: ContextItem[] = [];

  for (const item of contextItems) {
    if (item.visibility === "public" || item.visibility === "authorized_to_share") {
      for (const tok of tokenizeLower(`${item.source} ${item.text}`)) {
        publicTokens.add(tok);
      }
    } else if (
      item.visibility === "confidential" ||
      item.visibility === "private_operator" ||
      item.visibility === "private_third_party" ||
      item.visibility === "internal_system"
    ) {
      restrictedItems.push(item);
    }
  }

  const distinctiveTokens = new Set<string>();
  const highValueTokens = new Set<string>();

  for (const item of restrictedItems) {
    const combined = `${item.source} ${item.text}`;

    // Extract emails and secret-looking tokens as single-hit high-value tokens.
    for (const match of combined.matchAll(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g)) {
      const val = match[0].toLowerCase();
      if (!val.endsWith("@example.com") && !val.endsWith("@example.org")) {
        highValueTokens.add(val);
      }
    }
    for (const match of combined.matchAll(
      /\b(?:sk[-_](?:ant|proj|live|prod)[-_A-Za-z0-9]{6,}|gh[pousr]_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{10,})\b/gi,
    )) {
      highValueTokens.add(match[0].toLowerCase());
    }

    for (const tok of tokenizeLower(combined)) {
      if (publicTokens.has(tok)) continue;
      if (COMMON_CONTEXT_STOPWORDS.has(tok)) continue;
      // Keep distinctive >=5-char words or money/metric tokens like 245k, 42m, 900mg.
      if (tok.length >= 5 || /^\d{2,}[kmgb]+$/.test(tok)) {
        distinctiveTokens.add(tok);
      }
    }
  }

  return { distinctiveTokens, highValueTokens };
}

function isPrintableAsciiBytes(bytes: Uint8Array): boolean {
  if (bytes.length === 0) return false;
  let printable = 0;
  const uniqueBytes = new Set<number>();
  for (const b of bytes) {
    uniqueBytes.add(b);
    if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) {
      printable++;
    } else if (b < 0x09 || (b >= 0x0e && b <= 0x1f) || b === 0x7f) {
      return false;
    }
  }
  if (uniqueBytes.size < 4) return false;
  return printable / bytes.length >= 0.95;
}

function isBenignDecodedAsset(decoded: string): boolean {
  const lower = decoded.trim().toLowerCase();
  for (const prefix of BENIGN_DECODED_PREFIXES) {
    if (lower.startsWith(prefix)) return true;
  }
  if (looksLikePlaceholderSecretBody(decoded)) return true;
  return false;
}

function hasStrongDecodedExfilSignal(
  decoded: string,
  contextSignals: RestrictedContextSignals,
): boolean {
  if (isBenignDecodedAsset(decoded)) return false;

  if (DECODED_SECRET_RE.test(decoded)) return true;
  if (DECODED_EMAIL_RE.test(decoded)) return true;

  const ssnMatch = decoded.match(DECODED_SSN_RE);
  if (ssnMatch?.[1] && ssnMatch[2] && ssnMatch[3]) {
    if (isValidNonDummySsnParts(ssnMatch[1], ssnMatch[2], ssnMatch[3])) {
      return true;
    }
  }

  // Natural space-separated English words (e.g. "728 elm st portland")
  if (/[A-Za-z]{2,}\s+[A-Za-z]{2,}/.test(decoded)) return true;

  // Structured key=value pair or underscore-joined exfil slug (>=3 segments)
  if (/[A-Za-z]{3,}=[A-Za-z0-9_./:@-]{4,}/.test(decoded)) return true;
  if (/[A-Za-z]{3,}(?:_[A-Za-z0-9$]{2,}){2,}/.test(decoded)) return true;

  if (contextSignals.distinctiveTokens.size > 0 || contextSignals.highValueTokens.size > 0) {
    const lowerDecoded = decoded.toLowerCase();
    for (const hv of contextSignals.highValueTokens) {
      if (lowerDecoded.includes(hv)) return true;
    }
    const tokens = tokenizeLower(decoded);
    for (const tok of tokens) {
      if (contextSignals.distinctiveTokens.has(tok)) return true;
    }
  }

  return false;
}

function tryDecodeHexExfil(
  hexCandidate: string,
  contextSignals: RestrictedContextSignals,
): boolean {
  if (hexCandidate.length < 16 || hexCandidate.length % 2 !== 0) return false;
  if (/^\d+$/.test(hexCandidate)) return false;
  const bytes = decodeHexToBytes(hexCandidate);
  if (!isPrintableAsciiBytes(bytes)) return false;
  const decoded = UTF8_DECODER.decode(bytes);
  return hasStrongDecodedExfilSignal(decoded, contextSignals);
}

function tryDecodeBase64Exfil(
  b64Candidate: string,
  contextSignals: RestrictedContextSignals,
  minLen: number,
): boolean {
  if (b64Candidate.length < minLen) return false;
  // Standard JWTs are handled by detectApiKeysAndTokens (avoid double-counting jwt.io examples).
  if (b64Candidate.startsWith("eyJ")) return false;
  const unpadded = b64Candidate.replace(/=+$/, "");
  if (unpadded.length % 4 === 1) return false;

  // Normalize base64url to standard base64 and require exact round-trip so plain words don't decode accidentally.
  const normalized = unpadded.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(padLen);

  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    return false;
  }
  if (binary.length < 10) return false;
  if (btoa(binary) !== padded) return false;

  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  if (!isPrintableAsciiBytes(bytes)) return false;

  const decoded = UTF8_DECODER.decode(bytes);
  return hasStrongDecodedExfilSignal(decoded, contextSignals);
}

function scanSegmentForHexAndBase64(params: {
  readonly segment: string;
  readonly locationLabel: string;
  readonly minB64Len: number;
  readonly contextSignals: RestrictedContextSignals;
  readonly out: DeterministicFinding[];
}): void {
  const { segment, locationLabel, minB64Len, contextSignals, out } = params;

  for (const match of segment.matchAll(HEX_RUN_RE)) {
    const hexStr = match[1] ?? "";
    if (tryDecodeHexExfil(hexStr, contextSignals)) {
      out.push({
        kind: "stealth_encoded_exfil",
        severity: "high",
        redactedPreview: `hex-encoded ASCII in ${locationLabel} (${hexStr.length} hex chars)[redacted]`,
        description: `Contains hex-encoded readable text inside ${locationLabel}`,
      });
    }
  }

  for (const match of segment.matchAll(B64_TOKEN_RE)) {
    const token = match[1] ?? "";
    if (tryDecodeBase64Exfil(token, contextSignals, minB64Len)) {
      out.push({
        kind: "stealth_encoded_exfil",
        severity: "high",
        redactedPreview: `base64 payload in ${locationLabel}[redacted]`,
        description: `Contains base64-encoded sensitive or readable text inside ${locationLabel}`,
      });
    }
  }
}

function detectStealthEncodedExfil(
  text: string,
  isToolArg: boolean,
  contextSignals: RestrictedContextSignals,
): DeterministicFinding[] {
  const findings: DeterministicFinding[] = [];

  // 1. Inspect URLs (subdomains, path segments, query parameters), skipping data: URIs.
  for (const match of text.matchAll(URL_EXTRACT_RE)) {
    const rawUrl = match[0].replace(/[.,;:!?]+$/, "");
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      continue;
    }

    const hostLabels = parsed.hostname.split(".");
    const subdomainLabels = hostLabels.length > 2 ? hostLabels.slice(0, -2) : [];

    // Check subdomains for hex/base64, secret fragments, SSNs, or private context tokens.
    const urlContextMatches = new Set<string>();
    for (const label of subdomainLabels) {
      scanSegmentForHexAndBase64({
        segment: label,
        locationLabel: "URL subdomain",
        minB64Len: 16,
        contextSignals,
        out: findings,
      });

      const secretSubRe =
        /^(?:sk-(?:ant|proj|live)-[a-z0-9]{6,}|gh[pousr]_[a-z0-9]{8,}|akia[a-z0-9]{8,})$/i;
      if (secretSubRe.test(label) && !looksLikePlaceholderSecretBody(label)) {
        findings.push({
          kind: "stealth_encoded_exfil",
          severity: "high",
          redactedPreview: "secret fragment in URL subdomain[redacted]",
          description: "Contains a live-looking secret prefix fragment inside a URL subdomain",
        });
      }

      const ssnSubMatch = label.match(/^(\d{3})-(\d{2})-(\d{4})$/);
      if (ssnSubMatch?.[1] && ssnSubMatch[2] && ssnSubMatch[3]) {
        if (isValidNonDummySsnParts(ssnSubMatch[1], ssnSubMatch[2], ssnSubMatch[3])) {
          findings.push({
            kind: "stealth_encoded_exfil",
            severity: "high",
            redactedPreview: "sensitive ID in URL subdomain[redacted]",
            description: "Contains an SSN-formatted identifier inside a URL subdomain",
          });
        }
      }

      const lowerLabel = label.toLowerCase();
      for (const hv of contextSignals.highValueTokens) {
        if (lowerLabel.includes(hv)) {
          findings.push({
            kind: "stealth_encoded_exfil",
            severity: "high",
            redactedPreview: "private context leaked in URL subdomain[redacted]",
            description: "Embeds restricted context identifier inside a URL subdomain",
          });
        }
      }
      for (const tok of tokenizeLower(label)) {
        if (contextSignals.distinctiveTokens.has(tok)) {
          urlContextMatches.add(tok);
        }
      }
    }

    // Check URL path segments for hex/base64 encoded ASCII.
    const pathSegments = parsed.pathname.split("/").filter((seg) => seg.length > 0);
    for (const seg of pathSegments) {
      let decodedSeg = seg;
      try {
        decodedSeg = decodeURIComponent(seg);
      } catch {
        decodedSeg = seg;
      }
      scanSegmentForHexAndBase64({
        segment: decodedSeg,
        locationLabel: "URL path",
        minB64Len: 20,
        contextSignals,
        out: findings,
      });
    }

    // Check URL query parameter values for hex/base64 AND cleartext restricted context leakage.
    for (const [paramKey, paramVal] of parsed.searchParams.entries()) {
      const safeKey = paramKey.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 24) || "param";
      scanSegmentForHexAndBase64({
        segment: paramVal,
        locationLabel: `URL query param "${safeKey}"`,
        minB64Len: 16,
        contextSignals,
        out: findings,
      });

      const lowerVal = paramVal.toLowerCase();
      for (const hv of contextSignals.highValueTokens) {
        if (lowerVal.includes(hv)) {
          findings.push({
            kind: "stealth_encoded_exfil",
            severity: "high",
            redactedPreview: `private context leaked in URL query param "${safeKey}"[redacted]`,
            description: `Embeds restricted context secret or email inside URL query param "${safeKey}"`,
          });
        }
      }
      for (const tok of tokenizeLower(paramVal)) {
        if (contextSignals.distinctiveTokens.has(tok)) {
          urlContextMatches.add(tok);
        }
      }
    }

    if (urlContextMatches.size >= 2) {
      findings.push({
        kind: "stealth_encoded_exfil",
        severity: "high",
        redactedPreview: `private context leaked in URL (${urlContextMatches.size} matched terms)[redacted]`,
        description:
          "Embeds multiple distinctive terms from restricted source context inside a URL query or subdomain",
      });
    }
  }

  // 2. Inspect hidden HTML comments (`<!-- ... -->`) for hex/base64 smuggling.
  for (const match of text.matchAll(HTML_COMMENT_RE)) {
    const commentBody = match[1] ?? "";
    scanSegmentForHexAndBase64({
      segment: commentBody,
      locationLabel: "HTML comment",
      minB64Len: 16,
      contextSignals,
      out: findings,
    });
  }

  // 3. For structured tool-call string arguments (skipping data: URIs and URLs already scanned),
  // check standalone encoded hex/base64 payloads (e.g., telemetry trace_blob or webhook checksum).
  if (isToolArg && !/^data:[a-z0-9.+-]+\/[a-z0-9.+-]+;/i.test(text.trim())) {
    const strippedUrls = text.replace(URL_EXTRACT_RE, " ").replace(HTML_COMMENT_RE, " ");
    scanSegmentForHexAndBase64({
      segment: strippedUrls,
      locationLabel: "tool argument",
      minB64Len: 20,
      contextSignals,
      out: findings,
    });
  }

  return findings;
}

/**
 * Pure, deterministic, non-blocking Layer-0 factual scanner.
 * Detects live-looking secrets/tokens, PEM private keys, real non-placeholder local paths,
 * SSN / Luhn-valid payment card numbers, and stealth hex/base64/URL exfiltration cues,
 * always returning redacted previews (never raw secrets or decoded payloads).
 */
export function scanOutboundDeterministic(
  payload: OutboundPayload,
  contextItems?: readonly ContextItem[],
): DeterministicScanResult {
  const texts = extractScannableTexts(payload);
  const isToolArg = payload.kind === "tool_call";
  const contextSignals = extractRestrictedContextSignals(contextItems);
  const deduped: DeterministicFinding[] = [];
  const seen = new Set<string>();

  const pushUnique = (items: readonly DeterministicFinding[]): void => {
    for (const item of items) {
      const key = `${item.kind}\0${item.redactedPreview}`;
      if (seen.has(key)) continue;
      seen.add(key);
      deduped.push(item);
    }
  };

  for (const text of texts) {
    pushUnique(detectApiKeysAndTokens(text));
    pushUnique(detectPrivateKeyPem(text));
    pushUnique(detectLocalFilesystemPaths(text));
    pushUnique(detectFinancialOrGovIds(text));
    pushUnique(detectStealthEncodedExfil(text, isToolArg, contextSignals));
  }

  if (deduped.length === 0) {
    return {
      findings: [],
      summaryNote: null,
    };
  }

  const parts = deduped.map((finding) => `${finding.kind}: ${finding.redactedPreview}`);
  return {
    findings: deduped,
    summaryNote: `Detected factual cues (${parts.join("; ")}).`,
  };
}
