import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";

export type Scheme = "stripe" | "github" | "slack" | "standard" | "hmac";

export const SCHEMES: readonly Scheme[] = ["stripe", "github", "slack", "standard", "hmac"];

export function isScheme(value: string): value is Scheme {
  return (SCHEMES as readonly string[]).includes(value);
}

/** Settings of the generic `hmac` scheme: one header holding a digest of the body. */
export interface HmacFormat {
  /** Header that carries the signature. Default `x-signature`. */
  header?: string;
  /** Text in front of the digest, for instance `sha256=`. Default none. */
  prefix?: string;
  encoding?: "hex" | "base64";
  algorithm?: "sha1" | "sha256" | "sha512";
}

export interface SignOptions extends HmacFormat {
  secret: string;
  /** Unix time in seconds. Default: now. */
  timestamp?: number;
  /** Message id of the `standard` scheme. Default: a generated one. */
  id?: string;
}

export interface VerifyOptions extends HmacFormat {
  secret: string;
  /** Accepted age of the timestamp, in seconds. Default 300, 0 accepts any age. */
  tolerance?: number;
  /** Unix time in seconds, to verify as of another moment. Default: now. */
  now?: number;
}

export interface Verification {
  scheme: Scheme;
  ok: boolean;
  /** Why the signature was refused. */
  reason?: string;
}

export type HeaderBag = Record<string, string | string[] | undefined>;

type Body = string | Uint8Array;

const bytes = (body: Body): Buffer =>
  typeof body === "string" ? Buffer.from(body, "utf8") : Buffer.from(body);

const hmac = (algorithm: string, key: string | Buffer, ...parts: (string | Buffer)[]): Buffer => {
  const mac = createHmac(algorithm, key);
  for (const part of parts) mac.update(part);
  return mac.digest();
};

/** Standard Webhooks keys are base64, usually behind a `whsec_` prefix. */
const standardKey = (secret: string): Buffer =>
  Buffer.from(secret.startsWith("whsec_") ? secret.slice(6) : secret, "base64");

const equal = (a: string, b: string): boolean => {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
};

function header(headers: HeaderBag, name: string): string | undefined {
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name) return Array.isArray(value) ? value[0] : value;
  }
  return undefined;
}

const hmacHeader = (format: HmacFormat): string => (format.header ?? "x-signature").toLowerCase();

const hmacValue = (body: Body, secret: string, format: HmacFormat): string =>
  (format.prefix ?? "") +
  hmac(format.algorithm ?? "sha256", secret, bytes(body)).toString(format.encoding ?? "hex");

/** Names of the headers a scheme writes, in lower case. */
export function signatureHeaders(scheme: Scheme, format: HmacFormat = {}): string[] {
  switch (scheme) {
    case "stripe":
      return ["stripe-signature"];
    case "github":
      return ["x-hub-signature-256"];
    case "slack":
      return ["x-slack-request-timestamp", "x-slack-signature"];
    case "standard":
      return ["webhook-id", "webhook-timestamp", "webhook-signature"];
    case "hmac":
      return [hmacHeader(format)];
  }
}

/** Computes the signature headers a provider would send with this body. */
export function sign(scheme: Scheme, body: Body, options: SignOptions): Record<string, string> {
  const timestamp = Math.floor(options.timestamp ?? Date.now() / 1000);
  const payload = bytes(body);
  switch (scheme) {
    case "stripe": {
      const digest = hmac("sha256", options.secret, `${timestamp}.`, payload).toString("hex");
      return { "stripe-signature": `t=${timestamp},v1=${digest}` };
    }
    case "github":
      return {
        "x-hub-signature-256": `sha256=${hmac("sha256", options.secret, payload).toString("hex")}`,
      };
    case "slack": {
      const digest = hmac("sha256", options.secret, `v0:${timestamp}:`, payload).toString("hex");
      return {
        "x-slack-request-timestamp": String(timestamp),
        "x-slack-signature": `v0=${digest}`,
      };
    }
    case "standard": {
      const id = options.id ?? `msg_${randomUUID().replaceAll("-", "")}`;
      const digest = hmac(
        "sha256",
        standardKey(options.secret),
        `${id}.${timestamp}.`,
        payload,
      ).toString("base64");
      return {
        "webhook-id": id,
        "webhook-timestamp": String(timestamp),
        "webhook-signature": `v1,${digest}`,
      };
    }
    case "hmac":
      return { [hmacHeader(options)]: hmacValue(body, options.secret, options) };
  }
}

/** Checks the signature headers of a received request, in constant time. */
export function verify(
  scheme: Scheme,
  body: Body,
  headers: HeaderBag,
  options: VerifyOptions,
): Verification {
  const refuse = (reason: string): Verification => ({ scheme, ok: false, reason });
  const accept: Verification = { scheme, ok: true };
  const now = Math.floor(options.now ?? Date.now() / 1000);
  const tolerance = options.tolerance ?? 300;
  const stale = (raw: string | undefined): string | null => {
    if (raw === undefined || !/^\d{1,12}$/.test(raw)) return "malformed timestamp";
    const age = now - Number(raw);
    if (tolerance > 0 && Math.abs(age) > tolerance) {
      return `timestamp outside the ${tolerance} s tolerance (${age} s old)`;
    }
    return null;
  };
  const payload = bytes(body);

  switch (scheme) {
    case "stripe": {
      const value = header(headers, "stripe-signature");
      if (value === undefined) return refuse("missing header stripe-signature");
      const pairs = value.split(",").map((pair) => pair.trim().split("=", 2));
      const timestamp = pairs.find(([key]) => key === "t")?.[1];
      const candidates = pairs.filter(([key]) => key === "v1").map(([, digest]) => digest ?? "");
      if (candidates.length === 0) return refuse("no v1 signature in stripe-signature");
      const late = stale(timestamp);
      if (late) return refuse(late);
      const expected = hmac("sha256", options.secret, `${timestamp}.`, payload).toString("hex");
      return candidates.some((digest) => equal(digest, expected))
        ? accept
        : refuse("signature mismatch");
    }
    case "github": {
      const value = header(headers, "x-hub-signature-256");
      if (value === undefined) return refuse("missing header x-hub-signature-256");
      const expected = `sha256=${hmac("sha256", options.secret, payload).toString("hex")}`;
      return equal(value, expected) ? accept : refuse("signature mismatch");
    }
    case "slack": {
      const value = header(headers, "x-slack-signature");
      if (value === undefined) return refuse("missing header x-slack-signature");
      const timestamp = header(headers, "x-slack-request-timestamp");
      const late = stale(timestamp);
      if (late) return refuse(late);
      const expected = `v0=${hmac("sha256", options.secret, `v0:${timestamp}:`, payload).toString("hex")}`;
      return equal(value, expected) ? accept : refuse("signature mismatch");
    }
    case "standard": {
      // Svix, where the specification comes from, still sends the svix- names.
      const read = (name: string): string | undefined =>
        header(headers, `webhook-${name}`) ?? header(headers, `svix-${name}`);
      const value = read("signature");
      const id = read("id");
      if (value === undefined) return refuse("missing header webhook-signature");
      if (id === undefined) return refuse("missing header webhook-id");
      const timestamp = read("timestamp");
      const late = stale(timestamp);
      if (late) return refuse(late);
      const expected = hmac(
        "sha256",
        standardKey(options.secret),
        `${id}.${timestamp}.`,
        payload,
      ).toString("base64");
      const candidates = value
        .split(" ")
        .filter((entry) => entry.startsWith("v1,"))
        .map((entry) => entry.slice(3));
      if (candidates.length === 0) return refuse("no v1 signature in webhook-signature");
      return candidates.some((digest) => equal(digest, expected))
        ? accept
        : refuse("signature mismatch");
    }
    case "hmac": {
      const name = hmacHeader(options);
      const value = header(headers, name);
      if (value === undefined) return refuse(`missing header ${name}`);
      return equal(value, hmacValue(body, options.secret, options))
        ? accept
        : refuse("signature mismatch");
    }
  }
}
