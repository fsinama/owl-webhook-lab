import { type HmacFormat, type Scheme, type SignOptions, sign, signatureHeaders } from "./sign.ts";
import { bodyBytes, type CapturedEvent, type Delivery } from "./store.ts";

export interface Resign extends HmacFormat {
  scheme: Scheme;
  secret: string;
  /** Unix time in seconds put in the new signature. Default: now. */
  timestamp?: number;
}

export interface DeliverOptions {
  /** Signs the body again with a fresh timestamp, replacing the captured signature. */
  sign?: Resign;
  /** Abandons the request after this many milliseconds. Default 15000. */
  timeoutMs?: number;
  fetch?: typeof fetch;
}

export interface Outgoing {
  method: string;
  headers: Record<string, string>;
  body: Uint8Array;
}

/** Headers that describe the connection to the lab, not the webhook. */
const HOP = new Set([
  "host",
  "connection",
  "content-length",
  "transfer-encoding",
  "keep-alive",
  "upgrade",
  "te",
  "trailer",
  "proxy-connection",
  "accept-encoding",
  "expect",
]);

export const REDACTED = "[redacted]";

/** Builds the request that repeats a captured event, without sending it. */
export function prepare(
  event: CapturedEvent,
  options: Pick<DeliverOptions, "sign"> = {},
): Outgoing {
  const body = bodyBytes(event);
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(event.headers)) {
    if (!HOP.has(name) && value !== REDACTED) headers[name] = value;
  }
  if (options.sign) {
    const { scheme, ...rest } = options.sign;
    const names = new Set(signatureHeaders(scheme, rest));
    if (scheme === "standard") {
      for (const name of ["svix-id", "svix-timestamp", "svix-signature"]) names.add(name);
    }
    // A replay is the same message: its id is kept when the scheme has one.
    const id = headers["webhook-id"] ?? headers["svix-id"];
    for (const name of names) delete headers[name];
    const signing: SignOptions = { ...rest, ...(id ? { id } : {}) };
    Object.assign(headers, sign(scheme, body, signing));
  }
  headers["x-webhook-lab-replay"] = event.id;
  return { method: event.method, headers, body };
}

/** Sends a request and reports the answer, or the failure, without throwing. */
export async function send(
  target: string,
  outgoing: Outgoing,
  options: Pick<DeliverOptions, "timeoutMs" | "fetch"> = {},
): Promise<Delivery> {
  const started = performance.now();
  const elapsed = (): number => Math.round(performance.now() - started);
  const withBody = outgoing.method !== "GET" && outgoing.method !== "HEAD";
  try {
    const response = await (options.fetch ?? fetch)(target, {
      method: outgoing.method,
      headers: outgoing.headers,
      ...(withBody ? { body: outgoing.body } : {}),
      // A redirect is an answer to look at, not something to follow blindly.
      redirect: "manual",
      signal: AbortSignal.timeout(options.timeoutMs ?? 15_000),
    });
    const text = await response.text();
    return {
      target,
      status: response.status,
      durationMs: elapsed(),
      body: text.length > 2000 ? `${text.slice(0, 2000)}...` : text,
    };
  } catch (error) {
    const cause = (error as { cause?: { code?: string; message?: string } }).cause;
    const message =
      (error as Error).name === "TimeoutError"
        ? "timed out"
        : (cause?.code ?? cause?.message ?? (error as Error).message);
    return { target, durationMs: elapsed(), error: message };
  }
}

/** Checks that a replay target is an http or https URL and returns it normalised. */
export function parseTarget(target: string): string {
  let url: URL;
  try {
    url = new URL(target);
  } catch {
    throw new TypeError(`'${target}' is not a URL`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new TypeError(`'${target}' must be an http or https URL`);
  }
  return url.href;
}

/** Sends a captured event again to a target. */
export function replay(
  event: CapturedEvent,
  target: string,
  options: DeliverOptions = {},
): Promise<Delivery> {
  return send(parseTarget(target), prepare(event, options), options);
}
