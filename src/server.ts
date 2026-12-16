import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { parseTarget, prepare, REDACTED, type Resign, send } from "./replay.ts";
import { verify } from "./sign.ts";
import {
  type CapturedEvent,
  createId,
  type EventStore,
  encodeBody,
  isEventId,
  MemoryStore,
} from "./store.ts";
import { PAGE, SCRIPT, STYLE } from "./ui.ts";

export interface LabOptions {
  /** Where captured events are kept. Default: in memory. */
  store?: EventStore;
  /** Status answered to the sender of a webhook. Default 200. */
  status?: number;
  /** Largest accepted body, in bytes. Default 1 MiB. */
  maxBodyBytes?: number;
  /** URL every captured request is passed on to, unchanged. */
  forward?: string;
  /** Scheme and secret used to check captured signatures and to sign replays again. */
  signing?: Resign & { tolerance?: number };
  /** Headers whose value is never stored. Default: authorization, cookie, proxy-authorization. */
  redactHeaders?: string[];
  /** Host names the inspection API answers to. Default: localhost, 127.0.0.1, [::1]. */
  allowedHosts?: string[];
  /** Called once an event is stored. */
  onEvent?: (event: CapturedEvent) => void;
  fetch?: typeof fetch;
}

export interface Lab {
  server: Server;
  store: EventStore;
  /** Starts listening. Port 0 picks a free one; the port in use is returned. */
  listen(port?: number, host?: string): Promise<number>;
  close(): Promise<void>;
}

const PREFIX = "/_lab";
const DEFAULT_REDACTED = ["authorization", "cookie", "proxy-authorization"];
const LOCAL_HOSTS = ["localhost", "127.0.0.1", "[::1]"];
const CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

function readBody(request: IncomingMessage, limit: number): Promise<Buffer | null> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    request.on("data", (chunk: Buffer) => {
      size += chunk.length;
      // Past the limit the rest is read and dropped, so the sender gets its 413.
      if (size <= limit) chunks.push(chunk);
    });
    request.on("end", () => resolve(size > limit ? null : Buffer.concat(chunks)));
    request.on("error", reject);
  });
}

function reply(
  response: ServerResponse,
  status: number,
  body: string,
  type = "application/json; charset=utf-8",
  extra: Record<string, string> = {},
): void {
  response.writeHead(status, {
    "content-type": type,
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...extra,
  });
  response.end(body);
}

const json = (response: ServerResponse, status: number, value: unknown): void =>
  reply(response, status, `${JSON.stringify(value)}\n`);

const hostname = (host: string | undefined): string =>
  (host ?? "").replace(/:\d+$/, "").toLowerCase();

/** List entry: an event without its headers and body. */
const summary = (event: CapturedEvent) => ({
  id: event.id,
  receivedAt: event.receivedAt,
  method: event.method,
  path: event.path,
  query: event.query,
  size: event.size,
  contentType: event.headers["content-type"] ?? "",
  ...(event.verification ? { verification: event.verification } : {}),
  ...(event.forward ? { forward: event.forward } : {}),
});

/** Creates a lab: an HTTP server that stores every request it receives outside `/_lab`. */
export function createLab(options: LabOptions = {}): Lab {
  const store = options.store ?? new MemoryStore();
  const limit = options.maxBodyBytes ?? 1024 * 1024;
  const redacted = new Set((options.redactHeaders ?? DEFAULT_REDACTED).map((n) => n.toLowerCase()));
  const allowed = new Set((options.allowedHosts ?? LOCAL_HOSTS).map((h) => h.toLowerCase()));
  const forward = options.forward === undefined ? undefined : parseTarget(options.forward);
  const signing = options.signing;

  async function capture(request: IncomingMessage, response: ServerResponse, url: URL) {
    const raw = await readBody(request, limit);
    if (raw === null) {
      json(response, 413, { error: `body larger than ${limit} bytes` });
      return;
    }
    const headers: Record<string, string> = {};
    for (const [name, value] of Object.entries(request.headers)) {
      if (value === undefined) continue;
      headers[name] = redacted.has(name)
        ? REDACTED
        : Array.isArray(value)
          ? value.join(", ")
          : value;
    }
    const event: CapturedEvent = {
      id: createId(),
      receivedAt: new Date().toISOString(),
      method: request.method ?? "GET",
      path: url.pathname,
      query: url.search.slice(1),
      headers,
      ...encodeBody(raw),
    };
    if (signing) event.verification = verify(signing.scheme, raw, request.headers, signing);
    if (forward) {
      // Sent as received: the original signature is still fresh, and still the provider's.
      const outgoing = prepare(event);
      delete outgoing.headers["x-webhook-lab-replay"];
      outgoing.headers["x-webhook-lab-event"] = event.id;
      event.forward = await send(forward, outgoing, options);
    }
    store.add(event);
    options.onEvent?.(event);
    json(response, options.status ?? 200, { received: true, id: event.id });
  }

  async function api(request: IncomingMessage, response: ServerResponse, url: URL) {
    // The page and its API are for the person at this machine. A request that
    // names another host came through a tunnel or a rebound DNS name.
    if (!allowed.has(hostname(request.headers.host))) {
      json(response, 404, { error: "not found" });
      return;
    }
    const method = request.method ?? "GET";
    const path = url.pathname.slice(PREFIX.length).replace(/\/$/, "");
    if (method !== "GET" && method !== "HEAD") {
      const origin = request.headers.origin;
      if (
        origin !== undefined &&
        hostname(origin.replace(/^https?:\/\//, "")) !== hostname(request.headers.host)
      ) {
        json(response, 403, { error: "cross-origin request refused" });
        return;
      }
    }
    const one = /^\/events\/([^/]+)(\/replay)?$/.exec(path);

    if (method === "GET" && path === "") {
      reply(response, 200, PAGE, "text/html; charset=utf-8", {
        "content-security-policy": CSP,
        "referrer-policy": "no-referrer",
      });
    } else if (method === "GET" && path === "/app.js") {
      reply(response, 200, SCRIPT, "text/javascript; charset=utf-8");
    } else if (method === "GET" && path === "/app.css") {
      reply(response, 200, STYLE, "text/css; charset=utf-8");
    } else if (method === "GET" && path === "/health") {
      json(response, 200, { ok: true });
    } else if (method === "GET" && path === "/config") {
      json(response, 200, { forward: forward ?? null, scheme: signing?.scheme ?? null });
    } else if (method === "GET" && path === "/events") {
      const asked = Number(url.searchParams.get("limit") ?? 100);
      const count = Number.isInteger(asked) && asked > 0 ? Math.min(asked, 1000) : 100;
      json(response, 200, { events: store.list(count).map(summary) });
    } else if (method === "DELETE" && path === "/events") {
      json(response, 200, { deleted: store.clear() });
    } else if (one && (method === "GET" || method === "POST")) {
      const id = one[1] as string;
      const event = isEventId(id) ? store.get(id) : undefined;
      if (!event) {
        json(response, 404, { error: "no such event" });
      } else if (method === "GET" && !one[2]) {
        json(response, 200, event);
      } else if (method === "POST" && one[2]) {
        await replayRoute(request, response, event);
      } else {
        json(response, 405, { error: "method not allowed" });
      }
    } else {
      json(response, 404, { error: "not found" });
    }
  }

  async function replayRoute(
    request: IncomingMessage,
    response: ServerResponse,
    event: CapturedEvent,
  ) {
    // A JSON content type cannot be sent by a plain form on another site.
    if (!/^application\/json\b/i.test(request.headers["content-type"] ?? "")) {
      json(response, 415, { error: "send application/json" });
      return;
    }
    const raw = await readBody(request, 16 * 1024);
    let input: { target?: unknown; sign?: unknown };
    try {
      input = JSON.parse(raw?.toString("utf8") || "{}") as typeof input;
    } catch {
      json(response, 400, { error: "invalid JSON" });
      return;
    }
    const wanted = input?.target ?? forward;
    if (typeof wanted !== "string") {
      json(response, 400, { error: 'give a "target" URL' });
      return;
    }
    let target: string;
    try {
      target = parseTarget(wanted);
    } catch (error) {
      json(response, 400, { error: (error as Error).message });
      return;
    }
    if (input.sign === true && !signing) {
      json(response, 400, { error: "the lab was started without a signing secret" });
      return;
    }
    const resign = signing && input.sign !== false ? { sign: signing } : {};
    json(response, 200, await send(target, prepare(event, resign), options));
  }

  const server = createServer((request, response) => {
    const url = new URL(request.url ?? "/", "http://lab.invalid");
    const inside = url.pathname === PREFIX || url.pathname.startsWith(`${PREFIX}/`);
    (inside ? api : capture)(request, response, url).catch((error: unknown) => {
      if (!response.headersSent) json(response, 500, { error: (error as Error).message });
      else response.destroy();
    });
  });

  return {
    server,
    store,
    listen(port = 4400, host = "127.0.0.1") {
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, host, () => {
          server.off("error", reject);
          resolve((server.address() as AddressInfo).port);
        });
      });
    },
    close() {
      return new Promise((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
        server.closeAllConnections();
      });
    },
  };
}
