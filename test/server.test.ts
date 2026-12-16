import assert from "node:assert/strict";
import { request as httpRequest } from "node:http";
import { after, before, test } from "node:test";
import { createLab, type Lab } from "../src/server.ts";
import { sign, verify } from "../src/sign.ts";
import type { CapturedEvent, Delivery } from "../src/store.ts";
import { PAGE, SCRIPT } from "../src/ui.ts";
import { SECRET, startLab, startTarget } from "./helpers.ts";

const BODY = '{"id":"evt_test_1","type":"invoice.paid","data":{"amount":4200}}';
const JSON_HEADERS: Record<string, string> = { "content-type": "application/json" };

let lab: Lab;
let url: string;
const seen: CapturedEvent[] = [];

before(async () => {
  ({ lab, url } = await startLab({
    signing: { scheme: "stripe", secret: SECRET },
    onEvent: (event) => seen.push(event),
  }));
});
after(() => lab.close());

const post = (path: string, body: string | Uint8Array, headers: Record<string, string> = {}) =>
  fetch(`${url}${path}`, { method: "POST", body, headers });
const stored = async (id: string): Promise<CapturedEvent> =>
  (await (await fetch(`${url}/_lab/events/${id}`)).json()) as CapturedEvent;

/** fetch cannot set Host: this sends a raw request with the given headers. */
function raw(path: string, headers: Record<string, string>, method = "GET"): Promise<number> {
  return new Promise((resolve, reject) => {
    const target = new URL(url);
    const request = httpRequest(
      { host: target.hostname, port: target.port, path, method, headers },
      (response) => {
        response.resume();
        resolve(response.statusCode ?? 0);
      },
    );
    request.on("error", reject);
    request.end();
  });
}

test("captures a request exactly as it was sent", async () => {
  const headers = { ...JSON_HEADERS, ...sign("stripe", BODY, { secret: SECRET }) };
  const response = await post("/stripe/webhook?source=test&n=1", BODY, headers);
  assert.equal(response.status, 200);
  const answer = (await response.json()) as { received: boolean; id: string };
  assert.equal(answer.received, true);

  const event = await stored(answer.id);
  assert.equal(event.method, "POST");
  assert.equal(event.path, "/stripe/webhook");
  assert.equal(event.query, "source=test&n=1");
  assert.equal(event.body, BODY);
  assert.equal(event.bodyEncoding, "utf8");
  assert.equal(event.size, Buffer.byteLength(BODY));
  assert.equal(event.headers["stripe-signature"], headers["stripe-signature"]);
  assert.deepEqual(event.verification, { scheme: "stripe", ok: true });
  assert.ok(Math.abs(Date.parse(event.receivedAt) - Date.now()) < 5000);
  assert.deepEqual(seen.at(-1), event);
});

test("records why a signature is refused, and still captures the request", async () => {
  const forged = await post("/stripe", BODY, {
    "stripe-signature": `t=${Math.floor(Date.now() / 1000)},v1=${"0".repeat(64)}`,
  });
  const unsigned = await post("/stripe", BODY);
  assert.equal(forged.status, 200);
  const first = await stored(((await forged.json()) as { id: string }).id);
  const second = await stored(((await unsigned.json()) as { id: string }).id);
  assert.deepEqual(first.verification, {
    scheme: "stripe",
    ok: false,
    reason: "signature mismatch",
  });
  assert.equal(second.verification?.reason, "missing header stripe-signature");
});

test("captures any method and keeps binary bodies intact", async () => {
  const bytes = new Uint8Array([0, 255, 254, 128, 10]);
  const put = await fetch(`${url}/upload`, { method: "PUT", body: bytes });
  const event = await stored(((await put.json()) as { id: string }).id);
  assert.equal(event.method, "PUT");
  assert.equal(event.bodyEncoding, "base64");
  assert.deepEqual(new Uint8Array(Buffer.from(event.body, "base64")), bytes);

  const get = await fetch(`${url}/ping`);
  const ping = await stored(((await get.json()) as { id: string }).id);
  assert.equal(ping.method, "GET");
  assert.equal(ping.size, 0);
});

test("never stores credentials sent along with a request", async () => {
  const response = await post("/hook", "{}", {
    authorization: "Bearer not-a-real-token",
    cookie: "session=abc",
    "x-custom": "kept",
  });
  const event = await stored(((await response.json()) as { id: string }).id);
  assert.equal(event.headers.authorization, "[redacted]");
  assert.equal(event.headers.cookie, "[redacted]");
  assert.equal(event.headers["x-custom"], "kept");
  assert.equal(JSON.stringify(lab.store.list()).includes("not-a-real-token"), false);
});

test("lists events most recent first, without their bodies", async () => {
  await post("/list/a", "{}");
  await post("/list/b", "{}", JSON_HEADERS);
  const { events } = (await (await fetch(`${url}/_lab/events?limit=2`)).json()) as {
    events: Record<string, unknown>[];
  };
  assert.deepEqual(
    events.map((event) => event.path),
    ["/list/b", "/list/a"],
  );
  assert.equal(events[0]?.contentType, "application/json");
  assert.equal("body" in (events[0] ?? {}), false);
  assert.equal("headers" in (events[0] ?? {}), false);
});

test("replays an event with a fresh signature the receiver accepts", async () => {
  const target = await startTarget(200, "processed");
  try {
    // Signed ten minutes ago: a receiver would refuse the original as too old.
    const old = Math.floor(Date.now() / 1000) - 600;
    const captured = await post("/stripe", BODY, {
      ...JSON_HEADERS,
      ...sign("stripe", BODY, { secret: SECRET, timestamp: old }),
      "x-request-id": "req_1",
    });
    const { id } = (await captured.json()) as { id: string };
    assert.match((await stored(id)).verification?.reason ?? "", /outside the 300 s tolerance/);

    const response = await fetch(`${url}/_lab/events/${id}/replay`, {
      method: "POST",
      headers: JSON_HEADERS,
      body: JSON.stringify({ target: target.url }),
    });
    assert.equal(response.status, 200);
    const delivery = (await response.json()) as Delivery;
    assert.equal(delivery.status, 200);
    assert.equal(delivery.body, "processed");
    assert.equal(delivery.target, target.url);

    const [received] = target.received;
    assert.ok(received);
    assert.equal(received.method, "POST");
    assert.equal(received.url, "/hooks");
    assert.equal(received.body.toString(), BODY);
    assert.equal(received.headers["content-type"], "application/json");
    assert.equal(received.headers["x-request-id"], "req_1");
    assert.equal(received.headers["x-webhook-lab-replay"], id);
    assert.deepEqual(verify("stripe", received.body, received.headers, { secret: SECRET }), {
      scheme: "stripe",
      ok: true,
    });

    await fetch(`${url}/_lab/events/${id}/replay`, {
      method: "POST",
      headers: JSON_HEADERS,
      body: JSON.stringify({ target: target.url, sign: false }),
    });
    assert.match(String(target.received[1]?.headers["stripe-signature"]), new RegExp(`^t=${old},`));
  } finally {
    await target.close();
  }
});

test("reports a replay target that does not answer or refuses", async () => {
  const target = await startTarget(500, "boom");
  const { id } = (await (await post("/x", "{}")).json()) as { id: string };
  const replay = async (to: unknown): Promise<[number, Delivery & { error?: string }]> => {
    const response = await fetch(`${url}/_lab/events/${id}/replay`, {
      method: "POST",
      headers: JSON_HEADERS,
      body: JSON.stringify({ target: to }),
    });
    return [response.status, (await response.json()) as Delivery];
  };
  const [, refused] = await replay(target.url);
  assert.equal(refused.status, 500);
  assert.equal(refused.body, "boom");
  await target.close();
  const [status, down] = await replay(target.url);
  assert.equal(status, 200);
  assert.equal(down.status, undefined);
  assert.equal(down.error, "ECONNREFUSED");

  assert.deepEqual(await replay("file:///etc/passwd"), [
    400,
    { error: "'file:///etc/passwd' must be an http or https URL" },
  ]);
  assert.deepEqual(await replay("not a url"), [400, { error: "'not a url' is not a URL" }]);
  assert.deepEqual(await replay(undefined), [400, { error: 'give a "target" URL' }]);
});

test("answers 404 for unknown or malformed event ids", async () => {
  for (const id of ["0000000000000000", "..%2F..%2Fpackage", "latest"]) {
    assert.equal((await fetch(`${url}/_lab/events/${id}`)).status, 404, id);
  }
  assert.equal((await fetch(`${url}/_lab/nothing`)).status, 404);
});

test("keeps the inspection API away from other sites and other hosts", async () => {
  const { id } = (await (await post("/guard", "{}")).json()) as { id: string };
  const host = new URL(url).host;
  // A page of another site cannot post JSON without a preflight, which is never granted.
  const form = await fetch(`${url}/_lab/events/${id}/replay`, {
    method: "POST",
    headers: { "content-type": "text/plain" },
    body: JSON.stringify({ target: "http://127.0.0.1:1/" }),
  });
  assert.equal(form.status, 415);
  assert.equal(await raw("/_lab/events", { host, origin: "https://evil.example" }, "DELETE"), 403);
  assert.equal(await raw("/_lab/events", { host, origin: `http://${host}` }, "DELETE"), 200);
  // Through a tunnel or a rebound DNS name the Host header is not this machine's.
  assert.equal(await raw("/_lab/events", { host: "lab.example.com" }), 404);
  assert.equal(await raw("/_lab", { host: "attacker.example:4400" }), 404);
  assert.equal(await raw("/_lab/health", { host: `localhost:${new URL(url).port}` }), 200);
  // Capture stays open to any host: that is how a tunnel delivers webhooks.
  assert.equal(await raw("/hook", { host: "lab.example.com" }, "POST"), 200);
  const cors = await fetch(`${url}/_lab/events`, { headers: { origin: "https://evil.example" } });
  assert.equal(cors.headers.get("access-control-allow-origin"), null);
});

test("serves a page that loads nothing from elsewhere and never injects HTML", async () => {
  const page = await fetch(`${url}/_lab`);
  assert.equal(page.status, 200);
  assert.match(page.headers.get("content-type") ?? "", /^text\/html/);
  const csp = page.headers.get("content-security-policy") ?? "";
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self'/);
  assert.doesNotMatch(csp, /unsafe/);
  assert.equal(page.headers.get("x-content-type-options"), "nosniff");
  assert.equal(await page.text(), PAGE);
  assert.doesNotMatch(PAGE, /https?:\/\/(?!localhost)/);
  assert.doesNotMatch(PAGE, /style=|onclick=|<script>(?!<)/);
  assert.doesNotMatch(SCRIPT, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(/);
  const script = await fetch(`${url}/_lab/app.js`);
  assert.match(script.headers.get("content-type") ?? "", /^text\/javascript/);
  assert.equal((await fetch(`${url}/_lab/app.css`)).status, 200);
  assert.deepEqual(await (await fetch(`${url}/_lab/config`)).json(), {
    forward: null,
    scheme: "stripe",
  });
});

test("clears every event", async () => {
  await post("/before-clear", "{}");
  const response = await fetch(`${url}/_lab/events`, { method: "DELETE" });
  const { deleted } = (await response.json()) as { deleted: number };
  assert.ok(deleted > 0);
  assert.deepEqual(await (await fetch(`${url}/_lab/events`)).json(), { events: [] });
});

test("refuses a body over the limit without storing it", async () => {
  const small = await startLab({ maxBodyBytes: 64, status: 202 });
  try {
    const ok = await fetch(`${small.url}/hook`, { method: "POST", body: "x".repeat(64) });
    assert.equal(ok.status, 202);
    const big = await fetch(`${small.url}/hook`, { method: "POST", body: "x".repeat(65) });
    assert.equal(big.status, 413);
    assert.equal(small.lab.store.list().length, 1);
  } finally {
    await small.lab.close();
  }
});

test("forwards each captured request unchanged and records the answer", async () => {
  const target = await startTarget(201, "created");
  const forwarding = await startLab({ forward: target.url });
  try {
    const signed = sign("stripe", BODY, { secret: SECRET });
    const response = await fetch(`${forwarding.url}/any/path`, {
      method: "POST",
      body: BODY,
      headers: { ...JSON_HEADERS, ...signed, authorization: "Bearer not-a-real-token" },
    });
    assert.equal(response.status, 200, "the sender gets the lab's answer, not the target's");
    const { id } = (await response.json()) as { id: string };
    const event = forwarding.lab.store.get(id);
    assert.equal(event?.forward?.status, 201);
    assert.equal(event?.forward?.body, "created");
    assert.equal(event?.verification, undefined);

    const [received] = target.received;
    assert.equal(received?.body.toString(), BODY);
    assert.equal(received?.headers["stripe-signature"], signed["stripe-signature"]);
    assert.equal(received?.headers["x-webhook-lab-event"], id);
    assert.equal(received?.headers["x-webhook-lab-replay"], undefined);
    assert.equal(received?.headers.authorization, undefined, "redacted values are not passed on");

    // Without a signing secret, signing a replay cannot be asked for.
    const replay = await fetch(`${forwarding.url}/_lab/events/${id}/replay`, {
      method: "POST",
      headers: JSON_HEADERS,
      body: JSON.stringify({ sign: true }),
    });
    assert.equal(replay.status, 400);
    const again = await fetch(`${forwarding.url}/_lab/events/${id}/replay`, {
      method: "POST",
      headers: JSON_HEADERS,
      body: "{}",
    });
    assert.equal(
      ((await again.json()) as Delivery).status,
      201,
      "replays to the forward URL by default",
    );

    await target.close();
    const down = await fetch(`${forwarding.url}/later`, { method: "POST", body: "{}" });
    assert.equal(down.status, 200);
    const failed = forwarding.lab.store.get(((await down.json()) as { id: string }).id);
    assert.equal(failed?.forward?.error, "ECONNREFUSED");
  } finally {
    await forwarding.lab.close();
  }
});

test("refuses to start with a forward URL that is not http", () => {
  assert.throws(
    () => createLab({ forward: "ftp://example.test/" }),
    /must be an http or https URL/,
  );
});
