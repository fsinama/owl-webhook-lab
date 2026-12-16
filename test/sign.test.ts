import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { test } from "node:test";
import { isScheme, SCHEMES, sign, signatureHeaders, verify } from "../src/sign.ts";
import { SECRET } from "./helpers.ts";

const BODY = '{"id":"evt_test_1","type":"invoice.paid"}';
const NOW = 1_800_000_000;

test("signs like Stripe: HMAC-SHA256 of timestamp, dot, body", () => {
  const expected = createHmac("sha256", SECRET).update(`${NOW}.${BODY}`).digest("hex");
  assert.deepEqual(sign("stripe", BODY, { secret: SECRET, timestamp: NOW }), {
    "stripe-signature": `t=${NOW},v1=${expected}`,
  });
});

test("matches the example of the GitHub documentation", () => {
  assert.deepEqual(sign("github", "Hello, World!", { secret: "It's a Secret to Everybody" }), {
    "x-hub-signature-256":
      "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17",
  });
});

test("matches the example of the Slack documentation", () => {
  const body =
    "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c";
  const documented = ["8f742231b10e8888", "abcd99yyyzzz85a5"].join("");
  assert.deepEqual(sign("slack", body, { secret: documented, timestamp: 1531420618 }), {
    "x-slack-request-timestamp": "1531420618",
    "x-slack-signature": "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503",
  });
});

test("matches the test vector of the Standard Webhooks specification", () => {
  const documented = ["whsec", "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"].join("_");
  const headers = sign("standard", '{"test": 2432232314}', {
    secret: documented,
    id: "msg_p5jXN8AQM9LWM0D4loKWxJek",
    timestamp: 1614265330,
  });
  assert.deepEqual(headers, {
    "webhook-id": "msg_p5jXN8AQM9LWM0D4loKWxJek",
    "webhook-timestamp": "1614265330",
    "webhook-signature": "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
  });
  assert.equal(
    verify("standard", '{"test": 2432232314}', headers, { secret: documented, now: 1614265330 }).ok,
    true,
  );
});

test("signs with a configurable header for the generic scheme", () => {
  const digest = createHmac("sha512", "k").update(BODY).digest("base64");
  assert.deepEqual(
    sign("hmac", BODY, {
      secret: "k",
      header: "X-Shop-Hmac",
      prefix: "sha512=",
      encoding: "base64",
      algorithm: "sha512",
    }),
    { "x-shop-hmac": `sha512=${digest}` },
  );
  assert.match(sign("hmac", BODY, { secret: "k" })["x-signature"] ?? "", /^[0-9a-f]{64}$/);
});

test("every scheme verifies what it signed, on text and on bytes", () => {
  for (const scheme of SCHEMES) {
    const secret =
      scheme === "standard" ? Buffer.from("a key of some length").toString("base64") : SECRET;
    const headers = sign(scheme, BODY, { secret, timestamp: NOW });
    assert.deepEqual(signatureHeaders(scheme).sort(), Object.keys(headers).sort(), scheme);
    assert.deepEqual(verify(scheme, BODY, headers, { secret, now: NOW }), { scheme, ok: true });
    assert.equal(verify(scheme, Buffer.from(BODY), headers, { secret, now: NOW }).ok, true);
  }
});

test("every scheme refuses a changed body, a wrong secret and a missing header", () => {
  for (const scheme of SCHEMES) {
    const secret =
      scheme === "standard" ? Buffer.from("a key of some length").toString("base64") : SECRET;
    const other = scheme === "standard" ? Buffer.from("another key").toString("base64") : "other";
    const headers = sign(scheme, BODY, { secret, timestamp: NOW });
    const options = { secret, now: NOW };
    assert.deepEqual(verify(scheme, `${BODY} `, headers, options), {
      scheme,
      ok: false,
      reason: "signature mismatch",
    });
    assert.equal(verify(scheme, BODY, headers, { secret: other, now: NOW }).ok, false);
    const missing = verify(scheme, BODY, {}, options);
    assert.equal(missing.ok, false);
    assert.match(missing.reason ?? "", /^missing header /);
  }
});

test("refuses a timestamp outside the tolerance, in the past or the future", () => {
  for (const scheme of ["stripe", "slack", "standard"] as const) {
    const secret =
      scheme === "standard" ? Buffer.from("a key of some length").toString("base64") : SECRET;
    const headers = sign(scheme, BODY, { secret, timestamp: NOW });
    assert.equal(verify(scheme, BODY, headers, { secret, now: NOW + 300 }).ok, true, scheme);
    assert.deepEqual(verify(scheme, BODY, headers, { secret, now: NOW + 301 }), {
      scheme,
      ok: false,
      reason: "timestamp outside the 300 s tolerance (301 s old)",
    });
    assert.equal(verify(scheme, BODY, headers, { secret, now: NOW - 301 }).ok, false, scheme);
    assert.equal(verify(scheme, BODY, headers, { secret, now: NOW + 301, tolerance: 0 }).ok, true);
    assert.equal(verify(scheme, BODY, headers, { secret, now: NOW + 30, tolerance: 10 }).ok, false);
  }
});

test("reads header names in any case and Stripe headers with several signatures", () => {
  const { "stripe-signature": value } = sign("stripe", BODY, { secret: SECRET, timestamp: NOW });
  const [t, v1] = (value as string).split(",");
  const rotated = `${t},v1=${"0".repeat(64)},${v1},v0=ignored`;
  assert.equal(
    verify("stripe", BODY, { "Stripe-Signature": rotated }, { secret: SECRET, now: NOW }).ok,
    true,
  );
  assert.equal(
    verify("stripe", BODY, { "stripe-signature": [value as string] }, { secret: SECRET, now: NOW })
      .ok,
    true,
  );
});

test("explains a malformed Stripe header", () => {
  const options = { secret: SECRET, now: NOW };
  assert.equal(
    verify("stripe", BODY, { "stripe-signature": "garbage" }, options).reason,
    "no v1 signature in stripe-signature",
  );
  assert.equal(
    verify("stripe", BODY, { "stripe-signature": "v1=abc" }, options).reason,
    "malformed timestamp",
  );
  assert.equal(
    verify("stripe", BODY, { "stripe-signature": "t=soon,v1=abc" }, options).reason,
    "malformed timestamp",
  );
});

test("accepts the svix- header names for the standard scheme", () => {
  const secret = Buffer.from("a key of some length").toString("base64");
  const headers = sign("standard", BODY, { secret, timestamp: NOW, id: "msg_1" });
  const svix = {
    "svix-id": headers["webhook-id"],
    "svix-timestamp": headers["webhook-timestamp"],
    "svix-signature": `v1,AAAA ${headers["webhook-signature"]}`,
  };
  assert.equal(verify("standard", BODY, svix, { secret, now: NOW }).ok, true);
  assert.equal(
    verify("standard", BODY, { ...svix, "svix-id": "msg_2" }, { secret, now: NOW }).reason,
    "signature mismatch",
  );
});

test("knows its schemes", () => {
  assert.equal(isScheme("stripe"), true);
  assert.equal(isScheme("paypal"), false);
});
