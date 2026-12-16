import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { sign, verify } from "../src/sign.ts";
import { type CapturedEvent, createId, encodeBody, FileStore } from "../src/store.ts";
import { cli, SECRET, startTarget, temporary } from "./helpers.ts";

const bin = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "bin.ts");
const BODY = '{"id":"evt_test_1","type":"invoice.paid"}';
const ENV = { STRIPE_WEBHOOK_SECRET: SECRET };
const SIGNED = ["--scheme", "stripe", "--secret-env", "STRIPE_WEBHOOK_SECRET"];

let directory: string;
let remove: () => void;
let first: CapturedEvent;
let second: CapturedEvent;

before(() => {
  ({ directory, remove } = temporary());
  const store = new FileStore(join(directory, ".webhook-lab"));
  first = {
    id: createId(Date.parse("2026-03-01T10:00:00Z")),
    receivedAt: "2026-03-01T10:00:00.000Z",
    method: "POST",
    path: "/stripe/webhook",
    query: "source=test",
    headers: {
      "content-type": "application/json",
      host: "127.0.0.1:4400",
      ...sign("stripe", BODY, { secret: SECRET, timestamp: 1_772_359_200 }),
    },
    ...encodeBody(Buffer.from(BODY)),
    verification: { scheme: "stripe", ok: true },
    forward: { target: "http://localhost:3000/hooks", status: 500, durationMs: 12, body: "boom" },
  };
  second = {
    id: createId(Date.parse("2026-03-01T10:05:00Z")),
    receivedAt: "2026-03-01T10:05:00.000Z",
    method: "PUT",
    path: "/upload",
    query: "",
    headers: {},
    ...encodeBody(Buffer.from([255, 0, 254])),
    verification: { scheme: "stripe", ok: false, reason: "missing header stripe-signature" },
  };
  store.add(first);
  store.add(second);
});
after(() => remove());

const here = (extra = {}) => ({ cwd: directory, env: ENV, ...extra });

test("list prints the captured requests, most recent first", async () => {
  const { code, out } = await cli(["list"], here());
  assert.equal(code, 0);
  assert.deepEqual(
    out
      .trimEnd()
      .split("\n")
      .map((line) => line.split(/ {2,}/)),
    [
      ["ID", "RECEIVED", "REQUEST", "SIZE", "SIGNATURE", "FORWARD"],
      [second.id, "2026-03-01T10:05:00.000Z", "PUT /upload", "3 B", "stripe INVALID", "-"],
      [first.id, "2026-03-01T10:00:00.000Z", "POST /stripe/webhook", "41 B", "stripe valid", "500"],
    ],
  );
  assert.equal((await cli(["list", "-n", "1"], here())).out.trimEnd().split("\n").length, 2);
  assert.deepEqual(JSON.parse((await cli(["list", "--json"], here())).out), [second, first]);
});

test("list says so when nothing was captured", async () => {
  const empty = temporary();
  try {
    assert.deepEqual(await cli(["list"], { cwd: empty.directory }), {
      code: 0,
      out: "No request captured yet.\n",
      err: "",
    });
    assert.equal(
      (await cli(["show", "latest"], { cwd: empty.directory })).err,
      "no request captured yet\n",
    );
  } finally {
    empty.remove();
  }
});

test("show prints a request with its headers and body", async () => {
  const { code, out } = await cli(["show", first.id], here());
  assert.equal(code, 0);
  assert.equal(
    out,
    [
      "POST /stripe/webhook?source=test",
      `id         ${first.id}`,
      "received   2026-03-01T10:00:00.000Z",
      "size       41 B",
      "signature  stripe valid",
      "forward    500 from http://localhost:3000/hooks in 12 ms",
      "",
      "content-type: application/json",
      "host: 127.0.0.1:4400",
      `stripe-signature: ${first.headers["stripe-signature"]}`,
      "",
      BODY,
      "",
    ].join("\n"),
  );
  const latest = await cli(["show", "latest"], here());
  assert.match(latest.out, /^PUT \/upload\n/);
  assert.match(latest.out, /signature {2}stripe INVALID \(missing header stripe-signature\)/);
  assert.match(latest.out, /\(binary, base64\) \/wD\+\n$/);
  assert.equal((await cli(["show", first.id, "--body"], here())).out, BODY);
  assert.deepEqual(JSON.parse((await cli(["show", first.id, "--json"], here())).out), first);
});

test("show refuses ids it did not generate", async () => {
  for (const id of ["../../package", "0000000000000000"]) {
    assert.deepEqual(await cli(["show", id], here()), {
      code: 2,
      out: "",
      err: `no request with id '${id}'\n`,
    });
  }
  assert.equal((await cli(["show"], here())).code, 2);
});

test("replay sends the request again, signed afresh", async () => {
  const target = await startTarget(200, "processed");
  try {
    const { code, out, err } = await cli(
      ["replay", first.id, "--to", target.url, ...SIGNED],
      here(),
    );
    assert.equal(err, "");
    assert.equal(code, 0);
    assert.match(out, new RegExp(`^200 from ${target.url} in \\d+ ms\nprocessed\n$`));
    const [received] = target.received;
    assert.equal(received?.body.toString(), BODY);
    assert.notEqual(received?.headers["stripe-signature"], first.headers["stripe-signature"]);
    assert.equal(verify("stripe", BODY, received?.headers ?? {}, { secret: SECRET }).ok, true);
    assert.equal(received?.headers["x-webhook-lab-replay"], first.id);
    assert.notEqual(received?.headers.host, "127.0.0.1:4400");

    // Without a scheme, or with --no-sign, the captured signature goes out as it is.
    await cli(["replay", first.id, "--to", target.url], here());
    await cli(["replay", first.id, "--to", target.url, ...SIGNED, "--no-sign"], here());
    for (const index of [1, 2]) {
      assert.equal(
        target.received[index]?.headers["stripe-signature"],
        first.headers["stripe-signature"],
      );
    }
  } finally {
    await target.close();
  }
});

test("replay exits 1 when the target refuses or does not answer", async () => {
  const target = await startTarget(422, "unknown event");
  const refused = await cli(["replay", "latest", "--to", target.url], here());
  assert.equal(refused.code, 1);
  assert.match(refused.out, /^422 from /);
  assert.equal(target.received[0]?.method, "PUT");
  assert.deepEqual([...(target.received[0]?.body ?? [])], [255, 0, 254]);
  await target.close();
  const down = await cli(["replay", "latest", "--to", target.url], here());
  assert.deepEqual(down, { code: 1, out: "", err: `No answer from ${target.url}: ECONNREFUSED\n` });
});

test("send posts a signed body read from a file or from standard input", async () => {
  const target = await startTarget();
  try {
    writeFileSync(join(directory, "event.json"), BODY);
    const fromFile = await cli(
      ["send", "--to", target.url, "--data", "event.json", ...SIGNED, "--header", "X-Env: local"],
      here(),
    );
    assert.equal(fromFile.code, 0);
    const [received] = target.received;
    assert.equal(received?.method, "POST");
    assert.equal(received?.body.toString(), BODY);
    assert.equal(received?.headers["content-type"], "application/json");
    assert.equal(received?.headers["x-env"], "local");
    assert.equal(verify("stripe", BODY, received?.headers ?? {}, { secret: SECRET }).ok, true);

    const piped = await cli(
      [
        "send",
        "--to",
        target.url,
        "--scheme",
        "github",
        "--secret-env",
        "STRIPE_WEBHOOK_SECRET",
        "--method",
        "put",
      ],
      here({ input: "a=1" }),
    );
    assert.equal(piped.code, 0);
    assert.equal(target.received[1]?.method, "PUT");
    assert.equal(
      target.received[1]?.headers["x-hub-signature-256"],
      sign("github", "a=1", { secret: SECRET })["x-hub-signature-256"],
    );
  } finally {
    await target.close();
  }
});

test("sign prints the headers of a scheme", async () => {
  const stripe = await cli(["sign", ...SIGNED, "--timestamp", "1800000000"], here({ input: BODY }));
  assert.deepEqual(stripe, {
    code: 0,
    err: "",
    out: `stripe-signature: ${sign("stripe", BODY, { secret: SECRET, timestamp: 1_800_000_000 })["stripe-signature"]}\n`,
  });
  const custom = await cli(
    [
      "sign",
      "--scheme",
      "hmac",
      "--secret-env",
      "STRIPE_WEBHOOK_SECRET",
      "--sign-header",
      "X-Shop-Hmac",
      "--sign-prefix",
      "sha256=",
      "--sign-encoding",
      "base64",
    ],
    here({ input: BODY }),
  );
  assert.match(custom.out, /^x-shop-hmac: sha256=[A-Za-z0-9+/]{43}=\n$/);
});

test("verify checks a captured signature against a secret", async () => {
  assert.deepEqual(await cli(["verify", first.id, ...SIGNED], here()), {
    code: 0,
    out: "stripe signature valid\n",
    err: "",
  });
  const old = await cli(["verify", first.id, ...SIGNED, "--tolerance", "300"], here());
  assert.equal(old.code, 1);
  assert.match(old.err, /^stripe signature invalid: timestamp outside the 300 s tolerance/);
  const wrong = await cli(
    ["verify", first.id, ...SIGNED],
    here({ env: { STRIPE_WEBHOOK_SECRET: "other" } }),
  );
  assert.equal(wrong.err, "stripe signature invalid: signature mismatch\n");
});

test("takes the secret from the environment only and never prints it", async () => {
  const missing = await cli(["sign", ...SIGNED], { cwd: directory, env: {}, input: BODY });
  assert.deepEqual(missing, {
    code: 2,
    out: "",
    err: "environment variable STRIPE_WEBHOOK_SECRET is not set\n",
  });
  assert.equal(
    (await cli(["sign", "--scheme", "stripe"], here())).err,
    "--secret-env is required: name the variable that holds the secret\n",
  );
  assert.equal((await cli(["sign", "--secret", SECRET], here())).code, 2);
  const outputs = await Promise.all([
    cli(["sign", ...SIGNED], here({ input: BODY })),
    cli(["verify", first.id, ...SIGNED], here()),
    cli(["show", first.id, "--json"], here()),
  ]);
  for (const { out, err } of outputs) assert.equal(`${out}${err}`.includes(SECRET), false);
});

test("explains usage errors and exits 2", async () => {
  const cases: [string[], RegExp][] = [
    [[], /^$/],
    [["frobnicate"], /unknown command 'frobnicate'/],
    [["list", "extra"], /unexpected argument 'extra'/],
    [["list", "-n", "0"], /--limit must be a whole number from 1 to 1000/],
    [["replay", "latest"], /--to <url> is required/],
    [["replay", "latest", "--to", "localhost:3000"], /must be an http or https URL/],
    [
      ["send", "--to", "http://127.0.0.1:1/", "--data", "absent.json"],
      /file 'absent.json' not found/,
    ],
    [["send", "--to", "http://127.0.0.1:1/", "--header", "broken"], /must look like "name: value"/],
    [["sign", "--scheme", "paypal", "--secret-env", "X"], /unknown scheme 'paypal'/],
    [["sign"], /--scheme is required/],
    [
      ["replay", "latest", "--to", "http://127.0.0.1:1/", "--secret-env", "X"],
      /--secret-env needs --scheme/,
    ],
    [["listen", "--port", "70000"], /--port must be a whole number from 0 to 65535/],
    [["listen", "--forward", "ftp://example.test"], /--forward: .*must be an http or https URL/],
    [["--nope"], /Unknown option/],
  ];
  for (const [args, message] of cases) {
    const result = await cli(args, here());
    assert.equal(result.code, 2, args.join(" "));
    assert.match(result.err, message, args.join(" "));
  }
});

test("prints its version and its help", async () => {
  assert.deepEqual(await cli(["--version"]), { code: 0, out: "0.1.0\n", err: "" });
  const help = await cli(["--help"]);
  assert.equal(help.code, 0);
  assert.match(help.out, /^Usage: owl-webhook-lab <command>/);
});

test("clear deletes the stored requests", async () => {
  const scratch = temporary();
  try {
    const store = new FileStore(join(scratch.directory, "events"));
    store.add({ ...first, id: createId() });
    const options = { cwd: scratch.directory };
    assert.equal((await cli(["clear", "-d", "events"], options)).out, "1 request deleted\n");
    assert.equal((await cli(["clear", "-d", "events"], options)).out, "0 requests deleted\n");
  } finally {
    scratch.remove();
  }
});

test("listen captures to disk, forwards, and stops on its signal", async () => {
  const target = await startTarget(204, "");
  const scratch = temporary();
  const stop = new AbortController();
  let out = "";
  try {
    const { run } = await import("../src/cli.ts");
    const done = run(
      ["listen", "--port", "0", "--forward", target.url, ...SIGNED, "--status", "202"],
      {
        stdout: (text) => {
          out += text;
        },
        stderr: () => {},
        cwd: scratch.directory,
        env: ENV,
        stdin: () => "",
        signal: stop.signal,
      },
    );
    while (!out.includes("Storing in")) await new Promise((tick) => setTimeout(tick, 5));
    const port = /Capturing on http:\/\/127\.0\.0\.1:(\d+)\//.exec(out)?.[1];
    assert.match(out, new RegExp(`Inspect at {2}http://localhost:${port}/_lab\n`));

    const response = await fetch(`http://127.0.0.1:${port}/stripe`, {
      method: "POST",
      body: BODY,
      headers: sign("stripe", BODY, { secret: SECRET }),
    });
    assert.equal(response.status, 202);
    const { id } = (await response.json()) as { id: string };
    assert.match(
      out,
      new RegExp(
        `\\d\\d:\\d\\d:\\d\\d {2}${id} {2}POST /stripe {2}41 B {2}stripe valid {2}forward 204\n$`,
      ),
    );

    stop.abort();
    assert.equal(await done, 0);
    const listed = await cli(["list"], { cwd: scratch.directory });
    assert.match(listed.out, new RegExp(`${id} .* POST /stripe +41 B +stripe valid +204`));
    assert.equal(target.received.length, 1);
    await assert.rejects(fetch(`http://127.0.0.1:${port}/`));
  } finally {
    stop.abort();
    await target.close();
    scratch.remove();
  }
});

test("runs as a program and stops on SIGTERM", async () => {
  const scratch = temporary();
  try {
    const child = spawn(process.execPath, [bin, "listen", "--port", "0", "--memory"], {
      cwd: scratch.directory,
      stdio: ["ignore", "pipe", "inherit"],
    });
    let out = "";
    child.stdout.setEncoding("utf8").on("data", (text: string) => {
      out += text;
    });
    while (!out.includes("Inspect at")) await new Promise((tick) => setTimeout(tick, 10));
    const port = /127\.0\.0\.1:(\d+)/.exec(out)?.[1];
    assert.equal((await fetch(`http://127.0.0.1:${port}/_lab/health`)).status, 200);
    const code = new Promise((exit) => child.once("exit", exit));
    child.kill("SIGTERM");
    assert.equal(await code, 0);
  } finally {
    scratch.remove();
  }
});
