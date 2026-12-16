<p align="center"><img src="docs/banner.svg" alt="owl-webhook-lab" width="100%"></p>

# owl-webhook-lab

[![CI](https://github.com/fsinama/owl-webhook-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/fsinama/owl-webhook-lab/actions/workflows/ci.yml)

Local server that captures webhooks, shows them, and sends them again with a valid signature. Stripe, GitHub, Slack, Standard Webhooks and plain HMAC, no runtime dependency.

## Problem

A webhook handler is the hardest part of a payment integration to work on. The request comes from outside, once, with a signature that expires after five minutes. To run the handler again you trigger a new payment, or you paste a body into curl and switch signature checking off, which is the one thing that must not reach production switched off.

`owl-webhook-lab` keeps every request it receives, byte for byte. You can read it, check its signature, and replay it as many times as the bug needs: the lab signs it again with your test secret and a fresh timestamp, so the handler runs with verification on.

## Quick start

```bash
npm install -g github:fsinama/owl-webhook-lab

export STRIPE_WEBHOOK_SECRET=...   # the signing secret of your test endpoint
owl-webhook-lab listen --scheme stripe --secret-env STRIPE_WEBHOOK_SECRET \
  --forward http://localhost:3000/webhooks/stripe
```

Point the provider, or the tunnel you already use, at `http://127.0.0.1:4400/` and open `http://localhost:4400/_lab` to read what arrives. Requires Node.js 22.18 or later.

The secret is read from the environment variable you name. It is never taken from the command line, printed, or written to disk.

## Example

```console
$ owl-webhook-lab listen --scheme stripe --secret-env STRIPE_WEBHOOK_SECRET
Capturing on http://127.0.0.1:4400/  (any path, any method)
Inspect at  http://localhost:4400/_lab
Storing in  /home/me/shop/.webhook-lab
12:02:02  0mxq2ympx0013h57  POST /stripe/webhook  98 B  stripe valid
12:02:02  0mxq2ymqu0020g01  POST /stripe/webhook  36 B  stripe INVALID
```

In another terminal, from the same directory:

```console
$ owl-webhook-lab list
ID                RECEIVED                  REQUEST               SIZE  SIGNATURE       FORWARD
0mxq2ymqu0020g01  2026-03-01T12:02:02.418Z  POST /stripe/webhook  36 B  stripe INVALID  -
0mxq2ympx0013h57  2026-03-01T12:02:02.385Z  POST /stripe/webhook  98 B  stripe valid    -

$ owl-webhook-lab replay 0mxq2ympx0013h57 --to http://localhost:3000/webhooks/stripe \
    --scheme stripe --secret-env STRIPE_WEBHOOK_SECRET
200 from http://localhost:3000/webhooks/stripe in 23 ms
```

Without a provider at all, send an event of your own:

```console
$ owl-webhook-lab send --to http://localhost:3000/webhooks/stripe --data invoice-paid.json \
    --scheme stripe --secret-env STRIPE_WEBHOOK_SECRET
200 from http://localhost:3000/webhooks/stripe in 18 ms
```

## Architecture and configuration

```
src/
  sign.ts     signature schemes: sign and verify, constant-time comparison
  store.ts    captured events, in memory or one JSON file each
  replay.ts   rebuilds a captured request, signs it again, sends it
  server.ts   capture on every path, inspection API and page under /_lab
  ui.ts       the inspection page, served by the lab itself
  cli.ts      commands and exit codes
```

### Commands

| Command | What it does |
| --- | --- |
| `listen` | Captures every request sent to any path except `/_lab`, and answers `200` with the id of the capture. |
| `list` | Lists captured requests, most recent first. `--json` for the full records. |
| `show <id>` | Prints one request. `latest` works as an id. `--body` prints the body alone, `--json` the record. |
| `replay <id> --to <url>` | Sends the request again. With `--scheme` and `--secret-env` it is signed afresh; without, or with `--no-sign`, the captured signature goes out unchanged. |
| `send --to <url>` | Sends a new request from `--data <file>` or standard input, signed if a scheme is given. `--method`, `--header "name: value"`. |
| `sign` | Prints the signature headers for a body, to paste into another tool. |
| `verify <id>` | Checks a captured signature against a secret. `--tolerance <seconds>` also checks its age. |
| `clear` | Deletes the captured requests. |

`list`, `show`, `replay`, `verify` and `clear` read the directory `listen` writes to (`.webhook-lab`, or `--dir`): they work whether the server is running or not. Add that directory to `.gitignore`.

Options of `listen`: `--port` (4400), `--host` (127.0.0.1), `--forward <url>`, `--status <code>` answered to the sender (200), `--max-body <bytes>` (1 MiB), `--keep <count>` requests kept (500), `--memory` to write nothing to disk.

Exit codes: `0` success, `1` the target refused or did not answer, or a signature is invalid, `2` usage error.

### Signature schemes

| `--scheme` | Headers | Signed content |
| --- | --- | --- |
| `stripe` | `Stripe-Signature: t=<time>,v1=<hex>` | `<time>.<body>` |
| `github` | `X-Hub-Signature-256: sha256=<hex>` | body |
| `slack` | `X-Slack-Request-Timestamp`, `X-Slack-Signature: v0=<hex>` | `v0:<time>:<body>` |
| `standard` | `webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64>` | `<id>.<time>.<body>`, base64 key with optional `whsec_` prefix |
| `hmac` | `--sign-header` (default `X-Signature`), `--sign-prefix`, `--sign-encoding hex\|base64` | body |

All use HMAC-SHA256. `standard` is the [Standard Webhooks](https://www.standardwebhooks.com/) specification; the `svix-` header names are accepted when verifying. While capturing, a signature whose timestamp is more than 300 seconds away is marked invalid, as the providers' own libraries would refuse it; the request is stored all the same. The tests check the GitHub, Slack and Standard Webhooks schemes against the examples published in their documentation.

### Forwarding

With `--forward`, each captured request is passed on unchanged, original signature included, and the status of the answer is recorded with the event. The sender always gets the lab's own answer, so a failing handler does not make the provider retry while you debug. Forwarding waits for the handler, 15 seconds at most.

### What is stored, and who can read it

- Bodies are stored exactly as received; a body that is not valid UTF-8 is kept in base64. Files are created readable by their owner only.
- The values of `Authorization`, `Cookie` and `Proxy-Authorization` are replaced by `[redacted]` before anything is stored, and are not sent on replay.
- The server listens on 127.0.0.1 unless told otherwise. The page and API under `/_lab` only answer requests addressed to `localhost`, `127.0.0.1` or `[::1]`: through a tunnel the capture paths work and `/_lab` answers 404. Requests that change something are refused when they come from a page of another site.
- The page loads no file from elsewhere and writes captured values as text, never as HTML.
- Captured webhooks can contain personal data. Use test mode, and `clear` when you are done.

### Library

```ts
import { createLab, sign, verify } from "owl-webhook-lab";

const lab = createLab({ signing: { scheme: "stripe", secret: process.env.STRIPE_WEBHOOK_SECRET ?? "" } });
const port = await lab.listen(0); // a free port, handy in integration tests

const body = JSON.stringify({ type: "invoice.paid" });
await fetch(`http://127.0.0.1:${port}/hook`, {
  method: "POST",
  body,
  headers: sign("stripe", body, { secret: process.env.STRIPE_WEBHOOK_SECRET ?? "" }),
});
console.log(lab.store.list()[0]?.verification); // { scheme: "stripe", ok: true }
await lab.close();

verify("github", body, { "x-hub-signature-256": "sha256=..." }, { secret: "..." });
```

### Development

```bash
npm install
npm test        # node --test, starts real servers on free local ports
npm run lint    # biome and tsc
npm run build
```

## License

MIT. See [LICENSE](LICENSE).
