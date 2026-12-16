import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parseArgs } from "node:util";
import { type Outgoing, parseTarget, prepare, type Resign, send } from "./replay.ts";
import { createLab } from "./server.ts";
import { isScheme, SCHEMES, sign, verify } from "./sign.ts";
import {
  bodyBytes,
  type CapturedEvent,
  type Delivery,
  type EventStore,
  FileStore,
  MemoryStore,
} from "./store.ts";

export const VERSION = "0.1.0";
export const DEFAULT_DIRECTORY = ".webhook-lab";

const HELP = `Usage: owl-webhook-lab <command> [options]

Commands:
  listen               Capture every request sent to http://127.0.0.1:4400/<any path>
  list                 List the captured requests, most recent first
  show <id>            Print one captured request (id, or "latest")
  replay <id> --to URL Send a captured request again
  send --to URL        Send a new signed request from a file
  sign                 Print the signature headers for a body
  verify <id>          Check the signature of a captured request
  clear                Delete the captured requests

Common options:
  -d, --dir <dir>          Where requests are stored (default: ${DEFAULT_DIRECTORY})
      --scheme <name>      ${SCHEMES.join(", ")}
      --secret-env <NAME>  Environment variable holding the signing secret
      --sign-header <name> hmac scheme: header name (default: x-signature)
      --sign-prefix <text> hmac scheme: text before the digest, for instance sha256=
      --sign-encoding <e>  hmac scheme: hex (default) or base64

listen:
  -p, --port <port>        Default 4400
  -H, --host <host>        Default 127.0.0.1
      --forward <url>      Pass every captured request on to this URL
      --status <code>      Status answered to the sender (default: 200)
      --max-body <bytes>   Largest accepted body (default: 1048576)
      --keep <count>       Requests kept before the oldest are dropped (default: 500)
      --memory             Keep requests in memory instead of on disk

list:    -n, --limit <count> (default 20), --json
show:    --json, --body (print the body only)
replay:  --to <url>, --no-sign (keep the captured signature)
send:    --to <url>, --data <file or -> (default: -), --method <verb>, --header "name: value"
sign:    --data <file or ->, --timestamp <unix seconds>
verify:  --tolerance <seconds> (default: 0, any age)

Exit codes: 0 success, 1 the request was refused, unanswered or badly signed, 2 usage error.
`;

export interface CliIO {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  cwd: string;
  env: Record<string, string | undefined>;
  /** Reads standard input to its end. */
  stdin: () => string;
  /** Stops `listen` when aborted. Default: on SIGINT or SIGTERM. */
  signal?: AbortSignal;
}

const defaultIO: CliIO = {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
  cwd: process.cwd(),
  env: process.env,
  stdin: () => readFileSync(0, "utf8"),
};

class UsageError extends Error {}

const OPTIONS = {
  dir: { type: "string", short: "d", default: DEFAULT_DIRECTORY },
  scheme: { type: "string" },
  "secret-env": { type: "string" },
  "sign-header": { type: "string" },
  "sign-prefix": { type: "string" },
  "sign-encoding": { type: "string" },
  port: { type: "string", short: "p", default: "4400" },
  host: { type: "string", short: "H", default: "127.0.0.1" },
  forward: { type: "string" },
  status: { type: "string", default: "200" },
  "max-body": { type: "string", default: "1048576" },
  keep: { type: "string", default: "500" },
  memory: { type: "boolean", default: false },
  limit: { type: "string", short: "n", default: "20" },
  json: { type: "boolean", default: false },
  body: { type: "boolean", default: false },
  to: { type: "string" },
  "no-sign": { type: "boolean", default: false },
  data: { type: "string", default: "-" },
  method: { type: "string", default: "POST" },
  header: { type: "string", multiple: true },
  timestamp: { type: "string" },
  tolerance: { type: "string", default: "0" },
  help: { type: "boolean", short: "h", default: false },
  version: { type: "boolean", short: "v", default: false },
} as const;

type Values = ReturnType<typeof parseArgs<{ options: typeof OPTIONS }>>["values"];

function integer(values: Values, name: keyof Values, minimum: number, maximum: number): number {
  const raw = String(values[name]);
  const value = Number(raw);
  if (!/^\d+$/.test(raw) || value < minimum || value > maximum) {
    throw new UsageError(`--${name} must be a whole number from ${minimum} to ${maximum}`);
  }
  return value;
}

/** Reads the scheme and its secret. The secret only ever comes from the environment. */
function signing(values: Values, io: CliIO, required: boolean): Resign | undefined {
  const scheme = values.scheme;
  if (scheme === undefined) {
    if (required) throw new UsageError(`--scheme is required: ${SCHEMES.join(", ")}`);
    if (values["secret-env"] !== undefined) throw new UsageError("--secret-env needs --scheme");
    return undefined;
  }
  if (!isScheme(scheme)) {
    throw new UsageError(`unknown scheme '${scheme}': use ${SCHEMES.join(", ")}`);
  }
  const variable = values["secret-env"];
  if (variable === undefined) {
    throw new UsageError("--secret-env is required: name the variable that holds the secret");
  }
  const secret = io.env[variable];
  if (secret === undefined || secret === "") {
    throw new UsageError(`environment variable ${variable} is not set`);
  }
  const encoding = values["sign-encoding"];
  if (encoding !== undefined && encoding !== "hex" && encoding !== "base64") {
    throw new UsageError("--sign-encoding must be hex or base64");
  }
  return {
    scheme,
    secret,
    ...(values["sign-header"] ? { header: values["sign-header"] } : {}),
    ...(values["sign-prefix"] ? { prefix: values["sign-prefix"] } : {}),
    ...(encoding ? { encoding } : {}),
  };
}

function target(values: Values): string {
  if (values.to === undefined) throw new UsageError("--to <url> is required");
  try {
    return parseTarget(values.to);
  } catch (error) {
    throw new UsageError((error as Error).message);
  }
}

function data(values: Values, io: CliIO): Buffer {
  const source = String(values.data);
  if (source === "-") return Buffer.from(io.stdin(), "utf8");
  const file = resolve(io.cwd, source);
  if (!existsSync(file)) throw new UsageError(`file '${source}' not found`);
  return readFileSync(file);
}

function find(store: EventStore, id: string | undefined): CapturedEvent {
  if (id === undefined) throw new UsageError('give the id of a request, or "latest"');
  const event = id === "latest" ? store.list(1)[0] : store.get(id);
  if (!event) {
    throw new UsageError(
      id === "latest" ? "no request captured yet" : `no request with id '${id}'`,
    );
  }
  return event;
}

const size = (bytes: number): string =>
  bytes < 1024 ? `${bytes} B` : `${(bytes / 1024).toFixed(1)} kB`;

const signature = (event: CapturedEvent): string => {
  const check = event.verification;
  if (!check) return "-";
  return check.ok ? `${check.scheme} valid` : `${check.scheme} INVALID`;
};

const outcome = (delivery: Delivery | undefined): string => {
  if (!delivery) return "-";
  return delivery.status === undefined ? `failed: ${delivery.error}` : String(delivery.status);
};

function table(rows: string[][]): string {
  const widths = (rows[0] as string[]).map((_, column) =>
    Math.max(...rows.map((row) => (row[column] as string).length)),
  );
  return rows
    .map((row) =>
      row
        .map((text, column) => text.padEnd(widths[column] as number))
        .join("  ")
        .trimEnd(),
    )
    .join("\n");
}

function printList(events: CapturedEvent[], io: CliIO): void {
  if (events.length === 0) {
    io.stdout("No request captured yet.\n");
    return;
  }
  const rows = [["ID", "RECEIVED", "REQUEST", "SIZE", "SIGNATURE", "FORWARD"]];
  for (const event of events) {
    rows.push([
      event.id,
      event.receivedAt,
      `${event.method} ${event.path}`,
      size(event.size),
      signature(event),
      outcome(event.forward),
    ]);
  }
  io.stdout(`${table(rows)}\n`);
}

function printEvent(event: CapturedEvent, io: CliIO): void {
  const lines = [
    `${event.method} ${event.path}${event.query ? `?${event.query}` : ""}`,
    `id         ${event.id}`,
    `received   ${event.receivedAt}`,
    `size       ${size(event.size)}`,
  ];
  if (event.verification) {
    const reason = event.verification.reason ? ` (${event.verification.reason})` : "";
    lines.push(`signature  ${signature(event)}${reason}`);
  }
  if (event.forward) {
    lines.push(
      `forward    ${outcome(event.forward)} from ${event.forward.target} in ${event.forward.durationMs} ms`,
    );
  }
  lines.push("", ...Object.entries(event.headers).map(([name, value]) => `${name}: ${value}`), "");
  lines.push(event.bodyEncoding === "base64" ? `(binary, base64) ${event.body}` : event.body);
  io.stdout(`${lines.join("\n")}\n`);
}

function printDelivery(delivery: Delivery, io: CliIO): number {
  if (delivery.status === undefined) {
    io.stderr(`No answer from ${delivery.target}: ${delivery.error}\n`);
    return 1;
  }
  io.stdout(`${delivery.status} from ${delivery.target} in ${delivery.durationMs} ms\n`);
  if (delivery.body) io.stdout(`${delivery.body}\n`);
  return delivery.status < 400 ? 0 : 1;
}

async function listen(values: Values, io: CliIO): Promise<number> {
  const keep = integer(values, "keep", 1, 100_000);
  const port = integer(values, "port", 0, 65_535);
  const host = String(values.host);
  const sign = signing(values, io, false);
  const directory = resolve(io.cwd, String(values.dir));
  let forward: { forward?: string } = {};
  if (values.forward !== undefined) {
    try {
      forward = { forward: parseTarget(values.forward) };
    } catch (error) {
      throw new UsageError(`--forward: ${(error as Error).message}`);
    }
  }
  const lab = createLab({
    store: values.memory ? new MemoryStore(keep) : new FileStore(directory, keep),
    status: integer(values, "status", 200, 599),
    maxBodyBytes: integer(values, "max-body", 0, 100 * 1024 * 1024),
    ...forward,
    ...(sign ? { signing: sign } : {}),
    onEvent: (event) => {
      const forward = event.forward ? `  forward ${outcome(event.forward)}` : "";
      const check = event.verification ? `  ${signature(event)}` : "";
      io.stdout(
        `${event.receivedAt.slice(11, 19)}  ${event.id}  ${event.method} ${event.path}  ${size(event.size)}${check}${forward}\n`,
      );
    },
  });
  let used: number;
  try {
    used = await lab.listen(port, host);
  } catch (error) {
    io.stderr(
      `Cannot listen on ${host}:${port}: ${(error as NodeJS.ErrnoException).code ?? (error as Error).message}\n`,
    );
    return 1;
  }
  const shown = host.includes(":") ? `[${host}]` : host;
  io.stdout(`Capturing on http://${shown}:${used}/  (any path, any method)\n`);
  io.stdout(`Inspect at  http://${shown === "127.0.0.1" ? "localhost" : shown}:${used}/_lab\n`);
  if (!values.memory) io.stdout(`Storing in  ${directory}\n`);
  if (host !== "127.0.0.1" && host !== "localhost" && host !== "::1") {
    io.stderr(`Listening on ${host}: other machines can send requests to this lab.\n`);
  }
  await new Promise<void>((done) => {
    if (io.signal) {
      if (io.signal.aborted) done();
      else io.signal.addEventListener("abort", () => done(), { once: true });
    } else {
      process.once("SIGINT", () => done());
      process.once("SIGTERM", () => done());
    }
  });
  await lab.close();
  return 0;
}

/** Runs the command line and resolves to the exit code. */
export async function run(argv: string[], io: CliIO = defaultIO): Promise<number> {
  let parsed: ReturnType<typeof parseArgs<{ options: typeof OPTIONS; allowPositionals: true }>>;
  try {
    parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true });
  } catch (error) {
    io.stderr(`${(error as Error).message}\n`);
    return 2;
  }
  const { values, positionals } = parsed;
  const [command, argument, ...rest] = positionals;
  if (values.version) {
    io.stdout(`${VERSION}\n`);
    return 0;
  }
  if (values.help || command === undefined) {
    io.stdout(HELP);
    return command === undefined && !values.help ? 2 : 0;
  }
  const store = (): EventStore => new FileStore(resolve(io.cwd, String(values.dir)));
  try {
    const takesId = command === "show" || command === "replay" || command === "verify";
    if (rest.length > 0 || (argument !== undefined && !takesId)) {
      throw new UsageError(`unexpected argument '${rest[0] ?? argument}'`);
    }
    switch (command) {
      case "listen":
        return await listen(values, io);
      case "list": {
        const events = store().list(integer(values, "limit", 1, 1000));
        if (values.json) io.stdout(`${JSON.stringify(events, null, 2)}\n`);
        else printList(events, io);
        return 0;
      }
      case "show": {
        const event = find(store(), argument);
        if (values.body) io.stdout(bodyBytes(event).toString("utf8"));
        else if (values.json) io.stdout(`${JSON.stringify(event, null, 2)}\n`);
        else printEvent(event, io);
        return 0;
      }
      case "replay": {
        const event = find(store(), argument);
        const url = target(values);
        const resign = values["no-sign"] ? undefined : signing(values, io, false);
        const delivery = await send(url, prepare(event, resign ? { sign: resign } : {}));
        return printDelivery(delivery, io);
      }
      case "send": {
        const url = target(values);
        const resign = signing(values, io, false);
        const body = data(values, io);
        const headers: Record<string, string> = { "content-type": "application/json" };
        for (const entry of values.header ?? []) {
          const colon = entry.indexOf(":");
          if (colon < 1) throw new UsageError(`--header '${entry}' must look like "name: value"`);
          headers[entry.slice(0, colon).trim().toLowerCase()] = entry.slice(colon + 1).trim();
        }
        if (resign) {
          const { scheme, ...options } = resign;
          Object.assign(headers, sign(scheme, body, options));
        }
        const outgoing: Outgoing = { method: String(values.method).toUpperCase(), headers, body };
        return printDelivery(await send(url, outgoing), io);
      }
      case "sign": {
        const { scheme, ...options } = signing(values, io, true) as Resign;
        const timestamp =
          values.timestamp === undefined
            ? {}
            : { timestamp: integer(values, "timestamp", 0, 1e11) };
        const headers = sign(scheme, data(values, io), { ...options, ...timestamp });
        io.stdout(
          `${Object.entries(headers)
            .map(([name, value]) => `${name}: ${value}`)
            .join("\n")}\n`,
        );
        return 0;
      }
      case "verify": {
        const event = find(store(), argument);
        const { scheme, ...options } = signing(values, io, true) as Resign;
        const result = verify(scheme, bodyBytes(event), event.headers, {
          ...options,
          tolerance: integer(values, "tolerance", 0, 1e9),
        });
        if (result.ok) io.stdout(`${scheme} signature valid\n`);
        else io.stderr(`${scheme} signature invalid: ${result.reason}\n`);
        return result.ok ? 0 : 1;
      }
      case "clear": {
        const count = store().clear();
        io.stdout(`${count} ${count === 1 ? "request" : "requests"} deleted\n`);
        return 0;
      }
      default:
        throw new UsageError(`unknown command '${command}'`);
    }
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    io.stderr(`${error.message}\n`);
    return 2;
  }
}
