import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type IncomingHttpHeaders, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type CliIO, run } from "../src/cli.ts";
import { createLab, type Lab, type LabOptions } from "../src/server.ts";

/** Invented secret, assembled so that it never looks like a real one in the source. */
export const SECRET = ["whsec", "test", "0123456789abcdefghij"].join("_");

export async function startLab(options: LabOptions = {}): Promise<{ lab: Lab; url: string }> {
  const lab = createLab(options);
  const port = await lab.listen(0);
  return { lab, url: `http://127.0.0.1:${port}` };
}

export interface Received {
  method: string;
  url: string;
  headers: IncomingHttpHeaders;
  body: Buffer;
}

/** A stand-in for the application that receives webhooks. */
export async function startTarget(
  status = 200,
  answer = "ok",
): Promise<{ url: string; received: Received[]; server: Server; close: () => Promise<void> }> {
  const received: Received[] = [];
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      received.push({
        method: request.method ?? "",
        url: request.url ?? "",
        headers: request.headers,
        body: Buffer.concat(chunks),
      });
      response.writeHead(status, { "content-type": "text/plain" });
      response.end(answer);
    });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}/hooks`,
    received,
    server,
    close: () =>
      new Promise((done) => {
        server.close(() => done());
        server.closeAllConnections();
      }),
  };
}

export function temporary(): { directory: string; remove: () => void } {
  const directory = mkdtempSync(join(tmpdir(), "owl-webhook-lab-"));
  return { directory, remove: () => rmSync(directory, { recursive: true, force: true }) };
}

export async function cli(
  args: string[],
  options: Partial<CliIO> & { input?: string } = {},
): Promise<{ code: number; out: string; err: string }> {
  let out = "";
  let err = "";
  const code = await run(args, {
    stdout: (text) => {
      out += text;
    },
    stderr: (text) => {
      err += text;
    },
    cwd: options.cwd ?? process.cwd(),
    env: options.env ?? {},
    stdin: () => options.input ?? "",
    ...(options.signal ? { signal: options.signal } : {}),
  });
  return { code, out, err };
}
