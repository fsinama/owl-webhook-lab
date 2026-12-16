import { randomBytes } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import type { Verification } from "./sign.ts";

/** What happened when a captured request was passed on to another server. */
export interface Delivery {
  target: string;
  /** HTTP status of the answer, absent when the request did not get one. */
  status?: number;
  durationMs: number;
  /** Start of the response body. */
  body?: string;
  error?: string;
}

export interface CapturedEvent {
  /** Sortable: a later event has a greater id. */
  id: string;
  receivedAt: string;
  method: string;
  path: string;
  /** Query string without the question mark. */
  query: string;
  /** Header names in lower case. Sensitive ones hold `[redacted]`. */
  headers: Record<string, string>;
  /** The exact bytes received, as text when they are valid UTF-8, in base64 otherwise. */
  body: string;
  bodyEncoding: "utf8" | "base64";
  size: number;
  verification?: Verification;
  forward?: Delivery;
}

export interface EventStore {
  add(event: CapturedEvent): void;
  get(id: string): CapturedEvent | undefined;
  /** Most recent first. */
  list(limit?: number): CapturedEvent[];
  /** Removes every event and returns how many there were. */
  clear(): number;
}

const ID = /^[0-9a-z]{16}$/;
let counter = 0;

/** Ids sort by time of creation, then by order of creation within a millisecond. */
export function createId(now: number = Date.now()): string {
  counter = (counter + 1) % 46656;
  return (
    now.toString(36).padStart(9, "0") +
    counter.toString(36).padStart(3, "0") +
    randomBytes(4).readUInt32BE().toString(36).padStart(7, "0").slice(-4)
  );
}

export const isEventId = (value: string): boolean => ID.test(value);

export function bodyBytes(event: Pick<CapturedEvent, "body" | "bodyEncoding">): Buffer {
  return Buffer.from(event.body, event.bodyEncoding);
}

export function encodeBody(raw: Buffer): Pick<CapturedEvent, "body" | "bodyEncoding" | "size"> {
  const text = raw.toString("utf8");
  return Buffer.from(text, "utf8").equals(raw)
    ? { body: text, bodyEncoding: "utf8", size: raw.length }
    : { body: raw.toString("base64"), bodyEncoding: "base64", size: raw.length };
}

/** Keeps events in memory, for tests and short sessions. */
export class MemoryStore implements EventStore {
  readonly #events = new Map<string, CapturedEvent>();
  readonly #keep: number;

  constructor(keep = 500) {
    this.#keep = keep;
  }

  add(event: CapturedEvent): void {
    this.#events.set(event.id, event);
    while (this.#events.size > this.#keep) {
      const oldest = [...this.#events.keys()].sort()[0] as string;
      this.#events.delete(oldest);
    }
  }

  get(id: string): CapturedEvent | undefined {
    return this.#events.get(id);
  }

  list(limit = 100): CapturedEvent[] {
    return [...this.#events.values()]
      .sort((a, b) => (a.id < b.id ? 1 : -1))
      .slice(0, Math.max(0, limit));
  }

  clear(): number {
    const count = this.#events.size;
    this.#events.clear();
    return count;
  }
}

/** One JSON file per event in a directory, so that the command line can read what the server wrote. */
export class FileStore implements EventStore {
  readonly directory: string;
  readonly #keep: number;

  constructor(directory: string, keep = 500) {
    this.directory = directory;
    this.#keep = keep;
  }

  #ids(): string[] {
    if (!existsSync(this.directory)) return [];
    return readdirSync(this.directory)
      .filter((name) => name.endsWith(".json") && isEventId(name.slice(0, -5)))
      .map((name) => name.slice(0, -5))
      .sort();
  }

  #file(id: string): string {
    return join(this.directory, `${id}.json`);
  }

  add(event: CapturedEvent): void {
    if (!isEventId(event.id)) throw new Error(`invalid event id '${event.id}'`);
    mkdirSync(this.directory, { recursive: true });
    // Written aside then renamed: a reader never sees half a file.
    const temporary = join(this.directory, `.${event.id}.tmp`);
    writeFileSync(temporary, `${JSON.stringify(event, null, 2)}\n`, { mode: 0o600 });
    renameSync(temporary, this.#file(event.id));
    const ids = this.#ids();
    for (const old of ids.slice(0, Math.max(0, ids.length - this.#keep))) {
      rmSync(this.#file(old), { force: true });
    }
  }

  get(id: string): CapturedEvent | undefined {
    // The id becomes a file name: anything but the generated shape is refused.
    if (!isEventId(id) || !existsSync(this.#file(id))) return undefined;
    return JSON.parse(readFileSync(this.#file(id), "utf8")) as CapturedEvent;
  }

  list(limit = 100): CapturedEvent[] {
    return this.#ids()
      .reverse()
      .slice(0, Math.max(0, limit))
      .flatMap((id) => this.get(id) ?? []);
  }

  clear(): number {
    const ids = this.#ids();
    for (const id of ids) rmSync(this.#file(id), { force: true });
    return ids.length;
  }
}
