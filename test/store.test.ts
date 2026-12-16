import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import {
  bodyBytes,
  type CapturedEvent,
  createId,
  type EventStore,
  encodeBody,
  FileStore,
  isEventId,
  MemoryStore,
} from "../src/store.ts";
import { temporary } from "./helpers.ts";

const event = (id: string, path = "/hook"): CapturedEvent => ({
  id,
  receivedAt: "2026-01-01T00:00:00.000Z",
  method: "POST",
  path,
  query: "",
  headers: { "content-type": "application/json" },
  ...encodeBody(Buffer.from('{"ok":true}')),
});

test("creates ids that sort in order of creation", () => {
  const ids = Array.from({ length: 200 }, () => createId());
  assert.deepEqual([...ids].sort(), ids);
  assert.equal(new Set(ids).size, 200);
  assert.ok(ids.every(isEventId));
  assert.ok(createId(1) < createId(2));
});

test("recognises only generated ids", () => {
  for (const bad of [
    "",
    "latest",
    "../../etc/passwd",
    "0000000000000000/..",
    "ABCDEFGHIJKLMNOP",
    "a".repeat(17),
  ]) {
    assert.equal(isEventId(bad), false, bad);
  }
});

test("keeps text as text and anything else as base64, byte for byte", () => {
  const text = encodeBody(Buffer.from("héllo \u{1f989}"));
  assert.deepEqual(text, { body: "héllo \u{1f989}", bodyEncoding: "utf8", size: 11 });
  const binary = Buffer.from([0xff, 0xfe, 0x00, 0x80]);
  const encoded = encodeBody(binary);
  assert.equal(encoded.bodyEncoding, "base64");
  assert.deepEqual(bodyBytes(encoded), binary);
  assert.deepEqual(encodeBody(Buffer.alloc(0)), { body: "", bodyEncoding: "utf8", size: 0 });
});

function behaves(name: string, create: (keep?: number) => { store: EventStore; done: () => void }) {
  test(`${name}: stores, lists most recent first and clears`, () => {
    const { store, done } = create();
    try {
      const [first, second, third] = [createId(1), createId(2), createId(3)] as [
        string,
        string,
        string,
      ];
      store.add(event(second, "/b"));
      store.add(event(first, "/a"));
      store.add(event(third, "/c"));
      assert.deepEqual(
        store.list().map((e) => e.path),
        ["/c", "/b", "/a"],
      );
      assert.deepEqual(
        store.list(1).map((e) => e.path),
        ["/c"],
      );
      assert.deepEqual(store.get(first), event(first, "/a"));
      assert.equal(store.get(createId(4)), undefined);
      assert.equal(store.clear(), 3);
      assert.deepEqual(store.list(), []);
    } finally {
      done();
    }
  });

  test(`${name}: drops the oldest events past its capacity`, () => {
    const { store, done } = create(2);
    try {
      const ids = [createId(1), createId(2), createId(3)] as [string, string, string];
      for (const id of ids) store.add(event(id));
      assert.deepEqual(
        store.list().map((e) => e.id),
        [ids[2], ids[1]],
      );
    } finally {
      done();
    }
  });
}

behaves("MemoryStore", (keep) => ({ store: new MemoryStore(keep), done: () => {} }));
behaves("FileStore", (keep) => {
  const { directory, remove } = temporary();
  return { store: new FileStore(join(directory, "nested", "store"), keep), done: remove };
});

test("FileStore writes one private JSON file per event and leaves no temporary file", () => {
  const { directory, remove } = temporary();
  try {
    const store = new FileStore(directory);
    const id = createId();
    store.add(event(id));
    assert.deepEqual(readdirSync(directory), [`${id}.json`]);
    assert.deepEqual(JSON.parse(readFileSync(join(directory, `${id}.json`), "utf8")), event(id));
    if (process.platform !== "win32") {
      assert.equal(statSync(join(directory, `${id}.json`)).mode & 0o777, 0o600);
    }
  } finally {
    remove();
  }
});

test("FileStore never reads or deletes a file it did not write", () => {
  const { directory, remove } = temporary();
  try {
    writeFileSync(join(directory, "notes.json"), "{}");
    writeFileSync(join(directory, "secret.txt"), "keep me");
    const store = new FileStore(join(directory, "store"));
    assert.equal(store.get("../notes"), undefined);
    assert.equal(store.get("../secret.txt"), undefined);
    assert.throws(() => store.add(event("../escape")), /invalid event id/);
    const beside = new FileStore(directory);
    assert.deepEqual(beside.list(), []);
    assert.equal(beside.clear(), 0);
    assert.deepEqual(readdirSync(directory).sort(), ["notes.json", "secret.txt"]);
  } finally {
    remove();
  }
});
