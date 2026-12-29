import { test } from "node:test";
import assert from "node:assert/strict";

import { createSafeFetch, scanMiddleware } from "../src/middleware.js";

const text = (payload: string | Uint8Array) =>
  typeof payload === "string" ? payload : new TextDecoder().decode(payload);

function client(action = "Allow") {
  const seen: string[] = [];
  return {
    seen,
    scanPayload: async (payload: string | Uint8Array) => {
      seen.push(text(payload));
      return { requestId: "r1", safetyScore: { threatLevel: "x", recommendedAction: action, primaryThreat: "x" } };
    },
  } as any;
}

async function run(c: any, req: any, options?: any): Promise<number | "next"> {
  let outcome: number | "next" = "next";
  const res = {
    setHeader() {},
    status(code: number) {
      outcome = code;
      return { json() {} };
    },
  };
  await scanMiddleware(c, options)({ method: "POST", path: "/x", headers: {}, ...req }, res, () => {});
  return outcome;
}

const sent = { "content-length": "7" };

test("a Buffer body is scanned as its bytes", async () => {
  const c = client("Block");
  assert.equal(await run(c, { body: Buffer.from("payload"), headers: sent }), 403);
  assert.deepEqual(c.seen, ["payload"]);
});

test("a body no parser read is reported, and refused when failing closed", async () => {
  for (const body of [undefined, {}]) {
    const errors: Error[] = [];
    const req = { body, headers: sent };
    assert.equal(await run(client(), req, { onError: (i: any) => errors.push(i.error) }), "next");
    assert.equal(errors.length, 1);
    assert.equal(await run(client(), req, { failOpen: false, onError: () => {} }), 503);
  }
});

test("requests without a body, and an empty parsed one, pass", async () => {
  const c = client();
  assert.equal(await run(c, { body: {} }, { failOpen: false }), "next");
  assert.equal(await run(c, { body: {}, _body: true, headers: sent }, { failOpen: false }), "next");
});

test("safe fetch scans what it sends for every body type", async () => {
  const form = new FormData();
  form.set("field", "payload");
  const url = "http://127.0.0.1:9/x";
  const cases: [string, any, any][] = [
    ["FormData", url, { method: "POST", body: form }],
    ["URLSearchParams", url, { method: "POST", body: new URLSearchParams({ a: "payload" }) }],
    ["Blob", url, { method: "POST", body: new Blob(["payload"]) }],
    ["typed array", url, { method: "POST", body: new TextEncoder().encode("payload") }],
    ["Request", new Request(url, { method: "POST", body: "payload" }), undefined],
  ];
  for (const [name, input, init] of cases) {
    const c = client("Block");
    await assert.rejects(createSafeFetch(c)(input, init), /outgoing request blocked/, name);
    assert.match(c.seen[0], /payload/, name);
  }
});

test("safe fetch sends the bytes it scanned", async () => {
  const c = client();
  const real = globalThis.fetch;
  let delivered = "";
  globalThis.fetch = (async (input: any) => {
    delivered = await input.text();
    return new Response("ok");
  }) as typeof fetch;
  try {
    const form = new FormData();
    form.set("field", "payload");
    await createSafeFetch(c)("http://127.0.0.1:9/x", { method: "POST", body: form });
  } finally {
    globalThis.fetch = real;
  }
  assert.equal(delivered, c.seen[0]);
});
