import assert from "node:assert/strict";
import test from "node:test";

import { ApiError, createApiClient } from "../src/api.js";

test("API client sends the in-memory bearer token and JSON body", async () => {
  let request;
  const client = createApiClient({
    baseUrl: "http://api.test",
    getToken: () => "memory-token",
    fetchImpl: async (url, options) => {
      request = { url, options };
      return new Response(JSON.stringify({ id: 8 }), { status: 201 });
    },
  });

  assert.deepEqual(await client.postJson("/projects", { name: "Local" }), { id: 8 });
  assert.equal(request.url, "http://api.test/projects");
  assert.equal(request.options.headers.Authorization, "Bearer memory-token");
  assert.equal(request.options.headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(request.options.body), { name: "Local" });
});

test("API client preserves unauthorized status for session handling", async () => {
  const client = createApiClient({
    baseUrl: "http://api.test",
    getToken: () => null,
    fetchImpl: async () => new Response('{"detail":"not authenticated"}', { status: 401 }),
  });

  await assert.rejects(client.getJson("/projects"), (error) => {
    assert.ok(error instanceof ApiError);
    assert.equal(error.status, 401);
    assert.equal(error.message, "not authenticated");
    return true;
  });
});

test("API client surfaces validation errors without hiding their status", async () => {
  const client = createApiClient({
    baseUrl: "http://api.test",
    getToken: () => null,
    fetchImpl: async () => new Response('{"detail":"invalid scan inventory"}', { status: 422 }),
  });

  await assert.rejects(client.postJson("/apis/3/scans", {}), (error) => {
    assert.equal(error.status, 422);
    assert.equal(error.message, "invalid scan inventory");
    return true;
  });
});

test("API client downloads authenticated binary responses", async () => {
  let request;
  const client = createApiClient({
    baseUrl: "http://api.test",
    getToken: () => "memory-token",
    fetchImpl: async (url, options) => {
      request = { url, options };
      return new Response("report,csv\r\n", {
        status: 200,
        headers: { "Content-Type": "text/csv" },
      });
    },
  });

  const blob = await client.getBlob("/scans/4/report.csv");
  assert.equal(request.url, "http://api.test/scans/4/report.csv");
  assert.equal(request.options.headers.Authorization, "Bearer memory-token");
  assert.equal(await blob.text(), "report,csv\r\n");
});
