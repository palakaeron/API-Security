import assert from "node:assert/strict";
import test from "node:test";

import { parseRoute, resolveRoute } from "../src/routes.js";

test("route parser identifies dashboard, API, discovery, scan, and finding pages", () => {
  assert.deepEqual(parseRoute("/"), { name: "dashboard" });
  assert.deepEqual(parseRoute("/apis/12"), { name: "api", apiId: 12 });
  assert.deepEqual(parseRoute("/apis/12/discovery"), {
    name: "discovery",
    apiId: 12,
  });
  assert.deepEqual(parseRoute("/apis/12/scans/new"), {
    name: "newScan",
    apiId: 12,
  });
  assert.deepEqual(parseRoute("/scans/25"), { name: "scan", scanId: 25 });
  assert.deepEqual(parseRoute("/findings/31"), { name: "finding", findingId: 31 });
});

test("protected routes resolve to sign-in while preserving the requested path", () => {
  assert.deepEqual(resolveRoute("/apis/12", false), {
    name: "login",
    returnTo: "/apis/12",
  });
  assert.deepEqual(resolveRoute("/apis/12", true), { name: "api", apiId: 12 });
  assert.deepEqual(resolveRoute("/login", true), { name: "dashboard" });
});
