import assert from "node:assert/strict";
import test from "node:test";

import { loadWorkspace } from "../src/workspace.js";

test("workspace combines owner-scoped projects, APIs, and recent scans", async () => {
  const responses = {
    "/projects?limit=100&offset=0": {
      items: [{ id: 1, name: "Lab" }],
      total: 1,
    },
    "/projects/1/apis?limit=100&offset=0": {
      items: [{ id: 2, name: "Users API" }],
      total: 1,
    },
    "/apis/2/scans?limit=100&offset=0": {
      items: [
        { id: 3, api_id: 2, status: "completed", created_at: "2026-11-28T10:00:00Z" },
        { id: 4, api_id: 2, status: "running", created_at: "2026-11-28T11:00:00Z" },
      ],
      total: 2,
    },
  };
  const workspace = await loadWorkspace({
    getJson: async (path) => {
      assert.ok(Object.hasOwn(responses, path), `unexpected request: ${path}`);
      return responses[path];
    },
  });

  assert.equal(workspace.projects.length, 1);
  assert.equal(workspace.apis[0].projectName, "Lab");
  assert.equal(workspace.scans[0].id, 4);
  assert.equal(workspace.scans[0].apiName, "Users API");
  assert.equal(workspace.totalScans, 2);
});

test("workspace rejects malformed API page responses", async () => {
  await assert.rejects(
    loadWorkspace({ getJson: async () => ({ items: "not-an-array", total: 1 }) }),
    /Unexpected response while loading \/projects/,
  );
});

test("workspace represents an account with no projects or scans as empty", async () => {
  const workspace = await loadWorkspace({
    getJson: async () => ({ items: [], total: 0 }),
  });

  assert.deepEqual(workspace.projects, []);
  assert.deepEqual(workspace.apis, []);
  assert.deepEqual(workspace.scans, []);
  assert.equal(workspace.totalScans, 0);
});
