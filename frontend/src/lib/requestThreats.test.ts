// PROJ-10 (#147): what happens to detection requests when threats go, and which threats a new
// request starts with. Run with `npm test` (Node's test runner; Node runs TypeScript as is).
import assert from "node:assert/strict";
import test from "node:test";
import { pruneRequests, removalImpact, uniqueThreats } from "./requestThreats.ts";

const webSpoof = { component: "web", category: "spoofing" };
const apiSpoof = { component: "api", category: "spoofing" };
const webTamper = { component: "web", category: "tampering" };
const req = (key: string, threats: { component: string; category: string }[]) => ({ key, title: key, description: "", threats });

test("AK-13: a request loses only the threat that no longer applies", () => {
  const applies = (r: { component: string; category: string }) => r.component === "api";
  assert.deepEqual(pruneRequests([req("r1", [webSpoof, apiSpoof])], applies), [req("r1", [apiSpoof])]);
});

test("AK-14: a request whose last threat goes is dropped", () => {
  const applies = (r: { component: string; category: string }) => r.category !== "spoofing";
  assert.deepEqual(pruneRequests([req("r1", [webSpoof, apiSpoof]), req("r2", [webTamper])], applies), [req("r2", [webTamper])]);
});

const isWebSpoof = (r: { component: string; category: string }) => r.component === "web" && r.category === "spoofing";

test("AK-16: removing a threat tells unlinked and deleted requests apart", () => {
  const requests = [req("both", [webSpoof, apiSpoof]), req("only", [webSpoof]), req("other", [webTamper])];
  const impact = removalImpact(requests, isWebSpoof, {});
  assert.deepEqual(impact.unlinked.map((r) => r.key), ["both"]);
  assert.deepEqual(impact.deleted.map((r) => r.key), ["only"]);
  assert.deepEqual(impact.blocked, []);
});

test("AK-15: a request that is not open blocks only when it would lose its last threat", () => {
  const requests = [req("both", [webSpoof, apiSpoof]), req("only", [webSpoof])];
  const status = { both: "in_progress", only: "implemented" };
  assert.deepEqual(removalImpact(requests, isWebSpoof, status).blocked.map((r) => r.key), ["only"]);
});

test("AK-14: open requests never block", () => {
  const status = { only: "open" };
  assert.deepEqual(removalImpact([req("only", [webSpoof])], isWebSpoof, status).blocked, []);
});

test("EC-4: removing a whole component deletes requests that only cover it", () => {
  const isWeb = (r: { component: string; category: string }) => r.component === "web";
  const impact = removalImpact([req("two-web", [webSpoof, webTamper]), req("mixed", [webSpoof, apiSpoof])], isWeb, {});
  assert.deepEqual(impact.deleted.map((r) => r.key), ["two-web"]);
  assert.deepEqual(impact.unlinked.map((r) => r.key), ["mixed"]);
});

test("AK-6: a use case's threats, each once and in order, without extra fields", () => {
  const sources = [
    { ...webSpoof, component_name: "Web front end", score: 12 },
    { ...apiSpoof, component_name: "Payments API", score: 20 },
    { ...webSpoof, component_name: "Web front end", score: 12 },
  ];
  assert.deepEqual(uniqueThreats(sources), [webSpoof, apiSpoof]);
});
