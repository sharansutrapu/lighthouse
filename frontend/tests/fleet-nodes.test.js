import test from "node:test";
import assert from "node:assert/strict";
import {
  buildSpokeSnippets,
  collectNodeLabels,
  filterNodes,
  formatLabelsText,
  formatLastSeen,
  isInsecureHubUrl,
  labelEntries,
  nodeAuthBadge,
  nodeMatchesLabel,
  parseLabelsInput,
  spokePolicySummary,
  summarizeNodes,
  validateDisplayName,
  validateNodeName,
  validateNote,
} from "../src/features/fleet/nodesLogic.js";

test("validateNodeName mirrors hub node id and reserved name rules", () => {
  assert.equal(validateNodeName("edge-eu-1", "hub-1"), "");
  assert.equal(validateNodeName("01.node_a", "hub-1"), "");
  assert.match(validateNodeName("", "hub-1"), /required/i);
  assert.match(validateNodeName("-bad", "hub-1"), /1-63 characters/);
  assert.match(validateNodeName("edge/1", "hub-1"), /1-63 characters/);
  assert.match(validateNodeName("a".repeat(64), "hub-1"), /1-63 characters/);
  assert.match(validateNodeName("local", "hub-1"), /reserved/i);
  assert.match(validateNodeName("LOCAL", "hub-1"), /reserved/i);
  assert.match(validateNodeName("HUB-1", "hub-1"), /reserved/i);
});

test("validateNote and validateDisplayName enforce length and printable chars", () => {
  assert.equal(validateNote("Rack 4"), "");
  assert.equal(validateNote("x".repeat(200)), "");
  assert.match(validateNote("x".repeat(201)), /200/);

  assert.equal(validateDisplayName("EU Primary"), "");
  assert.match(validateDisplayName("x".repeat(65)), /64/);
  assert.match(validateDisplayName("bad\nname"), /printable/);
});

test("parseLabelsInput and formatLabelsText round-trip and validate", () => {
  assert.deepEqual(parseLabelsInput(""), { labels: {}, error: "" });
  assert.deepEqual(parseLabelsInput("env=prod, region=eu-west, bare"), {
    labels: { env: "prod", region: "eu-west", bare: "" },
    error: "",
  });
  assert.equal(formatLabelsText({ region: "eu-west", env: "prod", bare: "" }), "bare, env=prod, region=eu-west");

  assert.equal(parseLabelsInput("bad key=v").labels, null);
  assert.match(parseLabelsInput("env=bad value").error, /value/);

  const tooMany = Array.from({ length: 21 }, (_, i) => `k${i}=v`).join(", ");
  assert.match(parseLabelsInput(tooMany).error, /20 labels/);
});

test("labelEntries, collectNodeLabels and nodeMatchesLabel handle labels cleanly", () => {
  const nodes = [
    { id: "edge-1", labels: { region: "eu", env: "prod" } },
    { id: "edge-2", labels: { env: "staging", canary: "" } },
    { id: "hub-1", labels: {} },
  ];
  assert.deepEqual(labelEntries(nodes[0].labels), [
    { key: "env", value: "prod" },
    { key: "region", value: "eu" },
  ]);
  assert.deepEqual(collectNodeLabels(nodes), ["canary", "env=prod", "env=staging", "region=eu"]);

  assert.equal(nodeMatchesLabel(nodes[0], ""), true);
  assert.equal(nodeMatchesLabel(nodes[0], "env=prod"), true);
  assert.equal(nodeMatchesLabel(nodes[0], "env=staging"), false);
  assert.equal(nodeMatchesLabel(nodes[0], "env"), true);
  assert.equal(nodeMatchesLabel(nodes[1], "canary"), true);
  assert.equal(nodeMatchesLabel(nodes[2], "env=prod"), false);
});

test("filterNodes and summarizeNodes combine status, label and search filters", () => {
  const nodes = [
    { id: "hub-1", role: "hub", connected: true, maintenance: false, container_count: 3, labels: {} },
    {
      id: "edge-1",
      role: "spoke",
      display_name: "Frankfurt",
      connected: true,
      maintenance: true,
      container_count: 5,
      last_ip: "10.0.0.11",
      version: "2.1.0",
      labels: { env: "prod", region: "eu" },
    },
    {
      id: "edge-2",
      role: "spoke",
      connected: false,
      maintenance: false,
      container_count: 0,
      labels: { env: "staging" },
    },
  ];

  assert.deepEqual(summarizeNodes(nodes), {
    total: 3,
    connected: 2,
    offline: 1,
    maintenance: 1,
    workloads: 8,
  });

  assert.deepEqual(filterNodes(nodes, { status: "online" }).map((n) => n.id), ["hub-1", "edge-1"]);
  assert.deepEqual(filterNodes(nodes, { status: "offline" }).map((n) => n.id), ["edge-2"]);
  assert.deepEqual(filterNodes(nodes, { status: "maintenance" }).map((n) => n.id), ["edge-1"]);
  assert.deepEqual(filterNodes(nodes, { label: "env=prod" }).map((n) => n.id), ["edge-1"]);
  assert.deepEqual(filterNodes(nodes, { search: "frankfurt" }).map((n) => n.id), ["edge-1"]);
  assert.deepEqual(filterNodes(nodes, { search: "10.0.0.11" }).map((n) => n.id), ["edge-1"]);
});

test("formatLastSeen treats hub as Now and Go zero timestamps as Never", () => {
  assert.equal(formatLastSeen({ role: "hub", last_seen: "2026-01-01T00:00:00Z" }), "Now");
  assert.equal(formatLastSeen({ role: "spoke", last_seen: "" }), "Never");
  assert.equal(formatLastSeen({ role: "spoke", last_seen: "0001-01-01T00:00:00Z" }), "Never");
  assert.notEqual(formatLastSeen({ role: "spoke", last_seen: "2026-06-15T12:00:00Z" }), "Never");
});

test("nodeAuthBadge and spokePolicySummary surface auth method and spoke policy", () => {
  assert.equal(nodeAuthBadge({ role: "hub" }), null);
  assert.equal(nodeAuthBadge({ role: "spoke", auth_method: "shared" }).tone, "warning");
  assert.equal(nodeAuthBadge({ role: "spoke", auth_method: "node_token" }).tone, "success");
  assert.equal(nodeAuthBadge({ role: "spoke", token_enrolled: true }).tone, "success");

  assert.deepEqual(spokePolicySummary({ shell: false, restart: true, start: true }), [
    { action: "start", allowed: true },
    { action: "restart", allowed: true },
    { action: "shell", allowed: false },
  ]);
});

test("buildSpokeSnippets builds docker run and compose snippets and flags insecure http", () => {
  assert.equal(isInsecureHubUrl("http://10.0.0.1:8888"), true);
  assert.equal(isInsecureHubUrl("https://hub.example.com"), false);

  const tls = buildSpokeSnippets({
    nodeName: "edge-1",
    token: "lhn_secret_token",
    hubUrl: "https://hub.example.com/",
  });
  assert.equal(tls.insecureWs, false);
  assert.match(tls.dockerRun, /LIGHTHOUSE_MODE=spoke/);
  assert.match(tls.dockerRun, /NODE_ID='edge-1'/);
  assert.match(tls.dockerRun, /HUB_URL='https:\/\/hub\.example\.com'/);
  assert.match(tls.dockerRun, /HUB_TOKEN='lhn_secret_token'/);
  assert.doesNotMatch(tls.dockerRun, /HUB_ALLOW_INSECURE_WS/);
  assert.match(tls.compose, /NODE_ID: edge-1/);
  assert.match(tls.compose, /HUB_TOKEN: lhn_secret_token/);

  const plain = buildSpokeSnippets({
    nodeName: "edge-2",
    token: "lhn_other",
    hubUrl: "http://192.168.1.5:8888",
  });
  assert.equal(plain.insecureWs, true);
  assert.match(plain.dockerRun, /HUB_ALLOW_INSECURE_WS=true/);
  assert.match(plain.compose, /HUB_ALLOW_INSECURE_WS: "true"/);
});
