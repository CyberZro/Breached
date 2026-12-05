import { readFile, writeFile } from "node:fs/promises";
const target = new URL("../../docs/openapi.json", import.meta.url);
const str = { type: "string" },
  num = { type: "integer" },
  bool = { type: "boolean" },
  uuid = { type: "string", format: "uuid" },
  instant = { type: "string", format: "date-time" };
const nullable = (t) => ({ anyOf: [t, { type: "null" }] });
const opt = (t) => ({ ...t, optional: true });
const array = (items) => ({ type: "array", items });
const ref = (name) => ({ $ref: "#/components/schemas/" + name });
const enumeration = (...values) => ({ type: "string", enum: values });
function obj(properties, allow = false) {
  const props = Object.fromEntries(
    Object.entries(properties).map(([k, v]) => [
      k,
      Object.fromEntries(
        Object.entries(v).filter(([name]) => name !== "optional"),
      ),
    ]),
  );
  return {
    type: "object",
    properties: props,
    required: Object.keys(properties).filter((k) => !properties[k].optional),
    additionalProperties: allow,
  };
}
const free = { type: "object" };
const statuses = enumeration("triage", "investigating", "impact_review");
const source = obj({
  connection: uuid,
  policy: str,
  family: enumeration("synthetic_hostinger", "manual_reviewed"),
  intake: bool,
  recheck: bool,
});
const asset = obj({
  id: uuid,
  label: str,
  can_record: bool,
  can_act: bool,
  sources: array(source),
});
const summary = {
  workflow_ready: bool,
  id: uuid,
  asset_id: uuid,
  mailbox: str,
  version: num,
  state: statuses,
  authorization: enumeration("unknown", "owner_reports_unauthorized"),
  mitigation: enumeration(
    "unverified",
    "reported_pending_verification",
    "verified_absent_on_checked_surface",
  ),
  owner: nullable(uuid),
  owner_label: nullable(str),
  offered_to: nullable(uuid),
  reported_at: nullable(instant),
  verified_at: nullable(instant),
  updated_at: instant,
  can_view_evidence: bool,
  can_act: bool,
  can_export: bool,
  reopened: bool,
  needs_recheck: bool,
  message_impact: { const: "unknown" },
  actor_attribution: { const: "unknown" },
  other_forwarding_mechanisms: { const: "unknown" },
};
const observation = obj({
  id: uuid,
  kind: str,
  source_key: nullable(str),
  event_at: nullable(instant),
  collected_at: instant,
  ingested_at: instant,
  policy: nullable(str),
  details: free,
});
const period = obj({
  id: uuid,
  creation_id: uuid,
  opened_at: instant,
  closed_at: nullable(instant),
});
const event = obj({
  version: num,
  kind: str,
  principal: uuid,
  at: instant,
  recorded_at: instant,
  details: free,
});
const verification = obj({
  version: num,
  checked_asset: uuid,
  verifier: uuid,
  outcome: enumeration("absent", "present", "indeterminate", "unsupported"),
  reason: str,
  evidence: free,
});
const facts = obj({
  observed: { const: "forwarder_created" },
  case_version: num,
  authorization: summary.authorization,
  mitigation: summary.mitigation,
  message_impact: { const: "unknown" },
  actor_attribution: { const: "unknown" },
  other_forwarding_mechanisms: { const: "unknown" },
  verified_at: nullable(instant),
  occurrences: num,
  active_occurrences: num,
});
const schemas = {
  Error: obj({ error: str }),
  Me: obj({
    id: uuid,
    organization: uuid,
    label: str,
    assets: array(asset),
    data_mode: enumeration("synthetic", "manual"),
    ai_enabled: { const: false },
  }),
  Queue: obj({ cases: array(obj(summary)), next_cursor: nullable(uuid) }),
  Case: obj({
    ...summary,
    destination: opt(str),
    connection: opt(uuid),
    policy: opt(str),
    observations: opt(array(observation)),
    occurrences: opt(array(period)),
    timeline: opt(array(event)),
    verifications: opt(array(verification)),
    revisions: opt(
      array(
        obj({
          id: uuid,
          observation: uuid,
          recorded_at: instant,
          proposed: free,
        }),
      ),
    ),
    responders: opt(array(obj({ id: uuid, label: str }))),
  }),
  Intake: obj({
    asset_id: uuid,
    connection: uuid,
    policy: str,
    source_key: opt(str),
    import_id: opt(uuid),
    record: opt({ type: "integer", minimum: 0 }),
    destination: str,
    event_at: instant,
    collected_at: instant,
    evidence_ref: str,
  }),
  IntakeResult: obj({
    id: uuid,
    outcome: enumeration(
      "forwarder_created",
      "forwarder_recreated",
      "replay",
      "revision_review",
      "request_fresh_configuration",
    ),
  }),
  Action: obj({
    expected_version: num,
    kind: enumeration(
      "accept_assignment",
      "owner_statement",
      "access_log",
      "record_mitigation",
      "offer_handoff",
      "accept_handoff",
    ),
    target: opt(uuid),
    statement_by: opt(str),
    occurred_at: opt(instant),
    collected_at: opt(instant),
    evidence_ref: opt(str),
    ip: opt(str),
  }),
  Changed: obj({ id: uuid, version: num }),
  Verification: obj({
    expected_version: num,
    checked_asset: uuid,
    destination: str,
    surface: str,
    result: enumeration("absent", "present", "timeout"),
    complete: bool,
    snapshot_at: instant,
    collected_at: instant,
    evidence_ref: str,
  }),
  CheckResult: obj({
    id: uuid,
    version: num,
    outcome: verification.properties.outcome,
    reason: str,
  }),
  ExportRequest: obj({
    case_id: uuid,
    expected_version: num,
    request_key: uuid,
    format: enumeration("technical", "executive"),
  }),
  Ticket: obj({ id: uuid }),
  Job: obj({
    id: uuid,
    status: enumeration("queued", "running", "ready", "denied", "review"),
    format: enumeration("technical", "executive"),
  }),
  Export: {
    oneOf: [
      obj({
        schema: { const: 1 },
        format: { const: "executive" },
        facts,
        open_question: str,
      }),
      obj({
        schema: { const: 1 },
        format: { const: "technical" },
        facts,
        case_id: uuid,
        mailbox: str,
        destination: str,
        accepted_owner: nullable(uuid),
        observations: array(observation),
        timeline: array(event),
        verifications: array(verification),
        occurrences: array(period),
      }),
    ],
  },
};
const operations = [
  ["get", "/me", "currentOperator", null, "Me"],
  ["get", "/queue", "listCases", null, "Queue"],
  ["post", "/intake", "importObservation", "Intake", "IntakeResult"],
  ["get", "/cases/{id}", "getCase", null, "Case"],
  ["post", "/cases/{id}/actions", "recordAction", "Action", "Changed"],
  [
    "post",
    "/cases/{id}/verifications",
    "evaluateEvidence",
    "Verification",
    "CheckResult",
  ],
  ["post", "/exports", "requestExport", "ExportRequest", "Ticket"],
  ["get", "/jobs/{id}", "jobStatus", null, "Job"],
  ["get", "/exports/{id}", "downloadExport", null, "Export"],
];
const paths = {};
for (const [method, path, operationId, input, output] of operations) {
  const content = (name) => ({ "application/json": { schema: ref(name) } });
  const operation = {
    operationId,
    responses: {
      200: { description: "Authorized result", content: content(output) },
      default: { description: "Safe error code", content: content("Error") },
    },
  };
  if (input)
    operation.requestBody = { required: true, content: content(input) };
  if (path.includes("{id}"))
    operation.parameters = [
      { name: "id", in: "path", required: true, schema: uuid },
    ];
  if (path === "/queue")
    operation.parameters = [
      { name: "after", in: "query", required: false, schema: uuid },
    ];
  paths[path] = { [method]: operation };
}
const spec = {
  openapi: "3.1.0",
  info: {
    title: "CyberZro Breach Desk",
    version: "0.1.0",
    description:
      "Phase 1 synthetic incident workflow. Writes require the exact application Origin. Source identity is native only for the fixture adapter. Reviewed manual records use an import UUID and record number.",
  },
  servers: [{ url: "/api/v1" }],
  security: [{ accessAssertion: [] }],
  paths,
  components: {
    securitySchemes: {
      accessAssertion: {
        type: "apiKey",
        in: "header",
        name: "Cf-Access-Jwt-Assertion",
      },
    },
    schemas,
  },
};
const output = JSON.stringify(spec, null, 2) + "\n";
if (process.argv.includes("--check")) {
  if ((await readFile(target, "utf8")) !== output)
    throw Error("OpenAPI differs from generator output");
  const rust = await readFile(
    new URL("../../services/desk/src/server.rs", import.meta.url),
    "utf8",
  );
  const routes = Array.from(
    rust.matchAll(/\.route\(\s*"([^"]+)"\s*,\s*(get|post)\(/g),
    (m) => m[2] + " " + m[1],
  ).sort();
  const declared = operations.map(([m, p]) => m + " " + p).sort();
  if (JSON.stringify(routes) !== JSON.stringify(declared))
    throw Error("OpenAPI and mounted Axum routes differ");
  console.log("PASS generated OpenAPI matches all mounted API routes");
} else await writeFile(target, output);
