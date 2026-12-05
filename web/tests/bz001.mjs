import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { sign, randomUUID } from "node:crypto";
import { execFileSync } from "node:child_process";
import { chromium } from "playwright-core";
import { validate, allObserved } from "./contract.mjs";

const env = process.env;
const origin = env.DESK_ORIGIN;
const f = JSON.parse(
  await readFile(
    new URL(
      "../../eval/fixtures/hostinger-forwarder/BZ-001.json",
      import.meta.url,
    ),
  ),
);
const steps = Object.fromEntries(f.steps.map((x) => [x.name, x]));
const ids = f.ids;
const key = await readFile(env.TEST_PRIVATE_KEY);
const b64 = (val) => Buffer.from(JSON.stringify(val)).toString("base64url");
function token(sub, exp = Math.floor(Date.now() / 1000) + 900, claims = {}) {
  const data =
    b64({ alg: "RS256", typ: "JWT", kid: "test" }) +
    "." +
    b64({
      sub,
      iss: "https://issuer.example.test",
      aud: "bz001",
      exp,
      ...claims,
    });
  return (
    data +
    "." +
    sign("RSA-SHA256", Buffer.from(data), key).toString("base64url")
  );
}
const browser = await chromium.launch({
  executablePath: env.CHROMIUM_BIN || "/usr/bin/chromium",
  headless: true,
  args: [
    "--disable-dev-shm-usage",
    "--disable-background-networking",
    "--no-proxy-server",
  ],
});
const unexpected = [];
async function actor(sub, width = 1360) {
  const ctx = await browser.newContext({
    viewport: { width, height: 920 },
    acceptDownloads: true,
  });
  await ctx.addCookies([
    {
      name: "bz001_session",
      value: token(sub),
      url: origin,
      httpOnly: true,
      sameSite: "Strict",
    },
  ]);
  ctx.on("request", (req) => {
    if (
      /@|192\.0\.2\.8/.test(
        decodeURIComponent(
          new URL(req.url()).pathname + new URL(req.url()).search,
        ),
      )
    )
      unexpected.push("sensitive identifier in URL");
  });
  await ctx.exposeBinding("reportPolicyViolation", (_, directive) =>
    unexpected.push("CSP " + directive),
  );
  await ctx.addInitScript(() =>
    addEventListener("securitypolicyviolation", (e) =>
      window.reportPolicyViolation(e.effectiveDirective),
    ),
  );
  await ctx.route("**/*", (route) => {
    if (new URL(route.request().url()).origin !== origin) {
      unexpected.push("external request");
      return route.abort();
    }
    return route.continue();
  });
  const p = await ctx.newPage();
  p.on("pageerror", (e) => unexpected.push(e.message));
  await p.goto(origin + "/queue/");
  await p.getByRole("heading", { name: "Work queue", exact: true }).waitFor();
  return p;
}
async function api(p, path, body) {
  return p.evaluate(
    async ([path, body]) => {
      const response = await fetch(
        "/api/v1/" + path,
        body === undefined
          ? {}
          : {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(body),
            },
      );
      return { status: response.status, data: await response.json() };
    },
    [path, body],
  );
}
function admin(sql) {
  return execFileSync(
    env.PHASE1_PSQL,
    [
      "-X",
      "-w",
      "-qAt",
      "-v",
      "ON_ERROR_STOP=1",
      "-v",
      "VERBOSITY=verbose",
      "-U",
      "gate_bootstrap",
      "-d",
      "phase0",
    ],
    { input: sql, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] },
  ).trim();
}
function passed(step) {
  console.log("PASS BZ-001 " + step);
}
const advance = (t) => writeFile(env.TEST_CLOCK_FILE, t);
async function fill(p, fields) {
  for (const [field, v] of Object.entries(fields))
    await p.locator('[name="' + field + '"]').fill(v);
}
async function intake(p, asset, input) {
  await p.goto(origin + "/intake/");
  await p.locator('[name="asset_id"]').selectOption(ids[asset]);
  await fill(p, {
    source_key: input.event_key,
    destination: input.destination,
    event_at: input.event_at,
    collected_at: input.observed_at,
    evidence_ref: input.evidence_ref,
  });
  await p.getByRole("button", { name: "Import observation" }).click();
  await p.waitForURL("**/case/?id=*");
  await p
    .getByRole("heading", { name: "Forwarder created", exact: true })
    .waitFor();
  return new URL(p.url()).searchParams.get("id");
}
async function detail(p, id) {
  const res = await api(p, "cases/" + id);
  assert.equal(res.status, 200);
  return res.data;
}
async function textIs(p, id, value) {
  await p
    .locator('[data-testid="' + id + '"]')
    .filter({ hasText: value })
    .waitFor();
}
async function command(p, name, fields = {}, option) {
  await p.getByRole("button", { name: "Case actions", exact: true }).click();
  await p.locator('[name="kind"]').selectOption(name);
  if (option) await p.locator('[name="target"]').selectOption(option);
  await fill(p, fields);
  await p.getByRole("button", { name: "Record action", exact: true }).click();
  await textIs(p, "notice", "Action recorded");
}
async function verify(p, base, overrides = {}, message = "") {
  const v = { ...base, ...overrides };
  await p.getByRole("button", { name: "Verification", exact: true }).click();
  await p.locator('[name="checked_asset"]').selectOption(ids[v.mailbox]);
  await p.locator('[name="surface"]').selectOption(v.surface);
  await p.locator('[name="result"]').selectOption(v.result);
  await fill(p, {
    checked_destination: v.rule.destination,
    snapshot_at: v.snapshot_at,
    collected_at: v.collected_at,
    evidence_ref: v.evidence_ref,
  });
  await p.locator('[name="complete"]').setChecked(v.complete);
  await p.getByRole("button", { name: "Evaluate evidence" }).click();
  await textIs(p, "notice", message);
}
async function takeExport(p, kind) {
  await p.getByRole("button", { name: "Exports", exact: true }).click();
  await p
    .getByRole("button", {
      name:
        kind === "technical"
          ? "Generate technical timeline"
          : "Generate executive brief",
    })
    .click();
  const link = p.getByRole("link", { name: "Download " + kind + " JSON" });
  await link.waitFor({ timeout: 15000 });
  const href = await link.getAttribute("href");
  const dl = p.waitForEvent("download");
  await link.click();
  const download = await dl;
  assert.equal(download.suggestedFilename(), "breach-desk-" + kind + ".json");
  if (env.PHASE1_EVIDENCE_DIR)
    await download.saveAs(env.PHASE1_EVIDENCE_DIR + "/" + kind + ".json");
  const report = JSON.parse(await readFile(await download.path(), "utf8"));
  validate("GET", "/exports/" + href.split("/").at(-1), 200, null, report);
  return { report, id: href.split("/").at(-1) };
}
try {
  const [header, payload, signature] = token("responder_a").split(".");
  const changed = (signature[0] === "A" ? "B" : "A") + signature.slice(1);
  for (const [url, headers] of [
    [
      env.PHASE1_RELEASE + "/api/v1/me",
      { "Cf-Access-Jwt-Assertion": token("responder_a") },
    ],
    [origin + "/queue/", { "X-Fixture-Principal": "responder_a" }],
    [
      env.PHASE1_DIRECT + "/api/v1/me",
      { "Cf-Access-Jwt-Assertion": token("responder_a", 1) },
    ],
    [
      env.PHASE1_DIRECT + "/api/v1/me",
      { "Cf-Access-Jwt-Assertion": [header, payload, changed].join(".") },
    ],
  ])
    assert.equal((await fetch(url, { headers })).status, 401);
  for (const claims of [
    { aud: "another-app" },
    { iss: "https://other.example.test" },
  ])
    assert.equal(
      (
        await fetch(env.PHASE1_DIRECT + "/api/v1/me", {
          headers: {
            "Cf-Access-Jwt-Assertion": token("responder_a", undefined, claims),
          },
        })
      ).status,
      401,
    );
  assert.equal(
    (
      await fetch(env.PHASE1_DIRECT + "/api/v1/me", {
        headers: { "Cf-Access-Jwt-Assertion": token("unlisted_operator") },
      })
    ).status,
    403,
  );
  assert.equal(
    (
      await fetch(origin + "/api/v1/exports", {
        method: "POST",
        headers: {
          "Cf-Access-Jwt-Assertion": token("responder_a"),
          Origin: "https://other.example.test",
        },
      })
    ).status,
    403,
  );
  console.log("PASS release/test identity boundary and exact-origin writes");
  const a = await actor("responder_a"),
    b = await actor("responder_b", 390),
    control = await actor("control_responder"),
    collector = await actor("founder_b");
  const secure = await a.evaluate(async () => {
    const r = await fetch("/api/v1/me");
    return [
      r.headers.get("cache-control"),
      r.headers.get("content-security-policy"),
      r.headers.get("referrer-policy"),
    ];
  });
  assert.match(secure[0], /no-store/);
  assert.match(secure[1], /frame-ancestors 'none'/);
  assert.equal(secure[2], "no-referrer");
  await a.locator(".skip").focus();
  assert.equal(
    await a
      .locator(".skip")
      .evaluate((el) => getComputedStyle(el).outlineStyle),
    "solid",
  );
  await a.getByRole("button", { name: "Light theme" }).click();
  await a.locator('html[data-theme="light"]').waitFor();
  await a.getByRole("button", { name: "Dark theme" }).click();
  await a.locator('html[data-theme="dark"]').waitFor();
  assert.deepEqual((await api(a, "queue")).data.cases, []);
  assert.equal((await api(control, "cases/" + ids.case_a)).status, 404);
  assert.equal((await api(control, "exports/" + ids.case_a)).status, 404);
  passed("01 scope and opaque lookups");
  const created = steps.intake.input;
  const id = await intake(a, "mailbox_a", created);
  let d = await detail(a, id);
  assert.equal(d.owner, null);
  assert.equal(d.authorization, "unknown");
  assert.equal(d.message_impact, "unknown");
  assert.equal(d.observations.length, 1);
  assert.equal(d.occurrences.length, 1);
  assert.equal(d.occurrences[0].closed_at, null);
  assert.equal(d.observations[0].ingested_at, created.ingested_at);
  assert.equal((await api(a, "queue")).data.cases.length, 1);
  await textIs(a, "mitigation", "Verification pending");
  await textIs(a, "owner", "Unassigned");
  await a.goto(origin + "/queue/");
  const queued = a.getByRole("link", { name: /Forwarder created/ });
  await queued.waitFor();
  assert.match(
    await queued.innerText(),
    /Authorization unknown · Message impact unknown/,
  );
  assert.match(await queued.innerText(), /Unassigned/);
  await queued.click();
  await a.getByRole("heading", { name: "Forwarder created" }).waitFor();
  passed("02 intake through the queue and case UI");
  const business = JSON.stringify(d),
    jobs = admin("select count(*) from desk.export_jobs");
  assert.equal(await intake(a, "mailbox_a", created), id);
  assert.equal(JSON.stringify(await detail(a, id)), business);
  assert.equal(admin("select count(*) from desk.export_jobs"), jobs);
  passed("03 exact replay leaves business state intact");
  await command(a, "accept_assignment");
  await textIs(a, "owner", "Avery");
  assert.equal(
    (
      await api(b, "cases/" + id + "/actions", {
        kind: "accept_assignment",
        expected_version: d.version,
      })
    ).status,
    409,
  );
  const inv = steps.investigate.input;
  await advance(inv.owner_statement.collected_at);
  await command(a, "owner_statement", {
    statement_by: inv.owner_statement.statement_by,
    evidence_ref: inv.owner_statement.evidence_ref,
    occurred_at: inv.owner_statement.collected_at,
  });
  await advance(inv.access_log.collected_at);
  await command(a, "access_log", {
    evidence_ref: inv.access_log.evidence_ref,
    occurred_at: inv.access_log.event_at,
    collected_at: inv.access_log.collected_at,
    ip: inv.access_log.ip,
  });
  d = await detail(a, id);
  assert.equal(d.authorization, "owner_reports_unauthorized");
  assert.equal(d.actor_attribution, "unknown");
  assert.equal(d.observations.length, 3);
  assert.equal(
    d.observations.find((o) => o.kind === "owner_statement").details
      .statement_by,
    inv.owner_statement.statement_by,
  );
  passed("04 accepted ownership and independent evidence");
  await advance(steps.record_removal.input.action_at);
  await command(a, "record_mitigation", {
    occurred_at: steps.record_removal.input.action_at,
    evidence_ref: steps.record_removal.input.evidence_ref,
  });
  d = await detail(a, id);
  assert.equal(d.mitigation, "reported_pending_verification");
  assert.equal(d.occurrences[0].closed_at, null);
  passed("05 removal reported separately");
  const proof = steps.verify_removal.input;
  await advance(proof.collected_at);
  const fractional = await api(a, "cases/" + id + "/verifications", {
    expected_version: d.version,
    checked_asset: ids.mailbox_a,
    destination: created.destination,
    surface: proof.surface,
    result: "absent",
    complete: true,
    snapshot_at: steps.record_removal.input.action_at.replace(
      ".000Z",
      ".000001Z",
    ),
    collected_at: proof.collected_at,
    evidence_ref: proof.evidence_ref,
  });
  assert.equal(fractional.status, 422);
  for (const v of steps.reject_weak_proof.input.variants) {
    if (v.name === "out_of_scope") {
      const r = await api(a, "cases/" + id + "/verifications", {
        expected_version: d.version,
        checked_asset: ids.restricted_a,
        destination: proof.rule.destination,
        surface: proof.surface,
        result: proof.result,
        complete: true,
        snapshot_at: proof.snapshot_at,
        collected_at: proof.collected_at,
        evidence_ref: proof.evidence_ref,
      });
      assert.equal(r.status, 403);
    } else
      await verify(
        a,
        proof,
        v.name === "wrong_mailbox"
          ? { ...v.override, evidence_ref: "fixture:comparison-only-canary" }
          : v.override,
        v.outcome,
      );
    d = await detail(a, id);
    assert.equal(d.mitigation, "reported_pending_verification");
  }
  passed("06 all six weak or unauthorized checks rejected");
  await verify(a, proof, {}, "absent");
  d = await detail(a, id);
  assert.equal(d.mitigation, "verified_absent_on_checked_surface");
  assert.equal(d.occurrences.filter((x) => x.closed_at).length, 1);
  assert.equal(d.message_impact, "unknown");
  assert.equal(d.verifications.at(-1).verifier, ids.responder_a);
  passed("07 fresh scoped verification and residual impact");
  await advance(steps.handoff.input.offered_at);
  await command(a, "offer_handoff", {}, ids.responder_b);
  await textIs(a, "owner", "Avery");
  await advance(steps.handoff.input.accepted_at);
  await b.goto(origin + "/case/?id=" + id);
  await command(b, "accept_handoff");
  await textIs(b, "owner", "Blair");
  const handed = await detail(b, id);
  assert.ok(!JSON.stringify(handed).includes("fixture:comparison-only-canary"));
  assert.equal(handed.timeline.at(-1).at, steps.handoff.input.accepted_at);
  assert.equal(
    await b.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
    true,
  );
  if (env.PHASE1_SCREENSHOT) {
    await b.getByRole("button", { name: "Evidence", exact: true }).click();
    await b.evaluate(() => scrollTo(0, 0));
    await b.screenshot({ path: env.PHASE1_SCREENSHOT });
  }
  await a.reload();
  if (env.PHASE1_EVIDENCE_DIR) {
    await textIs(a, "owner", "Blair");
    await a.screenshot({ path: env.PHASE1_EVIDENCE_DIR + "/case-desktop.png" });
  }
  passed("08 handoff accepted in a separate narrow-screen browser session");
  const tech = await takeExport(a, "technical"),
    brief = await takeExport(a, "executive");
  assert.deepEqual(tech.report.facts, brief.report.facts);
  assert.equal(tech.report.facts.message_impact, "unknown");
  assert.ok(
    !JSON.stringify(tech.report).includes("fixture:comparison-only-canary"),
  );
  const printPage = await a.context().newPage();
  await printPage.goto(origin + "/report/?id=" + brief.id);
  await printPage.getByRole("heading", { name: "Executive brief" }).waitFor();
  assert.ok(
    !(await printPage.locator("article.report").innerText()).includes(
      created.mailbox,
    ),
  );
  await printPage.close();
  for (const canary of [
    created.mailbox,
    created.destination,
    inv.access_log.ip,
  ]) {
    assert.ok(JSON.stringify(tech.report).includes(canary));
    assert.ok(!JSON.stringify(brief.report).includes(canary));
    assert.ok(
      !admin(
        "select snapshot::text from desk.export_jobs where export_id='" +
          brief.id +
          "'",
      ).includes(canary),
    );
  }
  assert.equal((await api(control, "exports/" + tech.id)).status, 404);
  admin(
    "update desk.source_scopes set export_allowed=false where org_id='" +
      ids.org_a +
      "' and asset_id='" +
      ids.mailbox_a +
      "'",
  );
  assert.equal((await api(a, "exports/" + brief.id)).status, 404);
  admin(
    "update desk.source_scopes set export_allowed=true where org_id='" +
      ids.org_a +
      "' and asset_id='" +
      ids.mailbox_a +
      "'",
  );
  const workerPid = Number(env.PHASE1_WORKER_PID);
  process.kill(workerPid, "SIGSTOP");
  let pending;
  try {
    const request = {
      case_id: id,
      format: "technical",
      request_key: randomUUID(),
      expected_version: tech.report.facts.case_version,
    };
    pending = (await api(a, "exports", request)).data.id;
    assert.ok(pending);
    assert.equal((await api(a, "exports", request)).data.id, pending);
    const lease = () =>
      execFileSync(
        env.PHASE1_PSQL,
        [
          "-X",
          "-w",
          "-qAt",
          "-U",
          "gate_worker",
          "-d",
          "phase0",
          "-c",
          "select lease from desk.claim_export()",
        ],
        { encoding: "utf8" },
      ).trim();
    assert.equal(lease(), "1");
    admin(
      "update desk.export_jobs set lease_until=now()-interval '1 second' where export_id='" +
        pending +
        "'",
    );
    assert.equal(lease(), "2");
    const stale = execFileSync(
      env.PHASE1_PSQL,
      [
        "-X",
        "-w",
        "-qAt",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        "gate_worker",
        "-d",
        "phase0",
      ],
      {
        encoding: "utf8",
        input:
          "begin; set local desk.org_id='" +
          ids.org_a +
          "'; set local desk.principal_id='" +
          ids.responder_a +
          "'; with changed as (update desk.export_jobs set artifact='{}',status='ready' where export_id='" +
          pending +
          "' and generation=1 and status='running' and lease_until>statement_timestamp() returning 1) select count(*) from changed; rollback;",
      },
    );
    assert.equal(stale.trim(), "0");
    admin(
      "update desk.scope_grants set revoked_at=now() where principal_id='" +
        ids.responder_a +
        "' and action='export_case'",
    );
    admin(
      "update desk.export_jobs set lease_until=now()-interval '1 second' where export_id='" +
        pending +
        "'",
    );
  } finally {
    process.kill(workerPid, "SIGCONT");
  }
  for (
    let n = 0;
    n < 60 &&
    admin(
      "select status from desk.export_jobs where export_id='" + pending + "'",
    ) !== "denied";
    n++
  )
    await new Promise((r) => setTimeout(r, 100));
  assert.equal(
    admin(
      "select status,artifact is null from desk.export_jobs where export_id='" +
        pending +
        "'",
    ),
    "denied|t",
  );
  assert.equal((await api(a, "exports/" + tech.id)).status, 404);
  passed(
    "09 worker-generated downloads, redaction, cross-tenant denial and revocation",
  );
  const before = JSON.stringify(await detail(a, id));
  await intake(a, "mailbox_a", created);
  assert.equal(JSON.stringify(await detail(a, id)), before);
  const later = steps.recurrence.input.new_creation;
  await advance(later.observed_at);
  assert.equal(await intake(a, "mailbox_a", { ...created, ...later }), id);
  d = await detail(a, id);
  assert.equal(d.state, "triage");
  assert.equal(d.occurrences.length, 2);
  assert.equal(d.occurrences.filter((x) => x.closed_at).length, 1);
  assert.equal(d.occurrences.filter((x) => !x.closed_at).length, 1);
  assert.equal(d.message_impact, "unknown");
  passed("10 late replay and independent recurrence");
  const bid = await intake(collector, "mailbox_b", created);
  assert.notEqual(bid, id);
  assert.equal((await api(a, "cases/" + bid)).status, 404);
  assert.equal((await api(control, "cases/" + id)).status, 404);
  assert.equal(JSON.stringify(await detail(a, id)), JSON.stringify(d));
  assert.equal((await api(control, "queue")).data.cases.length, 1);
  const foreign = (await detail(collector, bid)).observations[0].id;
  assert.throws(
    () =>
      admin(
        "insert into desk.case_evidence values ('" +
          ids.org_a +
          "','" +
          ids.mailbox_a +
          "','" +
          id +
          "','" +
          foreign +
          "')",
      ),
    /23503/,
  );
  passed("11 independent source identity and database-enforced link isolation");
  const local = await detail(collector, bid),
    contested = { kind: "accept_assignment", expected_version: local.version };
  assert.deepEqual(
    (
      await Promise.all([
        api(collector, "cases/" + bid + "/actions", contested),
        api(collector, "cases/" + bid + "/actions", contested),
      ])
    )
      .map((x) => x.status)
      .sort(),
    [200, 409],
  );
  const intakeBody = {
    asset_id: ids.mailbox_b,
    connection: ids.connection_b,
    policy: "fixture-v1",
    source_key: created.event_key,
    destination: created.destination,
    event_at: created.event_at,
    collected_at: created.observed_at,
    evidence_ref: "fixture:corrected-reference",
  };
  assert.equal(
    (await api(collector, "intake", intakeBody)).data.outcome,
    "revision_review",
  );
  const revisionVersion = (await detail(collector, bid)).version;
  assert.equal(
    (await api(collector, "intake", intakeBody)).data.outcome,
    "revision_review",
  );
  assert.equal((await detail(collector, bid)).version, revisionVersion);
  assert.equal(
    (
      await api(collector, "intake", {
        ...intakeBody,
        source_key: "ambiguous-003",
      })
    ).data.outcome,
    "request_fresh_configuration",
  );
  assert.equal((await detail(collector, bid)).occurrences.length, 1);
  const ambiguous = await detail(collector, bid);
  assert.equal(ambiguous.needs_recheck, true);
  const fresh = await api(collector, "cases/" + bid + "/verifications", {
    expected_version: ambiguous.version,
    checked_asset: ids.mailbox_b,
    destination: created.destination,
    surface: proof.surface,
    result: "present",
    complete: true,
    snapshot_at: later.observed_at,
    collected_at: later.observed_at,
    evidence_ref: "fixture:fresh-after-ambiguity",
  });
  assert.equal(fresh.data.outcome, "present");
  assert.equal((await detail(collector, bid)).needs_recheck, false);
  const assetB = (await api(collector, "me")).data.assets.find(
    (x) => x.id === ids.mailbox_b,
  );
  const manualSource = assetB.sources.find(
    (x) => x.family === "manual_reviewed",
  );
  const manual = {
    asset_id: ids.mailbox_b,
    connection: manualSource.connection,
    policy: manualSource.policy,
    import_id: randomUUID(),
    record: 1,
    destination: "manual@outside.example",
    event_at: created.event_at,
    collected_at: created.observed_at,
    evidence_ref: "fixture:reviewed-manual-record",
  };
  const imported = await api(collector, "intake", manual);
  assert.equal(imported.data.outcome, "forwarder_created");
  assert.equal((await api(collector, "intake", manual)).data.outcome, "replay");
  assert.equal(
    (await api(collector, "intake", { ...manual, import_id: randomUUID() }))
      .data.outcome,
    "request_fresh_configuration",
  );
  assert.equal(
    (await detail(collector, imported.data.id)).observations.length,
    2,
  );
  admin(
    "update desk.principals set active=false where principal_id='" +
      ids.control_responder +
      "'",
  );
  assert.equal((await api(control, "me")).status, 403);
  console.log(
    "PASS competing commands, revision replay, ambiguous ordering and active-session offboarding",
  );
  for (const line of (await readFile(env.PHASE1_TRACE, "utf8"))
    .trim()
    .split("\n"))
    validate(...JSON.parse(line));
  assert.deepEqual(unexpected, []);
  allObserved();
  console.log("PASS browser payloads matched all nine OpenAPI operations");
  if (env.PHASE1_RESULTS)
    await writeFile(
      env.PHASE1_RESULTS,
      JSON.stringify({
        steps: 11,
        case: id,
        exports: 2,
        external_requests: 0,
        occurrences: d.occurrences.length,
      }),
    );
} finally {
  await browser.close();
}
