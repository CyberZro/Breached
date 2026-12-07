import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { copyFile, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { execFile } from "node:child_process";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import worker from "../consumer-worker/index.mjs";

const site = "https://breached.cyberzro.com";
const schema = await readFile(
  new URL("../consumer-worker/schema.sql", import.meta.url),
  "utf8",
);
const sample = {
  name: "Fixture platform",
  date: "2024-02",
  classes: [],
};

// Run the exact D1 SQL on SQLite, including conditional writes and RETURNING semantics.
function fixture(t) {
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec(schema);
  t.after(() => sqlite.close());
  const db = {
    prepare(query) {
      const stmt = sqlite.prepare(query);
      return {
        bind(...args) {
          return {
            run: async () => ({ meta: { changes: stmt.run(...args).changes } }),
            first: async () => stmt.get(...args) ?? null,
          };
        },
      };
    },
  };
  const state = {
    messages: [],
    lookups: [],
    passwordRequests: [],
    deliveryStatus: 200,
    upstreamStatus: 200,
    records: {
      success: true,
      found: 5,
      sources: [{ name: sample.name, date: sample.date, secret: "omitted" }],
      fields: ["email", "username", "username"],
      secret: "unrelated data",
    },
  };
  t.mock.method(globalThis, "fetch", async (url, init = {}) => {
    assert.equal(init.cache, "no-store");
    assert.equal(init.credentials, "omit");
    assert.equal(init.referrerPolicy, "no-referrer");
    assert.equal(init.redirect, "manual");
    assert.ok(init.signal instanceof AbortSignal);
    assert.equal(new Headers(init.headers).has("Cookie"), false);
    if (url === "https://api.resend.com/emails") {
      assert.equal(init.headers.Authorization, "Bearer private-fixture-sender");
      state.messages.push(JSON.parse(init.body));
      return new Response("{}", { status: state.deliveryStatus });
    }
    if (url.startsWith("https://leakcheck.io/api/public?check=")) {
      assert.match(
        url,
        /^https:\/\/leakcheck\.io\/api\/public\?check=[a-f0-9]{24}$/,
      );
      assert.equal(new Headers(init.headers).has("Authorization"), false);
      assert.ok(init.headers["User-Agent"].includes("breached.cyberzro.com"));
      state.lookups.push(url);
      if (state.transportError) throw new Error("fixture network error");
      return Response.json(state.records, {
        status: state.upstreamStatus,
        headers: { "Retry-After": "42" },
      });
    }
    if (url === "https://api.pwnedpasswords.com/range/ABCDE") {
      state.passwordRequests.push(init);
      return new Response(state.passwordBody || "A".repeat(35) + ":10\r\n", {
        status: state.passwordStatus || 200,
      });
    }
    throw new Error("unexpected upstream request " + url);
  });
  const env = {
    LOOKUP_DB: db,
    LOOKUP_SECRET: "a synthetic test-only signing secret longer than 32",
    RESEND_API_KEY: "private-fixture-sender",
    LOOKUP_FROM: "Breached <test@example.invalid>",
    ASSETS: { fetch: () => new Response("fixture asset") },
  };
  function get(path, headers = {}) {
    return worker.fetch(new Request(site + path, { headers }), env);
  }
  function post(path, body, cookie = "", headers = {}) {
    return worker.fetch(
      new Request(site + "/api/lookup/" + path, {
        method: "POST",
        headers: {
          Origin: site,
          "Content-Type": "application/json",
          "CF-Connecting-IP": "192.0.2.12",
          Cookie: cookie,
          ...headers,
        },
        body: JSON.stringify(body),
      }),
      env,
    );
  }
  async function issue(email = "Owner+tag@example.invalid", headers) {
    const response = await post("start", { email }, "", headers);
    assert.equal(response.status, 202);
    assert.deepEqual(await response.json(), { ok: true });
    const cookie = response.headers.get("set-cookie");
    assert.match(cookie, /^__Host-breached-lookup=/);
    assert.match(
      cookie,
      /Path=\/; Secure; HttpOnly; SameSite=Strict; Max-Age=600/,
    );
    const message = state.messages.at(-1);
    assert.deepEqual(message.to, [email.toLowerCase()]);
    assert.equal(message.from, env.LOOKUP_FROM);
    const code = message.text.match(/\bis (\d{6})\./)[1];
    return { cookie: cookie.split(";")[0], code };
  }
  return { state, sqlite, env, get, post, issue };
}

test("same-origin status, example and bounded prefix service work without personal lookup configuration", async (t) => {
  const { get, post, env, state } = fixture(t);
  const status = await get("/api/lookup/status");
  assert.deepEqual(await status.json(), { enabled: true });
  assert.equal(
    status.headers.get("cache-control"),
    "private, no-store, no-transform",
  );
  delete env.RESEND_API_KEY;
  assert.deepEqual(await (await get("/api/lookup/status")).json(), {
    enabled: false,
  });
  delete env.LOOKUP_DB;
  assert.equal(
    (await post("start", { email: "test@example.invalid" })).status,
    503,
  );
  assert.equal((await get("/api/lookup/example")).status, 200);
  assert.equal((await (await get("/api/lookup/example")).json()).example, true);
  assert.equal(await (await get("/")).text(), "fixture asset");
  const prefix = await get("/api/password-range/ABCDE", {
    Cookie: "sensitive=fixture",
    "X-Extra": "dont-send",
  });
  assert.equal(prefix.status, 200);
  assert.match(prefix.headers.get("Content-Type"), /^text\/plain/);
  assert.match(await prefix.text(), /:10/);
  assert.equal(state.passwordRequests[0].headers["Add-Padding"], "true");
  assert.equal(
    new Headers(state.passwordRequests[0].headers).has("X-Extra"),
    false,
  );
  assert.equal((await get("/api/password-range/abcde")).status, 404);
  assert.equal(
    (await get("/api/password-range/ABCDE?mail=unwanted")).status,
    400,
  );
  assert.equal(state.passwordRequests.length, 1);
  state.passwordBody = "x".repeat(256001);
  assert.equal((await get("/api/password-range/ABCDE")).status, 503);
  assert.equal(state.lookups.length + state.messages.length, 0);
});

test("no lookup or delivery for malformed inputs, foreign origins and non-POST requests", async (t) => {
  const { post, get, state } = fixture(t);
  assert.equal((await get("/api/lookup/start")).status, 405);
  for (const email of [
    "local",
    "someone@localhost",
    "a..b@example.org",
    "a@example.org\nb@example.org",
    null,
  ]) {
    assert.equal((await post("start", { email })).status, 400);
  }
  assert.equal(
    (
      await post("start", { email: "owner@example.invalid" }, "", {
        Origin: "https://example.invalid",
      })
    ).status,
    403,
  );
  assert.equal(
    (
      await post("start", { email: "owner@example.invalid" }, "", {
        "Sec-Fetch-Site": "cross-site",
      })
    ).status,
    403,
  );
  assert.equal(
    (
      await post("start", { email: "owner@example.invalid" }, "", {
        "Content-Type": "text/plain",
      })
    ).status,
    415,
  );
  assert.equal(
    (
      await post("start", {
        email: "owner@example.invalid",
        extra: "a".repeat(2000),
      })
    ).status,
    400,
  );
  assert.equal(state.messages.length + state.lookups.length, 0);
});

test("only a correct inbox code and its original cookie can reveal allowlisted fields once", async (t) => {
  const { post, issue, sqlite, state } = fixture(t);
  const issued = await issue();
  assert.equal(state.lookups.length, 0);
  const row = sqlite.prepare("SELECT * FROM lookup_challenges").get();
  assert.ok(!JSON.stringify(row).includes("192.0.2.12"));
  assert.ok(!JSON.stringify(row).includes("example.invalid"));
  assert.notEqual(row.otp_tag, issued.code);
  assert.ok(!issued.cookie.includes("example.invalid"));
  assert.equal((await post("verify", { code: issued.code })).status, 400);
  const [name, value] = issued.cookie.split("=");
  const tampered = name + "=" + (value[0] === "a" ? "b" : "a") + value.slice(1);
  assert.equal(
    (await post("verify", { code: issued.code }, tampered)).status,
    400,
  );
  assert.equal(
    (
      await post(
        "verify",
        { code: issued.code },
        issued.cookie + "; " + issued.cookie,
      )
    ).status,
    400,
  );
  const wrong = issued.code === "000000" ? "000001" : "000000";
  assert.equal(
    (await post("verify", { code: wrong }, issued.cookie)).status,
    400,
  );
  assert.equal(state.lookups.length, 0);
  const concurrent = await Promise.all(
    [1, 2, 3].map(() =>
      post(
        "verify",
        { code: issued.code, email: "ignored@example.org" },
        issued.cookie,
      ),
    ),
  );
  assert.deepEqual(concurrent.map((r) => r.status).sort(), [200, 400, 400]);
  const good = concurrent.find((r) => r.ok);
  assert.deepEqual(await good.json(), {
    breaches: [sample],
    exposedFields: ["Email addresses", "Usernames"],
  });
  assert.match(good.headers.get("set-cookie"), /Max-Age=0/);
  assert.equal(state.lookups.length, 1);
  const hash = createHash("sha256")
    .update("owner+tag@example.invalid")
    .digest("hex")
    .slice(0, 24);
  assert.equal(
    state.lookups[0],
    "https://leakcheck.io/api/public?check=" + hash,
  );
});

test("expiry, five wrong attempts, daily cleanup, and concurrent recipient quotas", async (t) => {
  const { issue, post, state, env, sqlite } = fixture(t);
  const at = Date.now();
  const tick = t.mock.method(Date, "now", () => at);
  const one = await issue();
  const wrong = one.code === "000000" ? "111111" : "000000";
  for (let i = 0; i < 5; i++)
    assert.equal(
      (await post("verify", { code: wrong }, one.cookie)).status,
      400,
    );
  assert.equal(
    (await post("verify", { code: one.code }, one.cookie)).status,
    400,
  );
  const expired = await issue();
  tick.mock.mockImplementation(() => at + 600_000);
  assert.equal(
    (await post("verify", { code: expired.code }, expired.cookie)).status,
    400,
  );
  const crowd = await Promise.all(
    Array.from({ length: 4 }, (_, i) =>
      post("start", { email: "OWNER+tag@example.invalid" }, "", {
        "CF-Connecting-IP": "192.0.2." + i,
      }),
    ),
  );
  assert.deepEqual(crowd.map((r) => r.status).sort(), [202, 429, 429, 429]);
  assert.equal(state.messages.length, 3);
  assert.equal(state.lookups.length, 0);
  tick.mock.mockImplementation(() => at + 2 * 86400_000);
  await worker.scheduled({}, env);
  assert.equal(
    sqlite.prepare("SELECT COUNT(*) AS n FROM lookup_challenges").get().n,
    0,
  );
});

test("IP and global budgets bound email sends across different recipients", async (t) => {
  const { post, state, sqlite } = fixture(t);
  for (let i = 0; i < 12; i++)
    assert.equal(
      (await post("start", { email: "fixture" + i + "@example.invalid" }))
        .status,
      202,
    );
  assert.equal(
    (await post("start", { email: "extra@example.invalid" })).status,
    429,
  );
  const insert = sqlite.prepare(
    "INSERT INTO lookup_challenges (id,email_tag,ip_tag,issued_at) VALUES (?,?,?,?)",
  );
  for (let i = 12; i < 100; i++)
    insert.run(
      "fixture-id-" + i,
      "fixture-email-" + i,
      "fixture-ip-" + i,
      Math.floor(Date.now() / 1000),
    );
  assert.equal(
    (
      await post("start", { email: "new@example.invalid" }, "", {
        "CF-Connecting-IP": "198.51.100.5",
      })
    ).status,
    429,
  );
  assert.equal(state.messages.length, 12);
});

test("shared provider gate rejects a concurrent lookup without consuming its valid OTP", async (t) => {
  const { post, issue, state, sqlite } = fixture(t);
  const proofs = [
    await issue("one@example.invalid"),
    await issue("two@example.invalid"),
  ];
  const responses = await Promise.all(
    proofs.map((proof) => post("verify", { code: proof.code }, proof.cookie)),
  );
  assert.deepEqual(responses.map((r) => r.status).sort(), [200, 429]);
  assert.equal(state.lookups.length, 1);
  const blocked = responses.findIndex((r) => r.status === 429);
  assert.deepEqual(await responses[blocked].json(), {
    error: "rate_limited",
    retryCode: true,
  });
  assert.equal(responses[blocked].headers.get("Retry-After"), "1");
  sqlite.exec(
    "UPDATE lookup_challenges SET consumed_at=consumed_at-2000 WHERE consumed_at IS NOT NULL",
  );
  const proof = proofs[blocked];
  assert.equal(
    (await post("verify", { code: proof.code }, proof.cookie)).status,
    200,
  );
  assert.equal(state.lookups.length, 2);
});

test("documented zero and observed synthetic no-match, upstream failures and malformed replies are distinct", async (t) => {
  const { post, issue, state, sqlite } = fixture(t);
  state.deliveryStatus = 401;
  const failedSend = await post("start", {
    email: "mailer-error@example.invalid",
  });
  assert.equal(failedSend.status, 503);
  assert.equal(failedSend.headers.has("Set-Cookie"), false);
  state.deliveryStatus = 200;
  const cases = [
    [200, { success: false, error: "Not found" }, 200],
    [200, { success: true, found: 0 }, 200],
    [200, { success: false, error: "Invalid query" }, 503],
    [404, { success: false, error: "endpoint unavailable" }, 503],
    [429, {}, 429],
    [403, {}, 503],
    [200, { success: true, found: 1, sources: [] }, 503],
    [
      200,
      {
        success: true,
        found: 2,
        sources: [{ name: "Fixture breach", date: null }],
        fields: ["unexpected_token"],
      },
      200,
    ],
    [200, {}, 503],
  ];
  for (const [i, [upstream, payload, http]] of cases.entries()) {
    // Advance the database's simulated provider slot while keeping execution fast.
    sqlite.exec(
      "UPDATE lookup_challenges SET consumed_at=consumed_at-2000 WHERE consumed_at IS NOT NULL",
    );
    const issued = await issue("fixture" + i + "@example.invalid");
    state.upstreamStatus = upstream;
    state.records = payload;
    if (i === 8) state.transportError = true;
    const response = await post("verify", { code: issued.code }, issued.cookie);
    assert.equal(response.status, http);
    const body = await response.json();
    if (i < 2) assert.deepEqual(body, { breaches: [], exposedFields: [] });
    else if (i === 7)
      assert.deepEqual(body, {
        breaches: [{ name: "Fixture breach", date: "", classes: [] }],
        exposedFields: ["Other personal information"],
      });
    else assert.ok(!Object.hasOwn(body, "breaches"));
    if (upstream === 429)
      assert.equal(response.headers.get("Retry-After"), "42");
    assert.equal(
      (await post("verify", { code: issued.code }, issued.cookie)).status,
      400,
    );
  }
});

test("redirects from each external service fail closed", async (t) => {
  const { post, get, issue, state } = fixture(t);
  state.passwordStatus = 302;
  assert.equal((await get("/api/password-range/ABCDE")).status, 503);
  state.deliveryStatus = 307;
  assert.equal(
    (await post("start", { email: "owner@example.invalid" })).status,
    503,
  );
  state.deliveryStatus = 200;
  const proof = await issue();
  state.upstreamStatus = 308;
  const result = await post("verify", { code: proof.code }, proof.cookie);
  assert.equal(result.status, 503);
  assert.equal(result.headers.has("location"), false);
});

test("workerd serves successful ranges and rejects upstream redirects on the deployed compatibility date", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "breached-workerd-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const worker = new URL("../consumer-worker/index.mjs", import.meta.url);
  await copyFile(worker, join(dir, "index.mjs"));
  const configSource = await readFile(
    new URL("../cloudflare.config.ts", import.meta.url),
    "utf8",
  );
  const date = configSource.match(
    /compatibilityDate:\s*"([0-9]{4}-[0-9]{2}-[0-9]{2})"/,
  )?.[1];
  assert.ok(date, "expected a pinned compatibility date in Cloudflare config");
  await writeFile(
    join(dir, "config.capnp"),
    `using Workerd = import "/workerd/workerd.capnp";
 const config :Workerd.Config = (services = [
   (name="portal",worker=(compatibilityDate="${date}",globalOutbound="fixture",modules=[
      (name="check.mjs",esModule=embed "check.mjs"),(name="index.mjs",esModule=embed "index.mjs")])),
   (name="fixture",worker=(compatibilityDate="${date}",modules=[(name="mock.mjs",esModule=embed "mock.mjs")]))
 ]);`,
  );
  await writeFile(
    join(dir, "mock.mjs"),
    `export default {
   fetch(request) {
     if(request.url === "https://redirect.invalid/disallowed") return new Response("B".repeat(35)+":1");
     if(request.headers.get("Add-Padding") !== "true") throw new Error("missing padding");
     if(request.url === "https://api.pwnedpasswords.com/range/00000") return new Response("A".repeat(35)+":1");
     if(request.url === "https://api.pwnedpasswords.com/range/00001") return Response.redirect("https://redirect.invalid/disallowed",307);
     throw new Error("unexpected upstream target");
   }
 };`,
  );
  await writeFile(
    join(dir, "check.mjs"),
    `import portal from "./index.mjs";
 export default {async test(){
   const call=prefix=>portal.fetch(new Request("https://breached.cyberzro.com/api/password-range/"+prefix),{});
   const good=await call("00000");
   if(good.status!==200 || await good.text()!=="A".repeat(35)+":1") throw new Error("native range lookup failed");
   const redirect=await call("00001");
   if(redirect.status!==503 || redirect.headers.has("location")) throw new Error("upstream redirect was accepted");
 }};`,
  );
  const runtime = createRequire(import.meta.url).resolve("workerd/bin/workerd");
  await promisify(execFile)(runtime, ["test", join(dir, "config.capnp")], {
    timeout: 20_000,
  });
});
