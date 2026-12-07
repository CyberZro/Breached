import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { publicFiles } from "./consumer_assets.mjs";

const require = createRequire(new URL("../web/package.json", import.meta.url));
const { chromium } = require("playwright-core");
const siteDir =
  process.env.CONSUMER_SITE_DIR ||
  fileURLToPath(new URL("../consumer/", import.meta.url));
const assets = new Map(
  await Promise.all(
    Array.from(publicFiles, async ([name, mime]) => [
      name === "index.html" ? "/" : "/" + name,
      [await readFile(join(siteDir, name)), mime],
    ]),
  ),
);
assets.set("/index.html", assets.get("/"));
const releaseHeaders = new Map();
let currentHeaders;
for (const line of (await readFile(join(siteDir, "_headers"), "utf8")).split(
  /\r?\n/,
)) {
  if (!line.trim() || line.trimStart().startsWith("#")) continue;
  if (line.startsWith("/")) {
    currentHeaders = {};
    releaseHeaders.set(line.trim(), currentHeaders);
  } else {
    const header = /^\s+([\w-]+):\s*(.+)$/.exec(line);
    assert.ok(header && currentHeaders, "invalid Cloudflare header rule");
    currentHeaders[header[1].toLowerCase()] = header[2].trim();
  }
}
const globalHeaders = releaseHeaders.get("/*");
assert.equal(
  globalHeaders?.["content-security-policy"],
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'",
);
assert.equal(globalHeaders["referrer-policy"], "no-referrer");
assert.equal(globalHeaders["x-content-type-options"], "nosniff");
assert.equal(
  globalHeaders["permissions-policy"],
  "camera=(), microphone=(), geolocation=()",
);
for (const route of ["/", "/index.html"]) {
  assert.match(
    releaseHeaders.get(route)?.["cache-control"] || "",
    /(?:^|,\s*)no-transform(?:,|$)/,
  );
}
console.log(
  "PASS Cloudflare privacy headers including both HTML no-transform rules",
);
const server = createServer((req, res) => {
  const asset = req.method === "GET" && assets.get(req.url);
  if (!asset) {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, {
    "Content-Type": asset[1],
    ...globalHeaders,
    ...releaseHeaders.get(req.url),
  });
  res.end(asset[0]);
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const base = "http://127.0.0.1:" + server.address().port;
const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM_BIN || "/usr/bin/chromium",
  headless: true,
  args: ["--disable-background-networking", "--no-proxy-server"],
});
const synthetic =
  "Synthetic consumer regression " + String.fromCharCode(0x1f512);
const digest = createHash("sha1").update(synthetic).digest("hex").toUpperCase();
const prefix = digest.slice(0, 5);
const suffix = digest.slice(5);
const other = suffix === "A".repeat(35) ? "B".repeat(35) : "A".repeat(35);
const rangeRequests = [];
const testEmail = "consumer-fixture@example.test";
const testCode = "642705";
const testBreach = {
  name: 'Fixture service <img src="lookup-canary">',
  date: "2019-05",
  classes: [],
};
const otherBreach = { name: "Another fixture source", date: "", classes: [] };
const demoBreach = {
  name: "Synthetic example service",
  date: "2020-09",
  classes: [],
};
const unexpected = [];
const evidence = process.env.CONSUMER_EVIDENCE_DIR;
let variant = "match";

async function open(width, options = {}, hash = "", enabled = true) {
  const context = await browser.newContext({
    viewport: { width, height: 950 },
    acceptDownloads: true,
    permissions: ["clipboard-read", "clipboard-write"],
    ...options,
  });
  const lookup = { enabled, verify: "match", requests: [] };
  await context.route("**/*", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== base) {
      unexpected.push(url.origin);
      return route.abort();
    }
    const requestedUrl = decodeURIComponent(url.href);
    if (
      (url.pathname.startsWith("/api/") && url.search) ||
      requestedUrl.includes(testEmail) ||
      requestedUrl.includes(testCode)
    ) {
      unexpected.push("data in request URL");
      return route.abort();
    }
    if (!url.pathname.startsWith("/api/")) return route.continue();
    const record = {
      path: url.pathname,
      method: request.method(),
      headers: await request.allHeaders(),
      body: request.postData(),
    };
    if (url.pathname.startsWith("/api/password-range/")) {
      rangeRequests.push(record);
      let body;
      if (variant === "match") body = suffix + ":7\r\n" + other + ":0\r\n";
      if (variant === "padded") body = suffix + ":0\r\n" + other + ":7";
      if (variant === "malformed") body = other + ":9\ninvalid range row";
      if (variant === "duplicate") body = other + ":9\n" + other + ":0";
      if (variant === "empty") body = suffix + ":0";
      return route.fulfill({
        status: variant === "failure" ? 429 : 200,
        contentType: "text/plain",
        body: body ?? "unavailable",
      });
    }
    lookup.requests.push(record);
    if (url.pathname === "/api/lookup/status" && record.method === "GET")
      return route.fulfill({ json: { enabled: lookup.enabled } });
    if (url.pathname === "/api/lookup/example" && record.method === "GET")
      return route.fulfill({
        json: {
          example: true,
          breaches: [demoBreach],
          exposedFields: ["Email addresses"],
        },
      });
    if (
      lookup.enabled &&
      url.pathname === "/api/lookup/start" &&
      record.method === "POST"
    )
      return route.fulfill({
        status: 202,
        headers: {
          "Set-Cookie":
            "__Host-lookupFixture=browser-proof; Path=/; Secure; HttpOnly; SameSite=Strict",
        },
        json: { ok: true },
      });
    if (
      lookup.enabled &&
      url.pathname === "/api/lookup/verify" &&
      record.method === "POST"
    ) {
      if (lookup.verify === "expired")
        return route.fulfill({ status: 400, json: { error: "invalid_code" } });
      if (lookup.verify === "unavailable")
        return route.fulfill({ status: 503, json: { error: "unavailable" } });
      return route.fulfill({
        json:
          lookup.verify === "none"
            ? { breaches: [], exposedFields: [] }
            : {
                breaches: [testBreach, otherBreach],
                exposedFields: ["Email addresses", "Usernames"],
              },
      });
    }
    unexpected.push("unexpected API method or path");
    return route.abort();
  });
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(error));
  page.on("response", (response) => {
    if (
      response.url().startsWith(base + "/") &&
      !new URL(response.url()).pathname.startsWith("/api/") &&
      !response.ok()
    ) {
      errors.push(
        "Local asset returned " + response.status() + ": " + response.url(),
      );
    }
  });
  page.on("requestfailed", (request) => {
    if (request.url().startsWith(base + "/")) {
      errors.push("Local request failed: " + request.url());
    }
  });
  const response = await page.goto(base + hash);
  assert.equal(response.status(), 200);
  assert.equal(response.headers()["referrer-policy"], "no-referrer");
  assert.match(
    response.headers()["content-security-policy"],
    /frame-ancestors 'none'/,
  );
  await page.getByRole("heading", { level: 1 }).waitFor();
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
  const art = await page.locator("picture img").evaluate(async (image) => {
    await image.decode();
    return {
      width: image.naturalWidth,
      source: new URL(image.currentSrc).pathname,
    };
  });
  assert.ok(art.width > 0);
  if (width === 1440) assert.equal(art.source, "/art/fingerprint.webp");
  if (width === 390) assert.equal(art.source, "/art/fingerprint-mobile.webp");
  assert.ok(
    await page.evaluate(() =>
      performance
        .getEntriesByType("resource")
        .some(
          (entry) =>
            new URL(entry.name).pathname === "/type/instrument-serif.woff2",
        ),
    ),
    "self-hosted display font was not loaded",
  );
  return { page, context, errors, lookup };
}

async function textHas(page, selector, text) {
  await page.locator(selector).filter({ hasText: text }).waitFor();
}

const topics = [
  ["Email", "email"],
  ["Passwords", "passwords"],
  ["Personal info", "identity"],
];

function guide(page, id) {
  return page.locator("details:has(#protect-" + id + ")");
}

async function checkSelection(page, selected) {
  for (const [label, id] of topics) {
    const radio = page.getByRole("radio", { name: label, exact: true });
    const panel = page.locator("#exposure-" + id);
    assert.equal(
      await radio.isChecked(),
      id === selected,
      label + " selection",
    );
    assert.equal(
      await panel.isVisible(),
      id === selected,
      label + " explanation",
    );
    assert.equal(
      await panel.locator("a[data-topic]").getAttribute("href"),
      "#protect-" + id,
    );
  }
}

async function checkExplorer(page) {
  const first = page.getByRole("radio", { name: "Email", exact: true });
  await page.keyboard.press("Tab");
  assert.equal(
    await page.locator(":focus").getAttribute("href"),
    "#main",
    "skip link must be first",
  );
  for (let index = 0; index < 24; index++) {
    if (await first.evaluate((el) => el === document.activeElement)) break;
    await page.keyboard.press("Tab");
  }
  assert.ok(
    await first.evaluate((el) => el === document.activeElement),
    "tab to the exposure selector",
  );
  await checkSelection(page, "email");
  await page.keyboard.press("ArrowRight");
  await checkSelection(page, "passwords");
  await page.keyboard.press("ArrowRight");
  await checkSelection(page, "identity");
  if (evidence) {
    await page
      .locator("#explorer")
      .screenshot({ path: join(evidence, "consumer-explorer.png") });
  }
  await page.keyboard.press("ArrowRight");
  await checkSelection(page, "email");
  await page.keyboard.press("ArrowLeft");
  await checkSelection(page, "identity");
  await page.keyboard.press("Tab");
  assert.equal(
    await page.locator(":focus").getAttribute("href"),
    "#protect-identity",
  );
  await page.keyboard.press("Enter");
  assert.equal(new URL(page.url()).hash, "#protect-identity");
  assert.ok(
    await guide(page, "identity").evaluate(
      (el) => el.open && el.querySelector("summary") === document.activeElement,
    ),
  );
  assert.equal(rangeRequests.length, 0);
  console.log(
    "PASS exposure selector follows native keyboard navigation and focuses the selected recovery guide",
  );
}

async function checkRecovery(page) {
  const identity = guide(page, "identity");
  const password = guide(page, "passwords");
  const progress = identity.getByRole("status");
  await progress.filter({ hasText: /^0 of 3 steps done$/ }).waitFor();
  const first = identity.getByRole("checkbox").first();
  await first.focus();
  await page.keyboard.press("Space");
  assert.ok(await first.isChecked());
  await identity.locator("label.guide-step").nth(1).click();
  assert.equal(await progress.textContent(), "2 of 3 steps done");

  await page
    .getByRole("link", { name: "How to secure your passwords" })
    .click();
  assert.equal(
    await password.getByRole("status").textContent(),
    "0 of 3 steps done",
  );
  await password.getByRole("checkbox").first().check();
  assert.equal(
    await password.getByRole("status").textContent(),
    "1 of 3 steps done",
  );
  assert.equal(await progress.textContent(), "2 of 3 steps done");
  await page.goBack();
  assert.equal(new URL(page.url()).hash, "#protect-identity");
  await page.waitForFunction(
    () =>
      document
        .querySelector("#protect-identity")
        .closest("details")
        .querySelector("summary") === document.activeElement,
  );
  await password.locator("summary").click();
  if (evidence) {
    const clip = await page.locator("#protect").evaluate((section) => {
      const rect = section.getBoundingClientRect();
      return {
        x: 0,
        y: Math.floor(window.scrollY + rect.top),
        width: window.innerWidth,
        height: Math.ceil(rect.height),
      };
    });
    await page.screenshot({
      fullPage: true,
      clip,
      path: join(evidence, "consumer-recovery.png"),
    });
  }
  await page.reload();
  await identity.getByRole("checkbox").first().waitFor();
  assert.equal(await progress.textContent(), "0 of 3 steps done");
  assert.equal(await first.isChecked(), false);
  assert.equal(rangeRequests.length, 0);
  console.log(
    "PASS recovery steps support keyboard and label selection, independent progress, deep links and reset on reload",
  );
}

async function checkEmailLookup() {
  const disabled = await open(390, {}, "#check", false);
  const demo = disabled.page;
  await textHas(
    demo,
    "#lookup-status",
    "Personal email checks are currently unavailable",
  );
  assert.equal(await demo.locator("#lookup-email").isVisible(), false);
  assert.equal(await demo.locator("#lookup-email").isDisabled(), true);
  await demo.getByRole("button", { name: "View example results" }).click();
  await demo.getByRole("heading", { name: "Example breach results" }).waitFor();
  await textHas(demo, "#lookup-results", demoBreach.name);
  await textHas(demo, "#lookup-fields", "Email addresses");
  await demo.getByRole("link", { name: "Powered by LeakCheck" }).waitFor();
  if (evidence) {
    await demo.locator("article:has(#lookup-results)").screenshot({
      path: join(evidence, "consumer-email-results.png"),
    });
  }
  assert.deepEqual(
    disabled.lookup.requests.map((r) => [r.method, r.path, r.body]),
    [
      ["GET", "/api/lookup/status", null],
      ["GET", "/api/lookup/example", null],
    ],
  );
  assert.deepEqual(disabled.errors, []);
  await disabled.context.close();

  for (const scenario of ["match", "none", "expired", "unavailable"]) {
    const { page, context, errors, lookup } = await open(390, {}, "#check");
    lookup.verify = scenario;
    const address = page.getByLabel("Your email address", { exact: true });
    const code = page.getByLabel("Verification code", { exact: true });
    const initialUrl = page.url();
    await address.fill(testEmail);
    assert.deepEqual(
      lookup.requests.map((r) => r.path),
      ["/api/lookup/status"],
    );
    assert.equal(await code.isVisible(), false);
    await page.getByRole("button", { name: "Send verification code" }).click();
    await code.waitFor();
    assert.equal(await address.inputValue(), "");
    assert.equal(await page.locator("#lookup-results").isVisible(), false);
    assert.equal(
      await page.getByText(testBreach.name, { exact: true }).count(),
      0,
    );
    await code.fill(testCode);
    assert.deepEqual(
      lookup.requests.map((r) => r.path),
      ["/api/lookup/status", "/api/lookup/start"],
    );
    await page.getByRole("button", { name: "Check my breaches" }).click();

    if (scenario === "match") {
      await page
        .getByRole("heading", { name: "Your breach results" })
        .waitFor();
      await textHas(page, "#lookup-results", testBreach.name);
      await textHas(page, "#lookup-list", otherBreach.name);
      assert.equal(
        await page.locator("#lookup-list time").getAttribute("datetime"),
        "2019-05",
      );
      await textHas(page, "#lookup-fields", "Usernames");
      assert.doesNotMatch(
        await page.locator("#lookup-list").textContent(),
        /Usernames|Email addresses/,
      );
      assert.equal(await page.locator("#lookup-results img").count(), 0);
      const targets = await page
        .locator("#lookup-results a")
        .evaluateAll((links) => links.map((link) => link.href));
      assert.ok(
        targets.every(
          (target) =>
            new URL(target).origin === base ||
            target === "https://leakcheck.io/",
        ),
      );
      const source = page.getByRole("link", { name: "Powered by LeakCheck" });
      assert.equal(await source.isVisible(), true);
      assert.equal(await source.getAttribute("href"), "https://leakcheck.io/");
    } else if (scenario === "none") {
      await textHas(page, "#lookup-results", /no known breaches/i);
    } else {
      await textHas(
        page,
        "#lookup-status",
        scenario === "expired"
          ? /code did not verify/i
          : /lookup is unavailable/i,
      );
      assert.equal(
        await page.getByText(/no known breaches/i).isVisible(),
        false,
      );
      assert.equal(
        await page.getByText(testBreach.name, { exact: true }).isVisible(),
        false,
      );
    }

    assert.equal(await code.inputValue(), "");
    assert.match(
      lookup.requests.at(-1).headers.cookie || "",
      /__Host-lookupFixture=browser-proof/,
    );
    assert.equal(await page.evaluate(() => document.cookie), "");
    assert.equal(page.url(), initialUrl);
    assert.equal(context.pages().length, 1, "lookup must remain on the portal");
    assert.deepEqual(
      lookup.requests.map((r) => [
        r.method,
        r.path,
        r.body && JSON.parse(r.body),
      ]),
      [
        ["GET", "/api/lookup/status", null],
        ["POST", "/api/lookup/start", { email: testEmail }],
        ["POST", "/api/lookup/verify", { code: testCode }],
      ],
    );
    assert.deepEqual(
      await page.evaluate(() => [localStorage.length, sessionStorage.length]),
      [0, 0],
    );
    for (const cookie of await context.cookies()) {
      assert.ok(
        !cookie.value.includes(testEmail) && !cookie.value.includes(testCode),
      );
    }
    if (scenario === "match") {
      await page.getByRole("button", { name: "Clear results" }).click();
      assert.equal(await page.locator("#lookup-results").isVisible(), false);
      assert.equal(
        await page.getByText(testBreach.name, { exact: true }).count(),
        0,
      );
    }
    assert.deepEqual(errors, []);
    await context.close();
  }
  console.log(
    "PASS email checks stay on-site, verify before showing results, distinguish no matches from errors and display inert breach data",
  );
}

try {
  const { page, context, errors } = await open(1440);
  assert.equal(rangeRequests.length, 0);
  assert.equal(
    await page.getByRole("heading", { name: "What can be exposed?" }).count(),
    1,
  );
  if (evidence) {
    await mkdir(evidence, { recursive: true });
    await page.screenshot({ path: join(evidence, "consumer-desktop.png") });
  }
  await checkExplorer(page);
  await checkRecovery(page);
  await page.getByRole("link", { name: "Check my exposure" }).click();
  assert.equal(new URL(page.url()).hash, "#check");

  await checkEmailLookup();
  const password = page.getByLabel("Password to check");
  const check = page.getByRole("button", { name: "Check privately" });
  await password.fill(synthetic);
  assert.equal(rangeRequests.length, 0, "typing sent a request");
  await check.click();
  await textHas(page, "#password-status", "Found in known leaks");
  assert.equal(await password.inputValue(), "");
  variant = "padded";
  await password.fill(synthetic);
  await check.click();
  await textHas(
    page,
    "#password-status",
    "No match in the known password dataset",
  );
  for (variant of ["malformed", "duplicate", "empty", "failure"]) {
    await password.fill(synthetic);
    await check.click();
    await textHas(page, "#password-status", "No result was returned");
  }
  assert.equal(rangeRequests.length, 6);
  for (const request of rangeRequests) {
    assert.equal(request.path, "/api/password-range/" + prefix);
    assert.equal(request.method, "GET");
    assert.equal(request.body, null);
    assert.ok(
      !request.headers.referer &&
        !request.headers.cookie &&
        !request.headers.authorization,
    );
    assert.ok(!JSON.stringify(request).includes(synthetic));
    assert.ok(!JSON.stringify(request).includes(suffix));
  }
  const browserState = await page.evaluate(() => [
    localStorage.length,
    sessionStorage.length,
    document.cookie,
  ]);
  assert.deepEqual(browserState, [0, 0, ""]);
  assert.deepEqual(await context.cookies(), []);
  console.log(
    "PASS private password check sends only five hash characters to the same origin, ignores padding hits and fails closed",
  );

  const company = page.getByLabel("Company or website");
  const listing = page.getByLabel("Link to the listing");
  const build = page.getByRole("button", { name: "Create request draft" });
  const draft = page.getByLabel("Draft text");
  await company.fill("Fixture company <img src=canary>");
  await listing.fill("https://example.test/listing?token=private");
  await build.click();
  await textHas(page, "#request-status", "without a query or fragment");
  assert.equal(await draft.isEnabled(), false);
  await listing.fill("https://example.test/listing/123");
  await page.getByLabel("Home address").check();
  await build.click();
  await textHas(page, "#request-status", "ready to review");
  assert.equal(await draft.evaluate((element) => element.scrollTop), 0);
  const text = await draft.inputValue();
  assert.match(text, /Fixture company <img src=canary>/);
  assert.match(text, /https:\/\/example\.test\/listing\/123/);
  assert.match(text, /- Home address/);
  assert.doesNotMatch(text, /token=private/);
  assert.equal(await page.locator('img[src="canary"]').count(), 0);
  await draft.fill(text + "\n[Fixture note]");
  await page.getByRole("button", { name: "Copy draft" }).click();
  await textHas(page, "#draft-status", "Draft copied");
  assert.match(
    await page.evaluate(() => navigator.clipboard.readText()),
    /\[Fixture note\]/,
  );
  const downloading = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download text" }).click();
  const downloaded = await downloading;
  assert.equal(
    downloaded.suggestedFilename(),
    "personal-data-deletion-request.txt",
  );
  assert.match(
    await readFile(await downloaded.path(), "utf8"),
    /\[Fixture note\]/,
  );
  if (evidence) {
    await company.fill("Example Services");
    await build.click();
    assert.match(await draft.inputValue(), /Example Services privacy team/);
    await page
      .locator("#remove")
      .screenshot({ path: join(evidence, "consumer-deletion-draft.png") });
  }
  await page.getByRole("button", { name: "Clear" }).click();
  assert.equal(await draft.inputValue(), "");
  assert.equal(await draft.isEnabled(), false);
  assert.equal(
    rangeRequests.length,
    6,
    "a deletion action made an outbound request",
  );
  console.log(
    "PASS deletion draft validates public links, preserves editable text and copies or downloads without delivery",
  );

  await page
    .getByRole("link", {
      name: "What to do with email and personal data results",
    })
    .click();
  assert.equal(await guide(page, "email").getAttribute("open"), "");
  assert.equal(
    await guide(page, "email")
      .locator("summary")
      .evaluate((element) => document.activeElement === element),
    true,
  );
  assert.equal(
    await page.getByText("U.S. identity theft recovery guide").count(),
    1,
  );
  assert.deepEqual(errors, []);
  await context.close();

  for (const width of [320, 390, 768, 1024]) {
    const mobile = await open(width, { reducedMotion: "reduce" });
    if (width === 390 && evidence) {
      await mobile.page.screenshot({
        path: join(evidence, "consumer-mobile.png"),
      });
    }
    await mobile.page
      .getByRole("link", { name: "Explore exposure types" })
      .click();
    assert.equal(new URL(mobile.page.url()).hash, "#explorer");
    await mobile.page
      .locator("#explorer label")
      .filter({ hasText: "Personal info" })
      .click();
    await checkSelection(mobile.page, "identity");
    const scrollWidth = await mobile.page.evaluate(
      () => document.documentElement.scrollWidth,
    );
    assert.ok(scrollWidth <= width, "horizontal overflow at " + width + "px");
    const nav = mobile.page.getByRole("navigation", { name: "Main" });
    for (const target of ["#check", "#remove", "#protect"]) {
      const link = nav.locator('a[href="' + target + '"]');
      assert.ok(await link.isVisible(), "primary navigation at " + width);
      await link.click();
      assert.equal(new URL(mobile.page.url()).hash, target);
    }
    const reduced = await mobile.page.evaluate(() => {
      const root = getComputedStyle(document.documentElement);
      const nodes = document.querySelectorAll("#explorer, #explorer *");
      return (
        root.scrollBehavior !== "smooth" &&
        Array.from(nodes).every((node) => {
          const style = getComputedStyle(node);
          return [style.animationDuration, style.transitionDuration].every(
            (value) =>
              value.split(",").every((time) => parseFloat(time) <= 0.001),
          );
        })
      );
    });
    assert.ok(
      reduced,
      "reduced motion must remove explorer animations and smooth scrolling",
    );
    assert.deepEqual(mobile.errors, []);
    await mobile.context.close();
  }
  const fallback = await open(390, { javaScriptEnabled: false });
  assert.equal(
    await fallback.page.locator("#explorer .explorer-choices").isVisible(),
    false,
  );
  for (const [, id] of topics) {
    assert.ok(
      await fallback.page.locator("#exposure-" + id + " a").isVisible(),
    );
  }
  await fallback.page.locator("#exposure-identity a").click();
  const fallbackGuide = guide(fallback.page, "identity");
  await fallbackGuide.locator("li").first().waitFor();
  assert.equal(await fallbackGuide.getAttribute("open"), "");
  assert.equal(
    await fallbackGuide.locator('input[type="checkbox"]').count(),
    0,
  );
  await fallback.page.reload();
  await fallbackGuide.locator("li").first().waitFor();
  assert.deepEqual(fallback.errors, []);
  await fallback.context.close();
  const direct = await open(390, {}, "#protect-email");
  const inbox = guide(direct.page, "email");
  await inbox.getByRole("checkbox").first().waitFor();
  assert.equal(await inbox.getAttribute("open"), "");
  assert.ok(
    await inbox
      .locator("summary")
      .evaluate((el) => el === document.activeElement),
  );
  assert.deepEqual(direct.errors, []);
  await direct.context.close();
  assert.equal(
    rangeRequests.length,
    6,
    "browsing and keyboard navigation must remain local",
  );
  console.log(
    "PASS responsive artwork, local font, primary navigation, reduced motion and no-JavaScript reading",
  );
  assert.deepEqual(unexpected, []);
  console.log(
    "PASS on-site lookup, focused guides, narrow screens and no off-site requests",
  );
  console.log("PASS consumer browser gate");
} finally {
  await browser.close();
  await new Promise((resolve) => server.close(resolve));
}
