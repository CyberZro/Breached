import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";

const require = createRequire(new URL("../web/package.json", import.meta.url));
const { chromium } = require("playwright-core");
const files = new Map([
  ["/", ["index.html", "text/html"]],
  ["/styles.css", ["styles.css", "text/css"]],
  ["/app.mjs", ["app.mjs", "text/javascript"]],
]);
const assets = new Map(
  await Promise.all(
    Array.from(files, async ([route, [name, mime]]) => [
      route,
      [await readFile(new URL("../consumer/" + name, import.meta.url)), mime],
    ]),
  ),
);
const server = createServer((req, res) => {
  const asset = req.method === "GET" && assets.get(req.url);
  if (!asset) {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, {
    "Content-Type": asset[1],
    "Content-Security-Policy": "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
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
const providerRequests = [];
const unexpected = [];
const evidence = process.env.CONSUMER_EVIDENCE_DIR;
let variant = "match";

async function open(width) {
  const context = await browser.newContext({
    viewport: { width, height: 950 },
    acceptDownloads: true,
    permissions: ["clipboard-read", "clipboard-write"],
  });
  await context.route("**/*", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin === base) return route.continue();
    if (url.origin !== "https://api.pwnedpasswords.com") {
      unexpected.push(url.origin);
      return route.abort();
    }
    providerRequests.push({
      url: request.url(),
      method: request.method(),
      headers: await request.allHeaders(),
      body: request.postData(),
    });
    let body;
    if (variant === "match") body = suffix + ":7\r\n" + other + ":0\r\n";
    if (variant === "padded") body = suffix + ":0\r\n" + other + ":7";
    if (variant === "malformed") body = other + ":9\ninvalid range row";
    if (variant === "duplicate") body = other + ":9\n" + other + ":0";
    if (variant === "empty") body = suffix + ":0";
    return route.fulfill({
      status: variant === "failure" ? 429 : 200,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "Add-Padding",
        "Content-Type": "text/plain",
      },
      body: body ?? "unavailable",
    });
  });
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(error));
  const response = await page.goto(base);
  assert.equal(response.status(), 200);
  assert.equal(response.headers()["referrer-policy"], "no-referrer");
  assert.match(
    response.headers()["content-security-policy"],
    /frame-ancestors 'none'/,
  );
  await page.getByRole("heading", { level: 1 }).waitFor();
  return { page, context, errors };
}

async function textHas(page, selector, text) {
  await page.locator(selector).filter({ hasText: text }).waitFor();
}
try {
  const { page, context, errors } = await open(1440);
  assert.equal(providerRequests.length, 0);
  assert.equal(
    await page.getByRole("heading", { name: "What can be exposed?" }).count(),
    1,
  );
  const email = page.getByRole("link", { name: "Open email breach check" });
  assert.equal(await email.getAttribute("href"), "https://haveibeenpwned.com/");
  assert.match(await email.getAttribute("rel"), /noreferrer/);
  assert.equal(await page.locator("input[type=email]").count(), 0);
  if (evidence) {
    await mkdir(evidence, { recursive: true });
    await page.screenshot({ path: join(evidence, "consumer-desktop.png") });
  }
  await page.getByRole("link", { name: "Check my exposure" }).click();
  assert.equal(new URL(page.url()).hash, "#check");

  const password = page.getByLabel("Password to check");
  const check = page.getByRole("button", { name: "Check privately" });
  await password.fill(synthetic);
  assert.equal(providerRequests.length, 0, "typing sent a request");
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
  assert.equal(providerRequests.length, 6);
  for (const request of providerRequests) {
    assert.equal(request.url, "https://api.pwnedpasswords.com/range/" + prefix);
    assert.equal(request.method, "GET");
    assert.equal(request.headers["add-padding"], "true");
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
    "PASS private password check sends only five hash characters, uses padding, ignores padding hits and fails closed",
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
  assert.equal(await page.locator("img").count(), 0);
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
    providerRequests.length,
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
  assert.equal(await page.locator("#protect-email").getAttribute("open"), "");
  assert.equal(
    await page
      .locator("#protect-email summary")
      .evaluate((element) => document.activeElement === element),
    true,
  );
  assert.equal(
    await page.getByText("U.S. identity theft recovery guide").count(),
    1,
  );
  assert.deepEqual(errors, []);
  await context.close();

  for (const width of [320, 390]) {
    const mobile = await open(width);
    const scrollWidth = await mobile.page.evaluate(
      () => document.documentElement.scrollWidth,
    );
    assert.ok(scrollWidth <= width, "horizontal overflow at " + width + "px");
    if (width === 390 && evidence) {
      await mobile.page.screenshot({
        path: join(evidence, "consumer-mobile.png"),
      });
    }
    assert.deepEqual(mobile.errors, []);
    await mobile.context.close();
  }
  assert.deepEqual(unexpected, []);
  console.log(
    "PASS official email handoff, focused guides, narrow screens and no other outbound requests",
  );
  console.log("PASS consumer browser gate");
} finally {
  await browser.close();
  await new Promise((resolve) => server.close(resolve));
}
