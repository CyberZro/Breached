# Breached consumer portal

The consumer portal puts three actions first. Visitors can check known exposure, prepare a personal-data deletion request, and follow recovery steps for the kind of data involved. Its static site lives in `consumer/` and is intended for a separate origin from the authenticated staff desk.

| Visitor goal | Available in this release |
| --- | --- |
| Check an email address and learn what was exposed | The portal opens Have I Been Pwned directly. Visitors enter their own address there and read the known breach and data categories returned by that service. A separate link opens its notification enrollment. The example report on the portal is illustrative. |
| Check a password | Web Crypto computes the lookup hash in the browser after the visitor submits the form. The request sends the first five hexadecimal characters to Pwned Passwords with `Add-Padding: true`. The browser compares suffixes and ignores zero-count padding. Results distinguish a positive match, no match in that dataset, and an unavailable check. |
| Request deletion or opt out | Visitors choose the organization and categories, optionally attach a public listing URL, then review, edit, copy or download a plain-text request. They submit it to the organization's verified privacy channel. |
| Secure accounts and reduce future exposure | Guides cover unique passwords, password managers, passkeys, mailbox controls, phishing, bank or identity-theft response, email aliases, people-search opt-outs and privacy settings. |

## Coverage and data handling

A negative result covers the source consulted. Unreported leaks and unsupported sources remain unknown. The portal displays data categories and password match status. It does not republish leaked records or expose raw credentials, payment details, addresses, or other people's personal information.

The portal has no API, account creation, analytics or browser-storage feature. Passwords and drafts stay in the active page. The password field clears on submit. The external password service receives a hash prefix and ordinary connection metadata such as the IP address. The provider request omits cookies, referrer and credentials, rejects redirects and times out. The email check and optional email alerts open the provider without passing an email address from Breached. The deletion tool makes no network request and has no delivery or ongoing tracking.

Listing links must use HTTPS and omit embedded credentials, query strings and fragments. Verify the link is public before including it. Keep private sharing links and identity documents out of drafts. Store downloaded drafts appropriately. Verify a company’s identity and deletion channel before contacting it. [Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords) · [Breach notifications](https://haveibeenpwned.com/NotifyMe) · [FTC guide to people-search opt-outs](https://consumer.ftc.gov/articles/what-know-about-people-search-sites-sell-your-information)

## Run and verify

Serve the portal directory from a loopback address to review it locally.

```sh
python3 -m http.server 4173 --bind 127.0.0.1 --directory consumer
```

The Playwright test reuses the locked browser test dependency. It starts its own ephemeral loopback server. Set `CHROMIUM_BIN` if needed.

```sh
npm --prefix web ci --no-audit --no-fund
node tools/check_consumer.mjs
```

**Technical review.** Chromium checked known matches, padded decoys, malformed or duplicate entries, empty data, unavailable results and the official email handoff using fixture responses. A separate HTTPS request using a fixed synthetic prefix confirmed the external Pwned Passwords endpoint supports CORS, padding and the expected format. Cloud Chromium could not establish a trusted connection through the workspace proxy, so a live browser check on the deployment remains open.

**Adversarial review.** The browser test inspected the request URL, headers and body, verified the password input clears, checked browser storage, and confirmed that deletion and guidance actions made no outbound requests. A request containing HTML stays inert in the editable text draft. URL queries and fragments fail validation.

**Acceptance review.** The test exercised password results, deletion draft generation, copying and a native browser download, keyboard focus and mobile widths of 320 and 390 pixels. [Test output](../eval/results/consumer/fixture.txt) · [Desktop](../eval/results/consumer/consumer-desktop.png) · [Mobile](../eval/results/consumer/consumer-mobile.png) · [Deletion draft](../eval/results/consumer/consumer-deletion-draft.png)

## Live release

Publish the contents of `consumer/` on a separate HTTPS origin. Expose only the HTML, CSS and JavaScript assets. Serve modules with a JavaScript MIME type and add these headers to the site. The HTML also carries a CSP and referrer policy for local review.

```text
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src https://api.pwnedpasswords.com; form-action 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
Permissions-Policy: camera=(), microphone=(), geolocation=()
```

Run the browser checks against the chosen deployment before publishing its link. Live deployment is separate from the staff desk’s staging gate. In-app personal breach results would also require an approved provider integration and verified ownership of the submitted identifier. Managed deletion delivery would require verified destinations and separate authorization to send personal information.
