# Breached consumer portal

The consumer portal runs on a dedicated Cloudflare Worker. It serves the public site from `consumer/` and same-origin requests under `/api/` from `consumer-worker/index.mjs`. [Live portal](https://breached.cyberzro.com/)

| Visitor goal | How it works |
| --- | --- |
| Check my email | Request a code, verify it in the same browser, and view results on Breached. Before email delivery is configured, a labeled fictional example is available and the site disables address entry. |
| Understand what was exposed | LeakCheck Public returns known breach sources, approximate dates and categories across the matches. A mention of usernames describes a data category. The portal accepts a verified email address for personal lookups. |
| Check a password | The browser computes the hash and sends five hexadecimal characters to the Breached Worker. The Worker fetches a padded range from Pwned Passwords. The browser compares the remaining characters locally and ignores padding. |
| Request deletion | Select an organization and data categories, then edit, copy or download the draft. The visitor chooses when to send it through the organization's verified privacy channel. |
| Secure accounts | Follow the recovery guide for the exposed category. Checklist marks stay on the page until reload. |

## Visual design

The cover pairs an original cobalt-glass fingerprint with Instrument Serif italic. The exposure selector uses one highlighted choice on a dark surface. The removal tool presents the form beside an editable letter, and recovery guides show a checkbox for each action. The design honors reduced motion and keeps a separate keyboard-focus outline in forced colors.

Taste, Website Design and Impeccable informed layout and legibility. Gradient Maker supplied the image fallback and letter gradients. AI Graphic Design informed the artwork direction, and ImageGen produced the original illustration. Framer’s guidance informed reduced motion and focus order. OpenArt model discovery was available, Superdesign's CLI required sign-in, and Mobbin's reference library required a paid plan. NVIDIA's skill catalog had no matching browser design skill. [Framer accessibility guidance](https://www.framer.com/help/articles/reduced-motion-settings/) · [Instrument Serif license](../consumer/type/OFL.txt)

## Providers and privacy

The visitors' browser performs all checks on the Breached origin. After inbox verification, the Worker transmits a truncated SHA-256 hash of the normalized address to LeakCheck Public, which permits free commercial use with visible attribution. The hash is a stable identifier and can be matched to a guessed address. Results show sources and aggregate field categories. A clean result covers only this provider's known records. Breached does not build a database of leaked records. [Powered by LeakCheck](https://leakcheck.io/) · [Public API and terms](https://docs.leakcheck.io/public-api/lookup) · [Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords)

Resend receives the email address to deliver a verification code. The browser keeps an encrypted, host-only, HttpOnly challenge cookie for up to ten minutes. D1 stores keyed identifiers and temporary verification and throttling state. Five incorrect guesses exhaust the challenge. Successful redemption consumes it. The Worker checks expiration on each verification and runs an hourly cleanup. Personal results use private, no-store responses. The deletion draft stays in the page and can be downloaded by its author.

## Activate verification mail

Use a sending-only Resend API key restricted to a verified sender domain. A dedicated sending subdomain can use Resend's DNS records while the organization's existing mail continues to use its current MX records. Record the two values below in the `breached-cyberzro` Worker's **Settings → Variables and Secrets** as secrets, then deploy the settings. Keep the key out of the repository and chat. [Resend signup](https://resend.com/signup) · [Verify a sender domain](https://resend.com/docs/dashboard/domains/introduction)

| Worker binding | Value |
| --- | --- |
| `RESEND_API_KEY` | Restricted sending key for the verified domain |
| `LOOKUP_FROM` | A sender address at that domain |
| `LOOKUP_SECRET` | Independent random secret used to protect verification state; rotating it invalidates pending challenges |
| `LOOKUP_DB` | D1 binding for `breached-lookup-verification`; initialize with `consumer-worker/schema.sql` |

`GET /api/lookup/status` reports whether the required bindings are present. Verify deliverability with an inbox you own when activating the sender. Provider errors and exhausted quotas surface as unavailable. The fictional example and password lookup are independent of email delivery.

## Test and release

The production branch in `CyberZro/Breached` is `codex/consumer-visual-design`. On Linux, from the repository root, run:

```sh
npm ci --no-audit --no-fund
npm run build:consumer
npm run deploy:consumer -- --dry-run
```

The build runs synthetic Worker tests and the Chromium browser gate, then packages the Worker module, seven allowlisted static assets and Cloudflare header rules. A failed check leaves no deployable build output. The CI build command is `npm ci --no-audit --no-fund && npm run build:consumer`. The deployment command is `npm run deploy:consumer`. Set Workers Builds to the production branch with the repository root as its working directory. Include `consumer/*`, `consumer-worker/*`, `tools/build_consumer.mjs`, `tools/check_consumer.mjs`, `tools/test_consumer_api.mjs`, `tools/consumer_assets.mjs`, `cloudflare.config.ts`, `package.json`, `package-lock.json` and `.node-version` in its watch paths. Apply database schema changes before activating code that uses them.

The production CSP restricts browser connections to the Breached origin and prevents framing. The HTML response sets `no-transform` to prevent automatic injection of Cloudflare's analytics script. The Worker accepts only the documented fixed upstreams and personal checks require a same-origin POST and proof of inbox control. [Host configuration](../cloudflare.config.ts) · [Static response headers](../consumer/_headers) · [Browser gate](../tools/check_consumer.mjs) · [Worker tests](../tools/test_consumer_api.mjs)
