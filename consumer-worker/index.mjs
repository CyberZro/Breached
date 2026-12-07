const site = "https://breached.cyberzro.com";
const cookieName = "__Host-breached-lookup";
const ttl = 600;
const hour = 3600;
const day = 24 * hour;
const maxAttempts = 5;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const privacyHeaders = {
  "Cache-Control": "private, no-store, no-transform",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Content-Security-Policy":
    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
};

function json(value, status = 200, headers = {}) {
  return Response.json(value, {
    status,
    headers: { ...privacyHeaders, ...headers },
  });
}

function error(code, status, headers) {
  return json({ error: code }, status, headers);
}

function enabled(env) {
  return Boolean(
    env.LOOKUP_DB &&
    env.LOOKUP_SECRET?.length >= 32 &&
    env.RESEND_API_KEY &&
    env.LOOKUP_FROM,
  );
}

function b64url(bytes) {
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

function fromB64url(value) {
  if (!/^[a-zA-Z0-9_-]+$/.test(value)) throw new Error("invalid token");
  return Uint8Array.from(
    atob(value.replaceAll("-", "+").replaceAll("_", "/")),
    (c) => c.charCodeAt(0),
  );
}

async function keys(secret) {
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    "HKDF",
    false,
    ["deriveKey"],
  );
  const derive = (purpose, algorithm, usages) =>
    crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: encoder.encode("Breached lookup v1"),
        info: encoder.encode(purpose),
      },
      material,
      algorithm,
      false,
      usages,
    );
  const [mac, seal] = await Promise.all([
    derive(
      "verification hashes",
      { name: "HMAC", hash: "SHA-256", length: 256 },
      ["sign"],
    ),
    derive("browser challenge", { name: "AES-GCM", length: 256 }, [
      "encrypt",
      "decrypt",
    ]),
  ]);
  return { mac, seal };
}

async function tag(key, purpose, value) {
  const bytes = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(purpose + "\0" + value),
  );
  return b64url(new Uint8Array(bytes));
}

async function sealChallenge(key, challenge) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(JSON.stringify(challenge)),
  );
  return b64url(iv) + "." + b64url(new Uint8Array(ciphertext));
}

async function openChallenge(request, key) {
  const cookies = (request.headers.get("Cookie") || "")
    .split(";")
    .map((s) => s.trim())
    .filter((s) => s.startsWith(cookieName + "="));
  if (cookies.length !== 1 || cookies[0].length > 900) return null;
  try {
    const parts = cookies[0].slice(cookieName.length + 1).split(".");
    if (parts.length !== 2) return null;
    const iv = fromB64url(parts[0]);
    if (iv.length !== 12) return null;
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
      fromB64url(parts[1]),
    );
    return JSON.parse(decoder.decode(decrypted));
  } catch {
    return null;
  }
}

function cookie(value, age) {
  return {
    "Set-Cookie":
      cookieName +
      "=" +
      value +
      "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=" +
      age,
  };
}

function verificationCode() {
  // Discard the incomplete final bucket so every six-digit code is equally likely.
  const word = new Uint32Array(1);
  do {
    crypto.getRandomValues(word);
  } while (word[0] >= 4_294_000_000);
  return String(word[0] % 1_000_000).padStart(6, "0");
}

function emailAddress(value) {
  if (typeof value !== "string" || value.length > 320) return null;
  const email = value.trim().toLowerCase();
  const parts = email.split("@");
  if (email.length > 254 || parts.length !== 2) return null;
  const [local, domain] = parts;
  if (
    local.length > 64 ||
    !/^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/.test(
      local,
    )
  )
    return null;
  if (
    !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(
      domain,
    )
  )
    return null;
  return email;
}

async function boundedText(message, maxBytes) {
  if (Number(message.headers.get("Content-Length")) > maxBytes || !message.body)
    throw new Error("invalid length");
  const reader = message.body.getReader();
  const textDecoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  let text = "";
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) return text + textDecoder.decode();
      size += next.value.byteLength;
      if (size > maxBytes) throw new Error("oversized body");
      text += textDecoder.decode(next.value, { stream: true });
    }
  } finally {
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

async function input(request) {
  if (
    request.headers.get("Origin") !== site ||
    !["same-origin", null].includes(request.headers.get("Sec-Fetch-Site"))
  ) {
    return { failure: error("forbidden", 403) };
  }
  if (
    request.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase() !==
    "application/json"
  ) {
    return { failure: error("invalid_request", 415) };
  }
  try {
    const value = JSON.parse(await boundedText(request, 1024));
    if (!value || Array.isArray(value) || typeof value !== "object")
      throw new Error("object required");
    return { value };
  } catch {
    return { failure: error("invalid_request", 400) };
  }
}

async function cleanup(env, now) {
  if (env.LOOKUP_DB)
    await env.LOOKUP_DB.prepare(
      "DELETE FROM lookup_challenges WHERE issued_at <= ?",
    )
      .bind(now - day)
      .run();
}

// A single SQLite write checks every quota and reserves one delivery, including concurrent requests.
const reserve = `
INSERT INTO lookup_challenges (id,email_tag,ip_tag,issued_at,otp_tag)
SELECT ?,?,?,?,?
WHERE (SELECT count(*) FROM lookup_challenges WHERE email_tag=? AND issued_at>?) < 3
AND (SELECT count(*) FROM lookup_challenges WHERE ip_tag=? AND issued_at>?) < 12
AND (SELECT count(*) FROM lookup_challenges WHERE issued_at>?) < 250
`;

async function start(request, env, value, now) {
  const email = emailAddress(value.email);
  if (!email) return error("invalid_email", 400);
  const key = await keys(env.LOOKUP_SECRET);
  const id = crypto.randomUUID();
  const code = verificationCode();
  const [emailTag, ipTag, otpTag, sealed] = await Promise.all([
    tag(key.mac, "email", email),
    tag(key.mac, "ip", request.headers.get("CF-Connecting-IP") || "unknown"),
    tag(key.mac, "code", id + "\0" + code),
    sealChallenge(key.seal, { id, email, exp: now + ttl }),
  ]);
  await cleanup(env, now);
  const result = await env.LOOKUP_DB.prepare(reserve)
    .bind(
      id,
      emailTag,
      ipTag,
      now,
      otpTag,
      emailTag,
      now - hour,
      ipTag,
      now - hour,
      now - day,
    )
    .run();
  if (!result.meta.changes)
    return error("rate_limited", 429, { "Retry-After": "3600" });
  const delivery = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + env.RESEND_API_KEY,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      from: env.LOOKUP_FROM,
      to: [email],
      subject: "Your Breached verification code",
      text:
        "Your verification code for breached.cyberzro.com is " +
        code +
        ". It expires in 10 minutes. Enter it only in the browser where you requested the check. If you did not request it, you can ignore this message.",
    }),
    cache: "no-store",
    credentials: "omit",
    referrerPolicy: "no-referrer",
    redirect: "error",
    signal: AbortSignal.timeout(8000),
  });
  void delivery.body?.cancel().catch(() => {});
  if (!delivery.ok) return error("unavailable", 503);
  return json({ ok: true }, 202, cookie(sealed, ttl));
}

// SQLite's shared clock governs all regions. A correct code remains usable if the
// provider slot is busy. Wrong guesses always count against the current challenge.
const clockMs = "CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)";
const consume = `
UPDATE lookup_challenges
SET attempts=attempts+1,
    consumed_at=CASE WHEN otp_tag=? THEN ${clockMs} ELSE NULL END,
    otp_tag=CASE WHEN otp_tag=? OR attempts+1>=? THEN NULL ELSE otp_tag END
WHERE id=? AND issued_at>? AND otp_tag IS NOT NULL AND attempts<?
AND (otp_tag<>? OR NOT EXISTS (
  SELECT 1 FROM lookup_challenges WHERE consumed_at > ${clockMs} - 1000
))
RETURNING consumed_at
`;

const fieldNames = new Map(
  Object.entries({
    email: "Email addresses",
    username: "Usernames",
    password: "Passwords",
    password_hash: "Password hashes",
    hash: "Password hashes",
    first_name: "First names",
    last_name: "Last names",
    name: "Names",
    full_name: "Names",
    address: "Street addresses",
    city: "Cities",
    state: "States or regions",
    zip: "Postal codes",
    country: "Countries",
    phone: "Phone numbers",
    phone_number: "Phone numbers",
    dob: "Dates of birth",
    birth_date: "Dates of birth",
    ip: "IP addresses",
    ip_address: "IP addresses",
    company: "Companies",
    gender: "Gender",
    website: "Websites",
  }),
);

function publicResult(data) {
  if (data?.success === false && data.error === "Not found") {
    return { breaches: [], exposedFields: [] };
  }
  if (
    data?.success !== true ||
    !Number.isSafeInteger(data.found) ||
    data.found < 0
  ) {
    throw new Error("invalid provider response");
  }
  const sources = data.sources ?? [];
  const fields = data.fields ?? [];
  if (
    !Array.isArray(sources) ||
    !Array.isArray(fields) ||
    !fields.every((f) => typeof f === "string") ||
    (data.found === 0 && (sources.length || fields.length)) ||
    (data.found > 0 && !sources.length)
  ) {
    throw new Error("inconsistent provider response");
  }
  const breaches = sources.map((source) => {
    if (
      typeof source?.name !== "string" ||
      !source.name.trim() ||
      source.name.length > 300 ||
      /[<>\x00-\x1f]/.test(source.name)
    )
      throw new Error("invalid source");
    const date =
      typeof source.date === "string" &&
      /^[1-9]\d{3}-(?:0[1-9]|1[0-2])$/.test(source.date)
        ? source.date
        : "";
    return { name: source.name, date, classes: [] };
  });
  return {
    breaches,
    exposedFields: [
      ...new Set(
        fields.map((f) => fieldNames.get(f) || "Other personal information"),
      ),
    ],
  };
}

async function emailDigest(email) {
  const bytes = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(email)),
  );
  return Array.from(bytes.subarray(0, 12), (n) =>
    n.toString(16).padStart(2, "0"),
  ).join("");
}

async function verify(request, env, value, now) {
  if (typeof value.code !== "string" || !/^\d{6}$/.test(value.code))
    return error("invalid_code", 400);
  const key = await keys(env.LOOKUP_SECRET);
  const challenge = await openChallenge(request, key.seal);
  const cleared = cookie("", 0);
  if (!challenge || challenge.exp <= now)
    return error("invalid_code", 400, cleared);
  const otpTag = await tag(key.mac, "code", challenge.id + "\0" + value.code);
  const matched = await env.LOOKUP_DB.prepare(consume)
    .bind(
      otpTag,
      otpTag,
      maxAttempts,
      challenge.id,
      now - ttl,
      maxAttempts,
      otpTag,
    )
    .first();
  if (!matched?.consumed_at) {
    if (!matched) {
      const pending = await env.LOOKUP_DB.prepare(
        "SELECT 1 FROM lookup_challenges WHERE id=? AND otp_tag=? AND issued_at>? AND attempts<?",
      )
        .bind(challenge.id, otpTag, now - ttl, maxAttempts)
        .first();
      if (pending)
        return json({ error: "rate_limited", retryCode: true }, 429, {
          "Retry-After": "1",
        });
    }
    return error("invalid_code", 400);
  }
  try {
    const endpoint =
      "https://leakcheck.io/api/public?check=" +
      (await emailDigest(challenge.email));
    const response = await fetch(endpoint, {
      headers: { "User-Agent": "Breached-CyberZro (breached.cyberzro.com)" },
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      redirect: "error",
      signal: AbortSignal.timeout(8000),
    });
    if (!response.ok) {
      void response.body?.cancel().catch(() => {});
      if (response.status === 429)
        return error("rate_limited", 429, {
          ...cleared,
          "Retry-After": retryAfter(response),
        });
      return error("unavailable", 503, cleared);
    }
    const data = JSON.parse(await boundedText(response, 2_000_000));
    return json(publicResult(data), 200, cleared);
  } catch {
    return error("unavailable", 503, cleared);
  }
}

function retryAfter(response) {
  const seconds = response.headers.get("Retry-After") || "";
  return /^\d{1,7}$/.test(seconds) ? seconds : "60";
}

async function passwordRange(prefix) {
  const upstream = await fetch(
    "https://api.pwnedpasswords.com/range/" + prefix,
    {
      headers: {
        "Add-Padding": "true",
        "User-Agent": "Breached-CyberZro (breached.cyberzro.com)",
      },
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      redirect: "error",
      signal: AbortSignal.timeout(8000),
    },
  );
  if (!upstream.ok) {
    void upstream.body?.cancel().catch(() => {});
    return upstream.status === 429
      ? error("rate_limited", 429, { "Retry-After": retryAfter(upstream) })
      : error("unavailable", 503);
  }
  const text = await boundedText(upstream, 256_000);
  // The browser checks range syntax, matches suffixes locally and ignores padding.
  return new Response(text, {
    headers: { ...privacyHeaders, "Content-Type": "text/plain; charset=utf-8" },
  });
}

async function handle(request, env) {
  const url = new URL(request.url);
  if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(request);
  if (url.origin !== site || url.search) return error("invalid_request", 400);
  const path = url.pathname;
  if (request.method === "GET") {
    if (path === "/api/lookup/status") return json({ enabled: enabled(env) });
    if (path === "/api/lookup/example")
      return json({
        example: true,
        exposedFields: ["Email addresses", "Usernames"],
        breaches: [
          {
            name: "Example Service (fictional)",
            date: "2024-06",
            classes: [],
          },
        ],
      });
    const range = /^\/api\/password-range\/([A-F0-9]{5})$/.exec(path);
    if (range) return passwordRange(range[1]);
  }
  const canPost = path === "/api/lookup/start" || path === "/api/lookup/verify";
  if (canPost && request.method === "POST") {
    const data = await input(request);
    if (data.failure) return data.failure;
    if (!enabled(env)) return error("unavailable", 503);
    const now = Math.floor(Date.now() / 1000);
    return path.endsWith("/start")
      ? start(request, env, data.value, now)
      : verify(request, env, data.value, now);
  }
  if (
    canPost ||
    path === "/api/lookup/status" ||
    path === "/api/lookup/example"
  ) {
    return error("method_not_allowed", 405, {
      Allow: canPost ? "POST" : "GET",
    });
  }
  return error("not_found", 404);
}

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch {
      return error("unavailable", 503);
    }
  },
  async scheduled(_event, env) {
    await cleanup(env, Math.floor(Date.now() / 1000));
  },
};
