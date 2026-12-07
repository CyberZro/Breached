const rangeApi = "/api/password-range/";
const maxRangeBytes = 256_000;

const passwordForm = document.querySelector("#password-form");
const passwordField = document.querySelector("#password");
const passwordButton = document.querySelector("#check-password");
const passwordStatus = document.querySelector("#password-status");
const removalForm = document.querySelector("#removal-form");
const removalStatus = document.querySelector("#request-status");
const draftStatus = document.querySelector("#draft-status");
const draft = document.querySelector("#draft");
const copyButton = document.querySelector("#copy-draft");
const downloadButton = document.querySelector("#download-draft");

const categories = new Map([
  ["contact", "Email address or phone number"],
  ["address", "Home address"],
  ["profile", "Profile or account data"],
  ["other", "Other personal data associated with the listing or account"],
]);

function status(element, message = "", tone = "") {
  element.textContent = message;
  element.dataset.tone = tone;
}

const startForm = document.querySelector("#lookup-start");
const verifyForm = document.querySelector("#lookup-verify");
const emailInput = document.querySelector("#lookup-email");
const codeInput = document.querySelector("#lookup-code");
const lookupStatus = document.querySelector("#lookup-status");
const exampleButton = document.querySelector("#lookup-example");
const resultSection = document.querySelector("#lookup-results");
const resultHeading = document.querySelector("#lookup-heading");
const resultSummary = document.querySelector("#lookup-summary");
const resultList = document.querySelector("#lookup-list");
const resultFields = document.querySelector("#lookup-fields");
const lookupCredit = document.querySelector("#lookup-credit");
const unavailableMessage = "Personal email checks are currently unavailable.";
let lookupEnabled = false;
let lookupStep = "loading";
let pendingLookup = null;

function renderLookupControls() {
  for (const [form, step] of [
    [startForm, "email"],
    [verifyForm, "code"],
  ]) {
    const visible = lookupEnabled && lookupStep === step;
    form.hidden = !visible;
    for (const control of form.elements)
      control.disabled = !visible || Boolean(pendingLookup);
  }
  exampleButton.hidden = !["email", "unavailable"].includes(lookupStep);
  exampleButton.disabled = Boolean(pendingLookup);
  resultSection.hidden = lookupStep !== "results";
}

function resetLookup() {
  emailInput.value = "";
  codeInput.value = "";
  resultList.replaceChildren();
  resultFields.textContent = "";
  resultFields.hidden = true;
  startForm.before(lookupCredit);
  resultHeading.textContent = "";
  resultSummary.textContent = "";
  lookupStep = lookupEnabled ? "email" : "unavailable";
  status(lookupStatus, lookupEnabled ? "" : unavailableMessage);
  renderLookupControls();
}

async function lookupRequest(path, payload, onResponse, onFailure) {
  if (pendingLookup) return;
  const request = new AbortController();
  pendingLookup = request;
  renderLookupControls();
  const timeout = setTimeout(() => request.abort(), 18000);
  try {
    const response = await fetch("/api/lookup/" + path, {
      method: payload ? "POST" : "GET",
      credentials: payload ? "same-origin" : "omit",
      headers: payload ? { "Content-Type": "application/json" } : {},
      body: payload ? JSON.stringify(payload) : undefined,
      cache: "no-store",
      redirect: "error",
      referrerPolicy: "no-referrer",
      signal: request.signal,
    });
    if (!response.ok) {
      const error = new Error("lookup unavailable");
      error.status = response.status;
      if (response.status === 429) {
        const detail = await response.json().catch(() => null);
        error.retryCode = detail?.retryCode === true;
      }
      throw error;
    }
    const data = await response.json();
    if (pendingLookup === request) onResponse(data, response.status);
  } catch (error) {
    if (pendingLookup === request) onFailure(error.status, error.retryCode);
  } finally {
    clearTimeout(timeout);
    if (pendingLookup === request) {
      pendingLookup = null;
      renderLookupControls();
    }
  }
}

function openLookup() {
  lookupEnabled = false;
  if (window.top !== window.self || !globalThis.isSecureContext) {
    resetLookup();
    status(
      lookupStatus,
      "Open Breached directly over HTTPS to check an email address.",
      "warning",
    );
    return;
  }
  lookupStep = "loading";
  status(lookupStatus, "Checking email lookup availability…");
  return lookupRequest(
    "status",
    null,
    (data) => {
      lookupEnabled = data.enabled === true;
      resetLookup();
    },
    () => resetLookup(),
  );
}

function displayMatches(data, example) {
  if (!Array.isArray(data?.breaches) || (example && data.example !== true)) {
    throw new Error("Invalid lookup response");
  }
  const fields = data.exposedFields ?? [];
  if (
    !Array.isArray(fields) ||
    !fields.every((field) => typeof field === "string")
  ) {
    throw new Error("Invalid exposure categories");
  }
  const items = document.createDocumentFragment();
  for (const source of data.breaches) {
    if (!source || typeof source.name !== "string" || !source.name.trim()) {
      throw new Error("Invalid breach source");
    }
    const item = document.createElement("li");
    const title = document.createElement("strong");
    title.textContent = source.name;
    item.append(title);
    if (
      typeof source.date === "string" &&
      /^\d{4}(?:-(?:0[1-9]|1[0-2])(?:-\d{2})?)?$/.test(source.date)
    ) {
      const date = document.createElement("time");
      date.dateTime = source.date;
      date.textContent = "Source date " + source.date;
      item.append(date);
    }
    items.append(item);
  }
  resultList.replaceChildren(items);
  resultSummary.before(lookupCredit);
  const categories = [
    ...new Set(fields.map((name) => name.trim()).filter(Boolean)),
  ];
  resultFields.hidden = !categories.length || !data.breaches.length;
  resultFields.textContent = resultFields.hidden
    ? ""
    : "Data types reported across these sources: " + categories.join(" · ");
  resultHeading.textContent = example
    ? "Example breach results"
    : "Your breach results";
  const count = data.breaches.length;
  const matches =
    count === 1 ? "1 known breach source" : count + " known breach sources";
  resultSummary.textContent = example
    ? "Fictional example. These records illustrate what an email report can show."
    : count
      ? matches + " found for this verified email address."
      : "No known breaches were returned for this address. Other or unreported breaches may still contain your information.";
  status(lookupStatus);
  lookupStep = "results";
  renderLookupControls();
  resultHeading.focus();
}

startForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!lookupEnabled || lookupStep !== "email" || pendingLookup) return;
  const email = emailInput.value.trim();
  emailInput.value = "";
  status(lookupStatus, "Requesting a verification code…");
  await lookupRequest(
    "start",
    { email },
    (data, code) => {
      if (code !== 202 || data?.ok !== true)
        throw new Error("Invalid verification response");
      lookupStep = "code";
      status(lookupStatus, "Check your inbox for the verification code.");
    },
    (code) => {
      const message =
        code === 429
          ? "Too many code requests. Try again later."
          : code === 400
            ? "Enter a valid email address and try again."
            : "Email verification is unavailable. Try again later.";
      status(lookupStatus, message, "warning");
    },
  );
  if (lookupStep === "code") codeInput.focus();
});

verifyForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!lookupEnabled || lookupStep !== "code" || pendingLookup) return;
  const code = codeInput.value.trim();
  codeInput.value = "";
  status(lookupStatus, "Checking your verified address…");
  await lookupRequest(
    "verify",
    { code },
    (data) => displayMatches(data, false),
    (statusCode, retryCode) => {
      const invalid = statusCode === 400;
      if (!invalid && !retryCode) lookupStep = "email";
      const message = retryCode
        ? "Please wait a moment, then re-enter the same verification code."
        : invalid
          ? "That code did not verify. Try again or start over to request a new code."
          : statusCode === 429
            ? "Too many requests. Start a new check later."
            : "The lookup is unavailable. Start a new check to request another code.";
      status(lookupStatus, message, "warning");
    },
  );
  if (lookupStep === "code") codeInput.focus();
});

document.querySelector("#lookup-reset").addEventListener("click", () => {
  resetLookup();
  emailInput.focus();
});
document.querySelector("#lookup-clear").addEventListener("click", () => {
  resetLookup();
  (lookupEnabled ? emailInput : exampleButton).focus();
});
exampleButton.addEventListener("click", () => {
  if (pendingLookup) return;
  emailInput.value = "";
  status(lookupStatus, "Loading example…");
  lookupRequest(
    "example",
    null,
    (data) => displayMatches(data, true),
    () =>
      status(
        lookupStatus,
        "The example could not be loaded. Try again.",
        "warning",
      ),
  );
});
window.addEventListener("pagehide", () => {
  pendingLookup?.abort();
  pendingLookup = null;
  lookupEnabled = false;
  resetLookup();
});
window.addEventListener("pageshow", (event) => {
  if (event.persisted) openLookup();
});
openLookup();

async function passwordHash(value) {
  const bytes = new TextEncoder().encode(value);
  try {
    const hash = await crypto.subtle.digest("SHA-1", bytes);
    // SHA-1 is the lookup format used by this provider. It is never used to store passwords.
    return Array.from(new Uint8Array(hash), (byte) =>
      byte.toString(16).padStart(2, "0"),
    )
      .join("")
      .toUpperCase();
  } finally {
    bytes.fill(0);
  }
}

async function readRange(response) {
  if (!response.ok || !response.body) throw new Error("range unavailable");
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytesRead = 0;
  let text = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) return text + decoder.decode();
      bytesRead += value.length;
      if (bytesRead > maxRangeBytes) throw new Error("range too large");
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

function containsPassword(range, suffix) {
  const lines = range.trimEnd().split(/\r?\n/);
  const seen = new Set();
  let found = false;
  let realEntries = 0;
  for (const line of lines) {
    const match = /^([0-9A-F]{35}):([0-9]{1,12})$/i.exec(line);
    if (!match) throw new Error("invalid range");
    const candidate = match[1].toUpperCase();
    const count = Number(match[2]);
    if (seen.has(candidate)) throw new Error("duplicate range entry");
    seen.add(candidate);
    if (count > 0) {
      realEntries += 1;
      if (candidate === suffix) found = true;
    }
  }
  if (!realEntries) throw new Error("range without records");
  return found;
}

const supportsPasswordCheck =
  window.top === window.self &&
  globalThis.isSecureContext &&
  globalThis.crypto?.subtle &&
  typeof AbortSignal.timeout === "function";
if (supportsPasswordCheck) {
  passwordButton.disabled = false;
} else {
  passwordField.disabled = true;
  status(
    passwordStatus,
    "Open this page directly over HTTPS to run a private password check.",
    "warning",
  );
}

passwordForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!supportsPasswordCheck || passwordButton.disabled || !passwordField.value)
    return;
  passwordButton.disabled = true;
  passwordField.readOnly = true;
  status(passwordStatus, "Checking known password leaks…");
  try {
    const fingerprint = passwordHash(passwordField.value);
    passwordField.value = "";
    const hash = await fingerprint;
    const response = await fetch(rangeApi + hash.slice(0, 5), {
      headers: { "Add-Padding": "true" },
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(8000),
    });
    const found = containsPassword(await readRange(response), hash.slice(5));
    if (found) {
      status(
        passwordStatus,
        "Found in known leaks. Replace this password everywhere you used it.",
        "warning",
      );
    } else {
      status(
        passwordStatus,
        "No match in the known password dataset. Use a unique password and turn on two-step sign-in.",
      );
    }
  } catch {
    status(
      passwordStatus,
      "The password check is unavailable. Try again later. No result was returned.",
      "warning",
    );
  } finally {
    passwordField.readOnly = false;
    passwordButton.disabled = false;
  }
});

passwordField.addEventListener("input", () => status(passwordStatus));
window.addEventListener("pagehide", () => {
  passwordField.value = "";
});

function publicListing(input) {
  if (!input) return "";
  const url = new URL(input);
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  ) {
    throw new Error("private listing URL");
  }
  return url.href;
}

function buildDraft(name, listing, selection) {
  const list = selection.map((item) => "- " + item).join("\n");
  const reference = listing ? "\nPublic listing: " + listing + "\n" : "";
  return [
    "Subject: Request to remove my personal information",
    "",
    "Hello " + name + " privacy team,",
    "",
    "Please remove the personal information listed below from your public listings and stop sharing it where applicable.",
    reference,
    list,
    "",
    "Please confirm what was removed. If you need to verify my identity or keep any information, please explain what is required and point me to your official secure verification process.",
    "",
    "Thank you,",
    "[Your name]",
  ].join("\n");
}

function updateDraftButtons() {
  const hasText = Boolean(draft.value.trim());
  copyButton.disabled = !hasText;
  downloadButton.disabled = !hasText;
}

document.querySelector("#make-draft").disabled = false;
removalForm.addEventListener("submit", (event) => {
  event.preventDefault();
  status(removalStatus);
  status(draftStatus);
  const organization = document.querySelector("#organization");
  const listing = document.querySelector("#listing");
  const name = organization.value.trim();
  const selected = new FormData(removalForm)
    .getAll("category")
    .map((item) => categories.get(item))
    .filter(Boolean);
  if (!name) {
    status(removalStatus, "Enter the company or website name.", "warning");
    organization.focus();
    return;
  }
  if (!selected.length) {
    status(
      removalStatus,
      "Choose at least one type of information to remove.",
      "warning",
    );
    removalForm.querySelector('input[type="checkbox"]').focus();
    return;
  }
  let link;
  try {
    link = publicListing(listing.value.trim());
  } catch {
    status(
      removalStatus,
      "Use a public HTTPS link without a query or fragment, or leave the link blank.",
      "warning",
    );
    listing.focus();
    return;
  }
  draft.value = buildDraft(name, link, selected);
  draft.disabled = false;
  updateDraftButtons();
  status(removalStatus, "Your request draft is ready to review.");
  draft.focus();
  draft.setSelectionRange(0, 0);
  draft.scrollTop = 0;
});
removalForm.addEventListener("reset", () => {
  draft.value = "";
  draft.disabled = true;
  updateDraftButtons();
  status(removalStatus);
  status(draftStatus);
});
draft.addEventListener("input", () => {
  status(draftStatus);
  updateDraftButtons();
});
copyButton.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(draft.value);
    status(draftStatus, "Draft copied.");
  } catch {
    draft.focus();
    draft.select();
    status(
      draftStatus,
      "Clipboard access is unavailable. Copy the selected text manually.",
      "warning",
    );
  }
});
downloadButton.addEventListener("click", () => {
  const url = URL.createObjectURL(
    new Blob([draft.value], { type: "text/plain;charset=utf-8" }),
  );
  const link = document.createElement("a");
  link.href = url;
  link.download = "personal-data-deletion-request.txt";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  status(draftStatus, "Download started.");
});

const exposureChoices = document.querySelector(".explorer-choices");
if (exposureChoices) {
  const exposurePanels = document.querySelectorAll(".explorer-panel");

  function showSelectedExposure() {
    const selected = exposureChoices.querySelector("input:checked").value;
    for (const panel of exposurePanels) {
      panel.hidden = panel.dataset.exposure !== selected;
    }
  }

  showSelectedExposure();
  exposureChoices.addEventListener("change", showSelectedExposure);
  exposureChoices.hidden = false;
}

const guideLists = document.querySelectorAll(".guides details > ol[id]");
for (const list of guideLists) {
  list.classList.add("guide-checklist");
  for (const step of list.children) {
    const label = document.createElement("label");
    label.className = "guide-step";
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.autocomplete = "off";
    const wording = document.createElement("span");
    wording.append(...step.childNodes);
    label.append(checkbox, wording);
    step.append(label);
  }

  const progress = document.createElement("p");
  progress.className = "guide-progress";
  progress.setAttribute("role", "status");
  function countSteps() {
    const checked = list.querySelectorAll("input:checked").length;
    progress.textContent = `${checked} of ${list.children.length} steps done`;
  }
  countSteps();
  list.after(progress);
  list.addEventListener("change", countSteps);
}
const checklistHelp = document.querySelector("#checklist-help");
if (guideLists.length && checklistHelp) checklistHelp.hidden = false;

function revealLinkedGuide() {
  const target = document.getElementById(location.hash.slice(1));
  const guide = target?.closest(".guides details");
  if (!guide) return;
  guide.open = true;
  guide.scrollIntoView({ block: "start" });
  guide.querySelector("summary").focus({ preventScroll: true });
}

window.addEventListener("pageshow", revealLinkedGuide);
window.addEventListener("hashchange", revealLinkedGuide);
for (const link of document.querySelectorAll("[data-topic]")) {
  link.addEventListener("click", (event) => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey)
      return;
    event.preventDefault();
    if (location.hash !== link.hash) history.pushState(null, "", link.hash);
    revealLinkedGuide();
  });
}
