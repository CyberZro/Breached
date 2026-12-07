const rangeApi = "https://api.pwnedpasswords.com/range/";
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
