export type Source = {
  connection: string;
  policy: string;
  family: string;
  intake: boolean;
  recheck: boolean;
};
export type Asset = {
  id: string;
  label: string;
  can_act: boolean;
  can_record: boolean;
  sources: Source[];
};
export type Me = {
  data_mode: "synthetic" | "manual";
  ai_enabled: false;
  id: string;
  organization: string;
  label: string;
  assets: Asset[];
};
export type Observation = {
  id: string;
  kind: string;
  source_key: string | null;
  event_at: string;
  collected_at: string;
  ingested_at: string;
  policy: string;
  details: Record<string, string>;
};
export type Event = {
  kind: string;
  version: number;
  at: string;
  recorded_at: string;
  principal: string;
  details: Record<string, string>;
};
export type Verification = {
  version: number;
  checked_asset: string;
  verifier: string;
  outcome: string;
  reason: string;
  evidence: Record<string, string | boolean>;
};
export type Case = {
  workflow_ready: boolean;
  revisions?: {
    id: string;
    observation: string;
    recorded_at: string;
    proposed: { policy: string; evidence: { evidence_ref: string } };
  }[];
  id: string;
  reopened: boolean;
  needs_recheck: boolean;
  asset_id: string;
  mailbox: string;
  version: number;
  state: string;
  authorization: string;
  mitigation: string;
  owner: string | null;
  owner_label: string | null;
  offered_to: string | null;
  message_impact: string;
  actor_attribution: string;
  other_forwarding_mechanisms: string;
  updated_at: string;
  verified_at: string | null;
  reported_at: string | null;
  can_act: boolean;
  can_export: boolean;
  can_view_evidence: boolean;
  destination?: string;
  observations?: Observation[];
  occurrences?: { id: string; opened_at: string; closed_at: string | null }[];
  timeline?: Event[];
  verifications?: Verification[];
  responders?: { id: string; label: string }[];
};
export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
  ) {
    super(code);
  }
}
export async function api<T>(path: string, body?: unknown): Promise<T> {
  const r = await fetch("/api/v1/" + path, {
    method: body === undefined ? "GET" : "POST",
    cache: "no-store",
    credentials: "same-origin",
    headers: body === undefined ? {} : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!r.ok) {
    let code = "request_failed";
    try {
      code = (await r.json()).error || code;
    } catch {}
    throw new ApiError(r.status, code);
  }
  return r.json() as Promise<T>;
}
const labels: Record<string, string> = {
  triage: "Triage",
  investigating: "Investigating",
  impact_review: "Impact review",
  unverified: "Verification pending",
  reported_pending_verification: "Removal reported · verification pending",
  verified_absent_on_checked_surface: "Forwarder removal verified",
  unknown: "Unknown",
  owner_reports_unauthorized: "Owner reports unauthorized",
  accept_assignment: "Accept ownership",
  owner_statement: "Mailbox owner statement",
  access_log: "Mailbox access log",
  record_mitigation: "Report rule removal",
  offer_handoff: "Offer handoff",
  accept_handoff: "Accept handoff",
  forwarder_created: "Forwarder created",
  forwarder_recreated: "Forwarder re-created",
  revision_review: "Changed evidence requires review",
  request_fresh_configuration: "Fresh configuration check required",
  current_forwarding_configuration: "Current forwarding configuration",
  email_action_log: "Email action log",
  email_access_log: "Email access log",
  fresh_complete_match: "Complete, fresh configuration for this rule",
  incomplete_collection: "Incomplete or failed collection",
  stale_or_incomparable_time: "Snapshot time cannot verify this removal",
  rule_scope_mismatch: "Different mailbox or destination",
  unsupported_surface: "Unsupported collection surface",
};
export const label = (s: string) => labels[s] || s.replaceAll("_", " ");
export const date = (s: string | null) =>
  s
    ? new Date(s).toLocaleString("en-GB", {
        timeZone: "UTC",
        day: "2-digit",
        month: "short",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      }) + " UTC"
    : "—";
export function explain(e: unknown) {
  if (e instanceof ApiError)
    return (
      (
        {
          version_conflict:
            "The case changed. Review the current version before retrying.",
          permission_denied:
            "Permission denied for this action or evidence scope.",
          invalid_evidence: "Check the evidence fields, scope and timestamps.",
          unavailable: "This record is unavailable.",
          invalid_assertion: "Your authenticated session is required.",
        } as Record<string, string>
      )[e.code] || "The service could not complete the request."
    );
  return "The service could not be reached. Try again.";
}
