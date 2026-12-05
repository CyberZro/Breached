"use client";
import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  api,
  ApiError,
  date,
  explain,
  label,
  type Case,
  type Me,
} from "./model";
import { Field, Notice, Pill } from "./Controls";

export function CaseView({ me }: { me: Me }) {
  const [d, setCase] = useState<Case | null>(null),
    [err, setErr] = useState(""),
    [notice, setNotice] = useState(""),
    [tab, setTab] = useState("Evidence"),
    [busy, setBusy] = useState(false);
  const id = useRef("");
  async function refresh() {
    const value = await api<Case>("cases/" + id.current);
    setCase(value);
  }
  useEffect(() => {
    id.current = new URLSearchParams(location.search).get("id") || "";
    refresh()
      .then(() => {
        const last = sessionStorage.getItem("desk-intake-notice");
        if (last) {
          setNotice(label(last));
          sessionStorage.removeItem("desk-intake-notice");
        }
      })
      .catch((e) => setErr(explain(e)));
  }, []);
  async function mutate(
    path: string,
    body: Record<string, unknown>,
    message: string,
  ) {
    if (!d) return;
    setBusy(true);
    setNotice("");
    try {
      const r = await api<{ outcome?: string; reason?: string }>(
        "cases/" + d.id + "/" + path,
        { ...body, expected_version: d.version },
      );
      await refresh();
      setNotice(
        r.outcome ? r.outcome + " · " + label(r.reason || "") : message,
      );
    } catch (e) {
      if (e instanceof ApiError && [401, 403, 404, 409].includes(e.status)) {
        try {
          await refresh();
        } catch (next) {
          setCase(null);
          setErr(explain(next));
        }
      }
      setNotice(explain(e));
    } finally {
      setBusy(false);
    }
  }
  if (err) return <p role="alert">{err}</p>;
  if (!d) return <p role="status">Loading case…</p>;
  const tabs = [
    "Evidence",
    ...(d.can_act && d.can_view_evidence
      ? ["Case actions", "Verification"]
      : []),
    ...(d.can_export && d.can_view_evidence ? ["Exports"] : []),
  ];
  const owner =
    d.owner_label || (d.owner ? "Previously assigned responder" : "Unassigned");
  return (
    <>
      <a className="back" href="/queue/">
        ← Work queue
      </a>
      <div className="titlebar">
        <div>
          <p className="eyebrow">Mailbox investigation</p>
          <h1>{d.workflow_ready ? "Forwarder created" : "Historical case"}</h1>
          <p className="mail">{d.mailbox}</p>
        </div>
        <Pill tone={d.state === "triage" ? "amber" : "teal"}>
          {label(d.state)}
        </Pill>
      </div>
      <div className="summary">
        <div>
          <span>Accepted owner</span>
          <strong data-testid="owner">{owner}</strong>
          {d.offered_to && <small>Handoff pending acceptance</small>}
        </div>
        <div>
          <span>Mitigation</span>
          <strong data-testid="mitigation">{label(d.mitigation)}</strong>
        </div>
        <div>
          <span>Message disclosure</span>
          <strong data-testid="impact">Unknown</strong>
        </div>
      </div>
      <div className="next">
        <span className="dot" />
        <div>
          <small>Next action</small>
          <strong>
            {!d.workflow_ready
              ? "Review historical evidence and establish the rule identity"
              : d.needs_recheck
                ? "Request a fresh configuration check"
                : d.offered_to === me.id
                  ? "Review the case and accept the handoff"
                  : !d.owner
                    ? "Accept case ownership"
                    : d.mitigation === "reported_pending_verification"
                      ? "Verify the current forwarding configuration"
                      : d.mitigation === "verified_absent_on_checked_surface"
                        ? "Investigate whether messages reached the destination"
                        : "Review authorization and current rule configuration"}
          </strong>
        </div>
      </div>
      <div className="tabs" aria-label="Case sections">
        {tabs.map((t) => (
          <button
            key={t}
            aria-pressed={t === tab}
            onClick={() => {
              setTab(t);
              setNotice("");
            }}
          >
            {t}
          </button>
        ))}
      </div>
      <Notice message={notice} />
      {tab === "Case actions" && (
        <Actions
          key={d.id}
          d={d}
          me={me}
          busy={busy}
          mutate={mutate}
          clear={() => setNotice("")}
        />
      )}
      {tab === "Verification" && (
        <Verify d={d} me={me} busy={busy} mutate={mutate} />
      )}
      {tab === "Exports" && <Exports d={d} />}
      {tab === "Evidence" && (
        <>
          <div className="split">
            <section className="panel">
              <h2>Source observations</h2>
              {d.observations ? (
                d.observations.map((o) => (
                  <article className="entry" key={o.id}>
                    <strong>{label(o.kind)}</strong>
                    <small>
                      {label(o.details.surface || o.kind)} ·{" "}
                      {date(o.collected_at)}
                    </small>
                    <dl>
                      <dt>Evidence</dt>
                      <dd>{o.details.evidence_ref}</dd>
                      <dt>Basis</dt>
                      <dd>{label(o.details.basis || "unknown")}</dd>
                      {o.details.destination && (
                        <>
                          <dt>Destination</dt>
                          <dd>{o.details.destination}</dd>
                        </>
                      )}
                      {o.details.ip && (
                        <>
                          <dt>Access IP</dt>
                          <dd>{o.details.ip}</dd>
                        </>
                      )}
                      {o.details.statement_by && (
                        <>
                          <dt>Statement source</dt>
                          <dd>{o.details.statement_by}</dd>
                        </>
                      )}
                      <dt>Event time</dt>
                      <dd>{date(o.event_at)}</dd>
                      <dt>Policy</dt>
                      <dd>{o.policy}</dd>
                    </dl>
                  </article>
                ))
              ) : (
                <p>Evidence access is restricted.</p>
              )}
            </section>
            <section className="panel">
              <h2>Investigation</h2>
              <dl>
                <dt>Rule authorization</dt>
                <dd data-testid="authorization">{label(d.authorization)}</dd>
                <dt>Actor attribution</dt>
                <dd>Unknown</dd>
                <dt>Other forwarding mechanisms</dt>
                <dd>Unknown</dd>
              </dl>
              {d.occurrences && (
                <>
                  <h3>Rule occurrences</h3>
                  {d.occurrences.map((o) => (
                    <div className="period" key={o.id}>
                      <Pill tone={o.closed_at ? "teal" : "amber"}>
                        {o.closed_at ? "Verified closed" : "Active"}
                      </Pill>
                      <small>
                        {date(o.opened_at)}
                        {o.closed_at ? " to " + date(o.closed_at) : ""}
                      </small>
                    </div>
                  ))}
                </>
              )}
            </section>
          </div>
          {d.revisions && d.revisions.length > 0 && (
            <section className="panel">
              <h2>Evidence revisions awaiting review</h2>
              {d.revisions.map((r) => (
                <article key={r.id} className="entry">
                  <strong>{r.proposed.evidence.evidence_ref}</strong>
                  <small>
                    {date(r.recorded_at)} · {r.proposed.policy}
                  </small>
                </article>
              ))}
            </section>
          )}
          {d.verifications && d.verifications.length > 0 && (
            <section className="panel">
              <h2>Verification history</h2>
              {d.verifications.map((v) => (
                <article className="entry" key={v.version}>
                  <strong>
                    {label(v.outcome)} · {label(v.reason)}
                  </strong>
                  <small>
                    {label(String(v.evidence.surface))} ·{" "}
                    {date(String(v.evidence.snapshot_at))}
                  </small>
                  <p>
                    {String(v.evidence.evidence_ref)} ·{" "}
                    {me.assets.find((a) => a.id === v.checked_asset)?.label ||
                      "Scoped mailbox"}{" "}
                    ·{" "}
                    {d.responders?.find((r) => r.id === v.verifier)?.label ||
                      v.verifier}
                  </p>
                </article>
              ))}
            </section>
          )}
          {d.timeline && (
            <section className="panel">
              <h2>Case history</h2>
              {[...d.timeline].reverse().map((ev) => (
                <div className="history" key={ev.version}>
                  <span className="dot" />
                  <div>
                    <strong>{label(ev.kind)}</strong>
                    <small>
                      {date(ev.at)} ·{" "}
                      {d.responders?.find((r) => r.id === ev.principal)
                        ?.label || "Recorded responder"}
                    </small>
                  </div>
                  <span>
                    {ev.details.outcome ? label(ev.details.outcome) : ""}
                  </span>
                </div>
              ))}
            </section>
          )}
        </>
      )}
    </>
  );
}
type Mutation = (
  path: string,
  body: Record<string, unknown>,
  message: string,
) => Promise<void>;
function Actions({
  d,
  me,
  busy,
  mutate,
  clear,
}: {
  d: Case;
  me: Me;
  busy: boolean;
  mutate: Mutation;
  clear: () => void;
}) {
  const owner = d.owner === me.id,
    choices = [
      ...(!d.owner ? ["accept_assignment"] : []),
      ...(owner
        ? [
            "owner_statement",
            "access_log",
            "record_mitigation",
            "offer_handoff",
          ]
        : []),
      ...(d.offered_to === me.id ? ["accept_handoff"] : []),
    ];
  const [selection, setSelection] = useState("");
  const kind = choices.includes(selection) ? selection : choices[0];
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fields = Object.fromEntries(new FormData(e.currentTarget));
    await mutate(
      "actions",
      Object.fromEntries(Object.entries(fields).filter(([, v]) => v !== "")),
      "Action recorded",
    );
  }
  return (
    <form className="panel form" onSubmit={submit}>
      <h2>Case actions</h2>
      {!kind ? (
        <p>The accepted owner is responsible for the next case action.</p>
      ) : (
        <>
          <div className="fields">
            <label>
              Action
              <select
                name="kind"
                value={kind}
                onChange={(e) => {
                  setSelection(e.target.value);
                  clear();
                }}
              >
                {choices.map((k) => (
                  <option value={k} key={k}>
                    {label(k)}
                  </option>
                ))}
              </select>
            </label>
            {kind === "offer_handoff" && (
              <label>
                Receiving responder
                <select name="target" required defaultValue="">
                  <option value="" disabled>
                    Choose a responder
                  </option>
                  {d.responders
                    ?.filter((r) => r.id !== me.id)
                    .map((r) => (
                      <option key={r.id} value={r.id}>
                        {r.label}
                      </option>
                    ))}
                </select>
              </label>
            )}
            {["owner_statement", "access_log", "record_mitigation"].includes(
              kind,
            ) && (
              <>
                <Field name="evidence_ref" label="Evidence reference" />
                {kind === "owner_statement" && (
                  <Field name="statement_by" label="Mailbox owner reference" />
                )}
                <Field
                  name="occurred_at"
                  label="Observation or action time (UTC)"
                  time
                />
              </>
            )}
            {kind === "access_log" && (
              <>
                <Field name="collected_at" label="Collection time (UTC)" time />
                <Field name="ip" label="Access log IP address" />
              </>
            )}
          </div>
          {kind === "owner_statement" && (
            <p>
              Records the mailbox owner’s statement that the rule was
              unauthorized.
            </p>
          )}
          {kind === "record_mitigation" && (
            <p>
              Report removal of the rule to {d.destination}. A current
              configuration check is required to verify it.
            </p>
          )}
          <button className="primary" disabled={busy}>
            Record action
          </button>
        </>
      )}
    </form>
  );
}
function Verify({
  d,
  me,
  busy,
  mutate,
}: {
  d: Case;
  me: Me;
  busy: boolean;
  mutate: Mutation;
}) {
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    const body = Object.fromEntries(data);
    delete body.checked_destination;
    await mutate(
      "verifications",
      {
        ...body,
        destination: data.get("checked_destination"),
        complete: data.has("complete"),
      },
      "Check evaluated",
    );
  }
  return (
    <form className="panel form" onSubmit={submit}>
      <h2>Verify rule removal</h2>
      <p>
        Check the current forwarding configuration for the exact mailbox and
        destination after the reported removal.
      </p>
      <div className="fields">
        <label>
          Checked mailbox
          <select name="checked_asset" defaultValue={d.asset_id}>
            {me.assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.label}
              </option>
            ))}
          </select>
        </label>
        <label>
          Destination checked
          <input
            name="checked_destination"
            required
            defaultValue={d.destination}
          />
        </label>
        <label>
          Collection surface
          <select name="surface">
            <option value="current_forwarding_configuration">
              Current forwarding configuration
            </option>
            <option value="email_action_log">Email action log</option>
          </select>
        </label>
        <label>
          Observed result
          <select name="result">
            <option value="absent">Rule absent</option>
            <option value="present">Rule present</option>
            <option value="timeout">Collection timed out</option>
          </select>
        </label>
        <Field name="snapshot_at" label="Snapshot time (UTC)" time />
        <Field name="collected_at" label="Collection time (UTC)" time />
        <Field name="evidence_ref" label="Evidence reference" />
      </div>
      <label className="check">
        <input type="checkbox" name="complete" />
        All forwarding entries were inspected
      </label>
      <button
        className="primary"
        disabled={
          busy ||
          d.owner !== me.id ||
          (!d.needs_recheck && d.mitigation !== "reported_pending_verification")
        }
      >
        Evaluate evidence
      </button>
    </form>
  );
}
function Exports({ d }: { d: Case }) {
  const [jobs, setJobs] = useState<Record<string, string>>({}),
    [status, setStatus] = useState(""),
    [busy, setBusy] = useState(false);
  const live = useRef(true);
  const requestKeys = useRef<Record<string, string>>({});
  useEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
    };
  }, []);
  async function generate(format: string) {
    const key = format + "/" + d.version;
    const requestKey = (requestKeys.current[key] ??= crypto.randomUUID());
    setBusy(true);
    setStatus("Waiting for the export worker…");
    try {
      const { id } = await api<{ id: string }>("exports", {
        case_id: d.id,
        format,
        request_key: requestKey,
        expected_version: d.version,
      });
      for (let i = 0; i < 120 && live.current; i++) {
        const r = await api<{ status: string }>("jobs/" + id);
        if (r.status === "ready") {
          setJobs((j) => ({ ...j, [format]: id }));
          setStatus("Export ready");
          delete requestKeys.current[key];
          return;
        }
        if (["denied", "review"].includes(r.status)) {
          delete requestKeys.current[key];
          setStatus("Export requires review.");
          return;
        }
        await new Promise((resolve) =>
          setTimeout(resolve, i < 10 ? 250 : 1000),
        );
      }
      if (live.current)
        setStatus(
          "Export is still pending. Select Generate again to check this request.",
        );
    } catch (e) {
      if (live.current) setStatus(explain(e));
    } finally {
      if (live.current) setBusy(false);
    }
  }
  return (
    <section className="panel">
      <h2>Case exports</h2>
      <p>
        Each report records the facts at the requested case version. Downloads
        expire after 30 minutes.
      </p>
      {(["technical", "executive"] as const).map((k) => (
        <div className="export-row" key={k}>
          <div>
            <strong>
              {k === "technical" ? "Technical timeline" : "Executive brief"}
            </strong>
            <small>
              {k === "technical"
                ? "Scoped observations, verification evidence and case history"
                : "Mitigation and residual impact with restricted details removed"}
            </small>
          </div>
          <button disabled={busy} onClick={() => void generate(k)}>
            {k === "technical"
              ? "Generate technical timeline"
              : "Generate executive brief"}
          </button>
          {jobs[k] && (
            <div className="links">
              <a href={"/api/v1/exports/" + jobs[k]} download>
                Download {k} JSON
              </a>
              <a href={"/report/?id=" + jobs[k]}>Print view</a>
            </div>
          )}
        </div>
      ))}
      <Notice message={status} />
    </section>
  );
}
type Report = {
  format: string;
  facts: Record<string, string | number>;
  open_question?: string;
  timeline?: { kind: string; at: string; details: Record<string, unknown> }[];
  observations?: unknown[];
  verifications?: unknown[];
  mailbox?: string;
  destination?: string;
};
export function ReportView() {
  const [data, setData] = useState<Report | null>(null),
    [err, setErr] = useState("");
  useEffect(() => {
    const id = new URLSearchParams(location.search).get("id");
    api<Report>("exports/" + id)
      .then(setData)
      .catch((e) => setErr(explain(e)));
  }, []);
  if (err) return <p role="alert">{err}</p>;
  if (!data) return <p>Loading authorized report…</p>;
  return (
    <article className="report">
      <p className="eyebrow">Breach Desk report</p>
      <h1>
        {data.format === "executive" ? "Executive brief" : "Technical timeline"}
      </h1>
      <button className="print" onClick={() => window.print()}>
        Print report
      </button>
      <dl>
        {Object.entries(data.facts).map(([k, v]) => (
          <div key={k}>
            <dt>{label(k)}</dt>
            <dd>{label(String(v))}</dd>
          </div>
        ))}
      </dl>
      {data.open_question && <p>{data.open_question}</p>}
      {data.timeline && (
        <>
          <h2>Case history</h2>
          <p>
            {data.mailbox} → {data.destination}
          </p>
          {data.timeline.map((e, i) => (
            <p key={i}>
              {date(e.at)} · {label(e.kind)}
            </p>
          ))}
          <h2>Evidence</h2>
          <pre>
            {JSON.stringify(
              {
                observations: data.observations,
                verifications: data.verifications,
              },
              null,
              2,
            )}
          </pre>
        </>
      )}
    </article>
  );
}
