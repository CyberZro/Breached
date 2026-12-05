"use client";
import { useEffect, useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { api, explain, label, type Asset, type Case, type Me } from "./model";
import { Field, Pill, Notice } from "./Controls";
import { CaseView, ReportView } from "./Case";
type View = "queue" | "case" | "intake" | "scope" | "report";
export function Mark() {
  return (
    <span className="mark" aria-hidden="true">
      <i />
      <i />
      <i />
    </span>
  );
}
export default function Desk({ view }: { view: View }) {
  const [me, setMe] = useState<Me | null>(null),
    [err, setErr] = useState(""),
    [light, setLight] = useState(false);
  useEffect(() => {
    let live = true;
    api<Me>("me")
      .then((x) => {
        if (live) {
          setMe(x);
          setLight(localStorage.getItem("desk-theme") === "light");
        }
      })
      .catch((e) => {
        if (live) setErr(explain(e));
      });
    const restore = (e: PageTransitionEvent) => {
      if (e.persisted) location.reload();
    };
    window.addEventListener("pageshow", restore);
    return () => {
      live = false;
      window.removeEventListener("pageshow", restore);
    };
  }, []);
  useEffect(() => {
    document.documentElement.dataset.theme = light ? "light" : "dark";
  }, [light]);
  const selected = view === "case" || view === "report" ? "queue" : view;
  return (
    <div className="shell">
      <a className="skip" href="#content">
        Skip to content
      </a>
      <aside className="sidebar">
        <a className="brand" href="/queue/" aria-label="CyberZro Breach Desk">
          <Mark />
          <span>
            CyberZro<strong>Breach Desk</strong>
          </span>
        </a>
        <nav aria-label="Desk navigation">
          {(
            [
              ["queue", "▤", "Work queue"],
              ["intake", "＋", "Evidence intake"],
              ["scope", "◎", "Source coverage"],
            ] as const
          ).map(([route, icon, title]) => (
            <a
              key={route}
              href={"/" + route + "/"}
              aria-current={selected === route ? "page" : undefined}
            >
              <span aria-hidden="true">{icon}</span>
              {title}
            </a>
          ))}
        </nav>
        <div className="sidefoot">
          <button
            className="quiet"
            onClick={() => {
              localStorage.setItem("desk-theme", light ? "dark" : "light");
              setLight(!light);
            }}
          >
            {light ? "Dark" : "Light"} theme
          </button>
          <div className="person">
            <span className="avatar">{me?.label.slice(0, 1) || "·"}</span>
            <span>{me?.label || "Checking access"}</span>
          </div>
        </div>
      </aside>
      <main id="content">
        <header className="topline">
          <span>
            {me?.data_mode === "synthetic"
              ? "Synthetic workspace"
              : "Incident response"}
          </span>
          <span className="rule" />
          <span>AI disabled</span>
        </header>
        {err ? (
          <div role="alert">{err}</div>
        ) : !me ? (
          <p role="status">Loading authorized workspace…</p>
        ) : view === "queue" ? (
          <Queue me={me} />
        ) : view === "intake" ? (
          <Intake me={me} />
        ) : view === "scope" ? (
          <Coverage me={me} />
        ) : view === "report" ? (
          <ReportView />
        ) : (
          <CaseView me={me} />
        )}
      </main>
    </div>
  );
}
function Queue({ me }: { me: Me }) {
  const [cases, setCases] = useState<Case[]>([]),
    [ready, setReady] = useState(false),
    [err, setErr] = useState(""),
    [filter, setFilter] = useState("All cases"),
    [cursor, setCursor] = useState<string | null>(null),
    [paging, setPaging] = useState(false);
  async function load(after?: string) {
    if (paging) return;
    setPaging(true);
    try {
      const r = await api<{ cases: Case[]; next_cursor: string | null }>(
        "queue" + (after ? "?after=" + encodeURIComponent(after) : ""),
      );
      setCases((prev) => (after ? [...prev, ...r.cases] : r.cases));
      setCursor(r.next_cursor);
      setErr("");
    } catch (e) {
      setCases([]);
      setErr(explain(e));
    } finally {
      setReady(true);
      setPaging(false);
    }
  }
  useEffect(() => {
    let live = true;
    api<{ cases: Case[]; next_cursor: string | null }>("queue")
      .then((r) => {
        if (live) {
          setCases(r.cases);
          setCursor(r.next_cursor);
        }
      })
      .catch((e) => {
        if (live) setErr(explain(e));
      })
      .finally(() => {
        if (live) setReady(true);
      });
    return () => {
      live = false;
    };
  }, []);
  const tests: Record<string, (c: Case) => boolean> = {
    "All cases": () => true,
    Unassigned: (c) => !c.owner,
    Mine: (c) => c.owner === me.id,
    "Handoff pending": (c) => !!c.offered_to,
    "Verification pending": (c) =>
      c.mitigation === "reported_pending_verification",
    Reopened: (c) => c.reopened,
  };
  const visible = cases.filter(tests[filter]);
  return (
    <>
      <div className="titlebar">
        <div>
          <p className="eyebrow">Case management</p>
          <h1>Work queue</h1>
        </div>
        <a className="primary" href="/intake/">
          ＋ Evidence intake
        </a>
      </div>
      <div className="metrics">
        {[
          ["Visible cases", cases.length],
          ["Unassigned", cases.filter(tests.Unassigned).length],
          [
            "Awaiting verification",
            cases.filter(tests["Verification pending"]).length,
          ],
        ].map(([k, v]) => (
          <div key={k}>
            <span>{k}</span>
            <strong>{ready && !err ? v : "—"}</strong>
          </div>
        ))}
      </div>
      <section className="panel">
        <div className="panelhead">
          <h2>Cases</h2>
          <label className="inline">
            Filter{" "}
            <select value={filter} onChange={(e) => setFilter(e.target.value)}>
              {Object.keys(tests).map((k) => (
                <option key={k}>{k}</option>
              ))}
            </select>
          </label>
        </div>
        {err ? (
          <p role="alert">{err}</p>
        ) : !ready ? (
          <p>Loading cases…</p>
        ) : !visible.length ? (
          <div className="empty">
            <h3>No cases in this queue</h3>
            <p>
              {filter === "All cases"
                ? "Import an authorized observation to open an investigation."
                : "Choose another filter to see other authorized cases."}
            </p>
          </div>
        ) : (
          <div className="case-list">
            {visible.map((c) => (
              <a className="case-row" href={"/case/?id=" + c.id} key={c.id}>
                <span>
                  <strong>
                    {c.workflow_ready ? "Forwarder created" : "Historical case"}
                  </strong>
                  <small>{c.mailbox}</small>
                  <small>
                    Authorization {label(c.authorization).toLowerCase()} ·
                    Message impact {label(c.message_impact).toLowerCase()}
                  </small>
                </span>
                <Pill tone={c.state === "triage" ? "amber" : "teal"}>
                  {label(c.state)}
                </Pill>
                <span>{c.owner_label || "Unassigned"}</span>
                <span className="arrow" aria-hidden="true">
                  ↗
                </span>
              </a>
            ))}
          </div>
        )}
        {cursor && (
          <button disabled={paging} onClick={() => void load(cursor)}>
            Load more cases
          </button>
        )}
      </section>
    </>
  );
}
function Intake({ me }: { me: Me }) {
  const router = useRouter();
  const assets = me.assets.filter(
    (a) => a.can_record && a.sources.some((s) => s.intake),
  );
  const [assetId, setAsset] = useState(assets[0]?.id || ""),
    [sourceKey, setSource] = useState(""),
    [err, setErr] = useState(""),
    [busy, setBusy] = useState(false);
  const [manualId] = useState(() => crypto.randomUUID());
  const asset = assets.find((a) => a.id === assetId),
    sources = asset?.sources.filter((s) => s.intake) || [];
  const source =
    sources.find((s) => s.connection + "/" + s.policy === sourceKey) ||
    sources[0];
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!source) return;
    setBusy(true);
    setErr("");
    const field = Object.fromEntries(new FormData(e.currentTarget));
    try {
      const r = await api<{ id: string; outcome: string }>("intake", {
        asset_id: assetId,
        connection: source.connection,
        policy: source.policy,
        ...(source.family === "synthetic_hostinger"
          ? { source_key: field.source_key }
          : { import_id: manualId, record: 1 }),
        destination: field.destination,
        event_at: field.event_at,
        collected_at: field.collected_at,
        evidence_ref: field.evidence_ref,
      });
      if (
        r.outcome === "revision_review" ||
        r.outcome === "request_fresh_configuration"
      )
        sessionStorage.setItem("desk-intake-notice", r.outcome);
      router.push("/case/?id=" + r.id);
    } catch (error) {
      setErr(explain(error));
      setBusy(false);
    }
  }
  return (
    <>
      <p className="eyebrow">Source evidence</p>
      <h1>Evidence intake</h1>
      <p className="intro">
        Record a successful forwarder creation from an authorized mailbox action
        log.
      </p>
      {!assets.length ? (
        <p role="status">No mailbox in your scope permits intake.</p>
      ) : (
        <form className="panel form" onSubmit={submit}>
          <h2>Forwarder creation</h2>
          <div className="fields">
            <label>
              Mailbox
              <select
                name="asset_id"
                value={assetId}
                onChange={(e) => {
                  setAsset(e.target.value);
                  setSource("");
                }}
              >
                {assets.map((a) => (
                  <option value={a.id} key={a.id}>
                    {a.label}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Source and policy
              <select
                value={source ? source.connection + "/" + source.policy : ""}
                onChange={(e) => setSource(e.target.value)}
              >
                {sources.map((s) => (
                  <option
                    key={s.connection + s.policy}
                    value={s.connection + "/" + s.policy}
                  >
                    {label(s.family)} · {s.policy}
                  </option>
                ))}
              </select>
            </label>
            {source?.family === "synthetic_hostinger" && (
              <Field name="source_key" label="Source event key" />
            )}
            <Field
              name="destination"
              label="Forwarding destination"
              type="email"
            />
            <Field name="event_at" label="Event time (UTC)" time />
            <Field name="collected_at" label="Collection time (UTC)" time />
            <Field name="evidence_ref" label="Evidence reference" />
          </div>
          <Notice message={err} />
          <button className="primary" disabled={busy}>
            Import observation
          </button>
        </form>
      )}
    </>
  );
}
function Coverage({ me }: { me: Me }) {
  return (
    <>
      <p className="eyebrow">Collection scope</p>
      <h1>Source coverage</h1>
      <section className="panel">
        <h2>Authorized mailboxes</h2>
        {me.assets.map((a: Asset) => (
          <div className="coverage" key={a.id}>
            <strong>{a.label}</strong>
            {a.sources.length ? (
              a.sources.map((s) => (
                <span key={s.connection + s.policy}>
                  {label(s.family)} · {s.policy} ·{" "}
                  {s.recheck
                    ? "Configuration rechecks enabled"
                    : "Rechecks unavailable"}
                </span>
              ))
            ) : (
              <span>No authorized evidence source</span>
            )}
          </div>
        ))}
      </section>
    </>
  );
}
