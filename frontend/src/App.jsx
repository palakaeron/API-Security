/* eslint-disable no-unused-vars -- ESLint's base rule does not count JSX references. */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

const API_BASE = (import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000").replace(/\/$/, "");
const DEFAULT_SCAN = import.meta.env.VITE_DEFAULT_SCAN_ID || "";
const SEVERITIES = ["critical", "high", "medium", "low", "informational"];

const label = (value) => value ? value.replaceAll("_", " ") : "Not available";
const score = (value) => value === null || value === undefined ? "Not available" : Number(value).toFixed(1);

// ---------------------------------------------------------------------------
// Auth token: stored only in module-level memory, never in localStorage.
// ---------------------------------------------------------------------------
let _token = null;
function getToken() { return _token; }
function setToken(t) { _token = t; }
function clearToken() { _token = null; }

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------
async function apiFetch(path, options = {}) {
  const headers = { Accept: "application/json", ...options.headers };
  if (getToken()) headers["Authorization"] = `Bearer ${getToken()}`;
  if (options.body && typeof options.body === "string") headers["Content-Type"] = "application/json";
  const resp = await fetch(`${API_BASE}${path}`, { ...options, headers });
  return resp;
}

async function getJson(path) {
  const resp = await apiFetch(path);
  if (resp.status === 401) throw Object.assign(new Error("Session expired"), { status: 401 });
  if (!resp.ok) throw new Error(`Request failed (${resp.status})`);
  return resp.json();
}

async function postJson(path, body) {
  const resp = await apiFetch(path, { method: "POST", body: JSON.stringify(body) });
  if (resp.status === 401) throw Object.assign(new Error("Session expired"), { status: 401 });
  if (!resp.ok) {
    let detail = `Request failed (${resp.status})`;
    try { const data = await resp.json(); detail = data.detail || detail; } catch { /* ignore parse error */ }
    throw new Error(detail);
  }
  return resp.json();
}

async function patchJson(path, body) {
  const resp = await apiFetch(path, { method: "PATCH", body: JSON.stringify(body) });
  if (resp.status === 401) throw Object.assign(new Error("Session expired"), { status: 401 });
  if (!resp.ok) {
    let detail = `Request failed (${resp.status})`;
    try { const data = await resp.json(); detail = data.detail || detail; } catch { /* ignore parse error */ }
    throw new Error(detail);
  }
  return resp.json();
}

// ---------------------------------------------------------------------------
// Reusable UI atoms
// ---------------------------------------------------------------------------
function Pill({ value }) { return <span className={`pill pill-${value || "unknown"}`}>{label(value)}</span>; }
function Metric({ title, value, detail, tone = "cyan" }) { return <article className={`metric metric-${tone}`}><small>{title}</small><strong>{value}</strong><span>{detail}</span></article>; }
function State({ children, error = false }) { return <div className={`state ${error ? "state-error" : ""}`}>{children}</div>; }
function Retry({ message, retry }) { return <State error><strong>Could not load this view</strong><p>{message}</p><button className="button secondary" onClick={retry}>Retry</button></State>; }

// ---------------------------------------------------------------------------
// Login / Register form
// ---------------------------------------------------------------------------
function AuthForm({ onAuthenticated }) {
  const [mode, setMode] = useState("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      if (mode === "register") {
        await postJson("/auth/register", { email, password });
        // After registration fall through to login automatically.
      }
      const data = await postJson("/auth/login", { email, password });
      setToken(data.access_token);
      onAuthenticated();
    } catch (err) {
      setError(err.message || "Authentication failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-shell">
      <div className="auth-card">
        <div className="brand auth-brand">
          <span>⌁</span>
          <div><b>Sentinel</b><small>API security workspace</small></div>
        </div>
        <div className="auth-tabs">
          <button className={mode === "login" ? "active" : ""} onClick={() => { setMode("login"); setError(""); }}>Sign in</button>
          <button className={mode === "register" ? "active" : ""} onClick={() => { setMode("register"); setError(""); }}>Register</button>
        </div>
        <form onSubmit={submit} className="auth-form">
          <label>Email<input type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} required placeholder="you@example.com" /></label>
          <label>Password<input type="password" autoComplete={mode === "register" ? "new-password" : "current-password"} value={password} onChange={(e) => setPassword(e.target.value)} required placeholder={mode === "register" ? "12 characters minimum" : "Your password"} /></label>
          {error && <p className="auth-error">{error}</p>}
          <button type="submit" className="button primary" disabled={loading}>{loading ? "Please wait…" : mode === "register" ? "Create account" : "Sign in"}</button>
        </form>
        <p className="auth-note">Tokens are kept in memory only and expire after 30 minutes.</p>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------
function Overview({ summary, openFindings }) {
  const counts = summary.severity_counts || {};
  const coverage = Math.round((summary.detector_coverage || 0) * 100);
  return <div className="stack">
    <div className="heading"><div><small className="eyebrow">Dashboard overview</small><h1>Scan risk profile</h1></div><Pill value={summary.status} /></div>
    {summary.assessment_incomplete && <div className="notice warning"><b>Assessment incomplete.</b> Skipped, failed, or inconclusive checks mean the overall score is intentionally not reported as zero.</div>}
    {summary.status === "failed" && <div className="notice error">The scan failed before completing its assessment.</div>}
    {summary.status === "cancelled" && <div className="notice warning">The scan was cancelled. Partial findings remain available.</div>}
    <div className="metrics"><Metric title="Overall risk score" value={score(summary.overall_risk_score)} detail={summary.scoring_version ? `Methodology ${summary.scoring_version}` : "No completed score"} tone="violet" /><Metric title="Assessment" value={label(summary.assessment_status)} detail={`${summary.total_findings} finding${summary.total_findings === 1 ? "" : "s"}`} /><Metric title="Detector coverage" value={`${coverage}%`} detail={`${summary.executed_detectors} of ${summary.configured_detectors} executed`} tone="green" /><Metric title="Scoring version" value={summary.scoring_version || "Not available"} detail="Backend methodology" tone="amber" /></div>
    <div className="columns"><section className="panel"><div className="panel-head"><div><small className="eyebrow">Severity distribution</small><h2>Confirmed findings</h2></div><button className="link" onClick={openFindings}>View findings →</button></div><div className="severity-list">{SEVERITIES.map((item) => <div className="severity-row" key={item}><i className={`dot dot-${item}`} /><span>{label(item)}</span><div className="bar"><b className={`bar-${item}`} style={{ width: `${summary.total_findings ? (counts[item] / summary.total_findings) * 100 : 0}%` }} /></div><strong>{counts[item] || 0}</strong></div>)}</div></section><section className="panel"><small className="eyebrow">Execution coverage</small><h2>Detector status</h2><div className="coverage-list"><Coverage name="Configured" value={summary.configured_detectors} /><Coverage name="Executed" value={summary.executed_detectors} tone="good" /><Coverage name="Skipped" value={summary.skipped_detectors} tone="warn" /><Coverage name="Failed" value={summary.failed_detectors} tone="bad" /><Coverage name="Inconclusive" value={summary.inconclusive_detectors} tone="warn" /></div></section></div>
  </div>;
}
function Coverage({ name, value, tone = "" }) { return <div className="coverage"><span>{name}</span><b className={tone}>{value}</b></div>; }

// ---------------------------------------------------------------------------
// Findings list
// ---------------------------------------------------------------------------
function Findings({ data, loading, error, page, next, setPage, select, filters, setFilters, retry }) {
  const items = useMemo(() => data.items.filter((item) => (!filters.severity || item.risk_severity === filters.severity) && (!filters.status || item.status === filters.status)), [data.items, filters]);
  if (loading) return <State>Loading findings…</State>;
  if (error) return <Retry message={error} retry={retry} />;
  return <div className="stack"><div className="heading"><div><small className="eyebrow">Findings</small><h1>Security issues</h1></div><span className="muted">Page {page + 1}</span></div><div className="filters"><label>Risk severity<select value={filters.severity} onChange={(e) => setFilters({ ...filters, severity: e.target.value })}><option value="">All severities</option>{SEVERITIES.map((item) => <option key={item} value={item}>{label(item)}</option>)}</select></label><label>Status<select value={filters.status} onChange={(e) => setFilters({ ...filters, status: e.target.value })}><option value="">All statuses</option><option value="open">Open</option><option value="confirmed">Confirmed</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option></select></label></div>{data.items.length === 0 ? <State>No findings are available for this scan.</State> : items.length === 0 ? <State>No findings match these filters.</State> : <div className="table-panel"><div className="table-scroll"><table><thead><tr><th>Issue</th><th>Endpoint</th><th>Severity</th><th>Risk score</th><th>Status</th><th /></tr></thead><tbody>{items.map((item) => <tr key={item.id}><td><button className="issue" onClick={() => select(item.id)}>{item.issue_code || item.category}</button><small>{item.category}</small></td><td><code>{item.endpoint ? `${item.endpoint.method} ${item.endpoint.path}` : "Endpoint unavailable"}</code></td><td><span className={`severity-text text-${item.risk_severity || item.severity}`}>{label(item.risk_severity || item.severity)}</span></td><td><b>{score(item.risk_score)}</b></td><td><Pill value={item.status} /></td><td><button className="arrow" onClick={() => select(item.id)} aria-label="Open finding">→</button></td></tr>)}</tbody></table></div><div className="pagination"><button className="button secondary" disabled={!page} onClick={() => setPage(page - 1)}>← Previous</button><button className="button secondary" disabled={!next} onClick={() => setPage(page + 1)}>Next →</button></div></div>}</div>;
}

// ---------------------------------------------------------------------------
// Finding detail with status update and remediation
// ---------------------------------------------------------------------------
const STATUSES = [
  { value: "open", label: "Open" },
  { value: "confirmed", label: "Confirmed" },
  { value: "resolved", label: "Resolved" },
  { value: "false_positive", label: "False positive" },
];

function StatusUpdateForm({ findingId, currentStatus, onUpdated, onSessionExpired }) {
  const [selected, setSelected] = useState(currentStatus);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  const submit = async (e) => {
    e.preventDefault();
    if (selected === currentStatus) return;
    setSaving(true);
    setError("");
    try {
      const updated = await patchJson(`/findings/${findingId}`, { status: selected });
      onUpdated(updated);
    } catch (err) {
      if (err.status === 401) { onSessionExpired(); return; }
      setError(err.message || "Could not update status");
    } finally {
      setSaving(false);
    }
  };

  return (
    <form onSubmit={submit} className="status-form">
      <label className="status-label">
        <small className="eyebrow">Lifecycle status</small>
        <select value={selected} onChange={(e) => setSelected(e.target.value)}>
          {STATUSES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
        </select>
      </label>
      <button type="submit" className="button primary" disabled={saving || selected === currentStatus}>
        {saving ? "Saving…" : "Update status"}
      </button>
      {error && <p className="form-error">{error}</p>}
      <p className="status-note">Status applies only to this finding in this scan. The same vulnerability detected in a later scan will appear as a new open finding.</p>
    </form>
  );
}

function RemediationSection({ findingId, onSessionExpired }) {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [listError, setListError] = useState("");
  const [recommendation, setRecommendation] = useState("");
  const [notes, setNotes] = useState("");
  const [adding, setAdding] = useState(false);
  const [addError, setAddError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setListError("");
    try {
      const data = await getJson(`/findings/${findingId}/remediations`);
      setItems(data.items || []);
    } catch (err) {
      if (err.status === 401) { onSessionExpired(); return; }
      setListError(err.message || "Could not load remediations");
    } finally {
      setLoading(false);
    }
  }, [findingId, onSessionExpired]);

  useEffect(() => { load(); }, [load]);

  const submit = async (e) => {
    e.preventDefault();
    if (!recommendation.trim()) return;
    setAdding(true);
    setAddError("");
    try {
      const created = await postJson(`/findings/${findingId}/remediations`, {
        recommendation: recommendation.trim(),
        notes: notes.trim() || null,
      });
      setItems((prev) => [...prev, created]);
      setRecommendation("");
      setNotes("");
    } catch (err) {
      if (err.status === 401) { onSessionExpired(); return; }
      setAddError(err.message || "Could not add remediation");
    } finally {
      setAdding(false);
    }
  };

  return (
    <section className="panel">
      <div className="panel-head">
        <div><small className="eyebrow">Remediation</small><h2>Recommendations and notes</h2></div>
        <span className="muted">{items.length} record{items.length === 1 ? "" : "s"}</span>
      </div>

      <form onSubmit={submit} className="remediation-form">
        <label>
          <span>Recommendation</span>
          <textarea
            value={recommendation}
            onChange={(e) => setRecommendation(e.target.value)}
            rows={3}
            placeholder="Describe the recommended fix…"
            required
          />
        </label>
        <label>
          <span>Notes <span className="muted">(optional)</span></span>
          <textarea
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            rows={2}
            placeholder="Ticket reference, links, context…"
          />
        </label>
        <button type="submit" className="button primary" disabled={adding || !recommendation.trim()}>
          {adding ? "Adding…" : "Add remediation"}
        </button>
        {addError && <p className="form-error">{addError}</p>}
      </form>

      {loading ? (
        <State>Loading remediations…</State>
      ) : listError ? (
        <State error><strong>Could not load remediations</strong><p>{listError}</p><button className="button secondary" onClick={load}>Retry</button></State>
      ) : items.length === 0 ? (
        <p className="muted remediation-empty">No remediation records yet.</p>
      ) : (
        <div className="remediation-list">
          {items.map((item) => (
            <article className="remediation-item" key={item.id}>
              <div className="remediation-meta">
                <Pill value={item.verification_status} />
                <small>{new Date(item.created_at).toLocaleString()}</small>
              </div>
              <p className="remediation-rec">{item.recommendation}</p>
              {item.notes && <p className="remediation-notes">{item.notes}</p>}
            </article>
          ))}
        </div>
      )}
    </section>
  );
}

function Detail({ finding, loading, error, back, retry, onFindingUpdated, onSessionExpired }) {
  if (loading) return <State>Loading finding…</State>;
  if (error) return <Retry message={error} retry={retry} />;
  if (!finding) return <State>Select a finding from the findings list.</State>;
  return (
    <div className="stack">
      <button className="back" onClick={back}>← Back to findings</button>
      <div className="heading">
        <div>
          <small className="eyebrow">Finding detail</small>
          <h1>{finding.issue_code || finding.category}</h1>
          <p className="lead">{finding.endpoint ? `${finding.endpoint.method} ${finding.endpoint.path}` : "Endpoint information unavailable"}</p>
        </div>
        <Pill value={finding.status} />
      </div>

      <div className="columns">
        <section className="panel">
          <small className="eyebrow">Risk assessment</small>
          <div className="detail-score">{score(finding.risk_score)}</div>
          <p className="muted">Calculated risk score</p>
          <dl className="facts">
            <Fact name="Risk severity" value={label(finding.risk_severity)} />
            <Fact name="Detector severity" value={label(finding.severity)} />
            <Fact name="Confidence" value={score(finding.confidence)} />
            <Fact name="Impact" value={score(finding.impact)} />
            <Fact name="Exploitability" value={score(finding.exploitability)} />
            <Fact name="Scoring version" value={finding.scoring_version || "Not available"} />
          </dl>
        </section>
        <section className="panel">
          <small className="eyebrow">Issue information</small>
          <h2>{finding.category}</h2>
          <dl className="facts">
            <Fact name="Issue code" value={finding.issue_code || "Legacy detector result"} />
            <Fact name="Endpoint" value={finding.endpoint?.path || "Not available"} />
            <Fact name="HTTP method" value={finding.endpoint?.method || "Not available"} />
            <Fact name="Created" value={new Date(finding.created_at).toLocaleString()} />
          </dl>
          <StatusUpdateForm
            findingId={finding.id}
            currentStatus={finding.status}
            onUpdated={onFindingUpdated}
            onSessionExpired={onSessionExpired}
          />
        </section>
      </div>

      <RemediationSection
        findingId={finding.id}
        onSessionExpired={onSessionExpired}
      />

      <section className="panel">
        <div className="panel-head">
          <div><small className="eyebrow">Evidence</small><h2>Sanitized request and response</h2></div>
          <span className="muted">{finding.evidence?.length || 0} record{finding.evidence?.length === 1 ? "" : "s"}</span>
        </div>
        {finding.evidence?.length ? (
          <div className="evidence-list">
            {finding.evidence.map((item) => (
              <article className="evidence" key={item.id}>
                <small>{new Date(item.timestamp).toLocaleString()}</small>
                <div className="evidence-grid">
                  <EvidencePanel title="Request" value={item.request} />
                  <EvidencePanel title="Response" value={item.response} />
                  <EvidencePanel title="Context" value={item.context} />
                </div>
              </article>
            ))}
          </div>
        ) : (
          <State>No evidence is available for this finding.</State>
        )}
      </section>
    </div>
  );
}

function Fact({ name, value }) { return <div><dt>{name}</dt><dd>{value}</dd></div>; }
function EvidencePanel({ title, value }) { return <div><h3>{title}</h3><pre>{JSON.stringify(value, null, 2)}</pre></div>; }

// ---------------------------------------------------------------------------
// Root App
// ---------------------------------------------------------------------------
function App() {
  const [authenticated, setAuthenticated] = useState(Boolean(getToken()));
  const [menu, setMenu] = useState(false);
  const [view, setView] = useState("overview");
  const [input, setInput] = useState(DEFAULT_SCAN);
  const [scanId, setScanId] = useState(DEFAULT_SCAN);
  const [summary, setSummary] = useState(null);
  const [summaryState, setSummaryState] = useState({ loading: Boolean(DEFAULT_SCAN), error: "" });
  const [data, setData] = useState({ items: [], total: 0 });
  const [findingsState, setFindingsState] = useState({ loading: false, error: "" });
  const [page, setPage] = useState(0);
  const [findingId, setFindingId] = useState(null);
  const [finding, setFinding] = useState(null);
  const [findingState, setFindingState] = useState({ loading: false, error: "" });
  const [filters, setFilters] = useState({ severity: "", status: "" });

  const handleSessionExpired = useCallback(() => {
    clearToken();
    setAuthenticated(false);
  }, []);

  const loadSummary = useCallback(async (id = scanId) => {
    if (!id) return;
    setSummaryState({ loading: true, error: "" });
    try {
      setSummary(await getJson(`/scans/${encodeURIComponent(id)}/summary`));
      setSummaryState({ loading: false, error: "" });
    } catch (e) {
      if (e.status === 401) { handleSessionExpired(); return; }
      setSummary(null);
      setSummaryState({ loading: false, error: e.message });
    }
  }, [scanId, handleSessionExpired]);

  const loadFindings = useCallback(async (id = scanId, currentPage = page) => {
    if (!id) return;
    setFindingsState({ loading: true, error: "" });
    try {
      setData(await getJson(`/scans/${encodeURIComponent(id)}/findings?limit=20&offset=${currentPage * 20}`));
      setFindingsState({ loading: false, error: "" });
    } catch (e) {
      if (e.status === 401) { handleSessionExpired(); return; }
      setFindingsState({ loading: false, error: e.message });
    }
  }, [scanId, page, handleSessionExpired]);

  const loadFinding = useCallback(async (id) => {
    setFindingState({ loading: true, error: "" });
    try {
      setFinding(await getJson(`/findings/${encodeURIComponent(id)}`));
      setFindingState({ loading: false, error: "" });
    } catch (e) {
      if (e.status === 401) { handleSessionExpired(); return; }
      setFinding(null);
      setFindingState({ loading: false, error: e.message });
    }
  }, [handleSessionExpired]);

  useEffect(() => { if (authenticated && scanId) loadSummary(scanId); }, [authenticated, scanId, loadSummary]);
  useEffect(() => { if (authenticated && view === "findings" && scanId) loadFindings(scanId, page); }, [authenticated, view, scanId, page, loadFindings]);

  const navigate = (next) => { setView(next); setFinding(null); setFindingId(null); setMenu(false); };
  const submitScan = (e) => { e.preventDefault(); if (!input.trim()) return; setScanId(input.trim()); setPage(0); setFilters({ severity: "", status: "" }); navigate("overview"); };
  const selectFinding = (id) => { setFindingId(id); setView("detail"); loadFinding(id); };
  const handleSignOut = () => { clearToken(); setAuthenticated(false); };

  if (!authenticated) {
    return <AuthForm onAuthenticated={() => setAuthenticated(true)} />;
  }

  const content = !scanId
    ? <State><h2>Load a scan to begin</h2><p>Enter a scan ID above to open its risk dashboard.</p></State>
    : view === "overview"
      ? summaryState.loading
        ? <State>Loading dashboard data…</State>
        : summaryState.error
          ? <Retry message={summaryState.error} retry={() => loadSummary()} />
          : <Overview summary={summary} openFindings={() => navigate("findings")} />
      : view === "findings"
        ? <Findings
            data={data}
            loading={findingsState.loading}
            error={findingsState.error}
            page={page}
            next={(page + 1) * 20 < data.total}
            setPage={setPage}
            select={selectFinding}
            filters={filters}
            setFilters={setFilters}
            retry={() => loadFindings()}
          />
        : <Detail
            key={findingId}
            finding={finding}
            loading={findingState.loading}
            error={findingState.error}
            back={() => navigate("findings")}
            retry={() => loadFinding(findingId)}
            onFindingUpdated={(updated) => {
              setFinding(updated);
              setData((current) => ({
                ...current,
                items: current.items.map((item) =>
                  item.id === updated.id ? { ...item, status: updated.status } : item,
                ),
              }));
            }}
            onSessionExpired={handleSessionExpired}
          />;

  return (
    <div className="shell">
      <button className="mobile-menu" onClick={() => setMenu(!menu)} aria-label="Toggle navigation">☰</button>
      {menu && <button className="scrim" onClick={() => setMenu(false)} aria-label="Close navigation" />}
      <aside className={`sidebar ${menu ? "open" : ""}`}>
        <div className="brand">
          <span>⌁</span>
          <div><b>Sentinel</b><small>API security workspace</small></div>
        </div>
        <nav>
          <button className={view === "overview" ? "active" : ""} onClick={() => navigate("overview")}>◈ <span>Overview</span></button>
          <button className={view !== "overview" ? "active" : ""} onClick={() => navigate("findings")}>⌕ <span>Findings</span></button>
        </nav>
        <footer>
          <i /> Controlled lab mode
          <br />
          <button className="sign-out-btn" onClick={handleSignOut}>Sign out</button>
        </footer>
      </aside>
      <main className="main">
        <header>
          <form onSubmit={submitScan}>
            <label htmlFor="scan-id">Selected scan</label>
            <input id="scan-id" value={input} onChange={(e) => setInput(e.target.value)} placeholder="Enter scan ID" inputMode="numeric" />
            <button className="button primary">Load scan</button>
          </form>
          {scanId && <span className="scan-context">Scan #{scanId}</span>}
        </header>
        <div className="content">{content}</div>
      </main>
    </div>
  );
}

export default App;
