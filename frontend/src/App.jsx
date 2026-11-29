/* eslint-disable no-unused-vars -- ESLint's base rule does not count JSX references. */
import { useCallback, useEffect, useState } from "react";

import { createApiClient } from "./api.js";
import { resolveRoute } from "./routes.js";
import { getAllCollectionItems, loadWorkspace } from "./workspace.js";

const API_BASE = (import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000").replace(/\/$/, "");

const label = (value) => value ? value.replaceAll("_", " ") : "Not available";
const score = (value) => value === null || value === undefined ? "Not available" : Number(value).toFixed(1);

// ---------------------------------------------------------------------------
// Auth token: stored only in module-level memory, never in localStorage.
// ---------------------------------------------------------------------------
let _token = null;
function getToken() { return _token; }
function setToken(t) { _token = t; }
function clearToken() { _token = null; }

const { getJson, getBlob, postJson, patchJson } = createApiClient({
  baseUrl: API_BASE,
  getToken,
});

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
      setError(
        mode === "login" && err.status === 401
          ? "Email or password is incorrect."
          : err.message || "Authentication failed",
      );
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

function Dashboard({ workspace, refreshing, onRefresh, onNavigate }) {
  const activeScans = workspace.scans.filter((scan) =>
    ["pending", "running"].includes(scan.status),
  ).length;

  return (
    <div className="stack">
      <div className="heading">
        <div>
          <small className="eyebrow">Workspace</small>
          <h1>Security dashboard</h1>
          <p className="muted">An overview of APIs and recent scan activity.</p>
        </div>
        <button className="button secondary" onClick={onRefresh} disabled={refreshing}>
          {refreshing ? "Refreshing…" : "Refresh"}
        </button>
      </div>
      <div className="metrics">
        <Metric title="Projects" value={workspace.projects.length} detail="Owned by your account" />
        <Metric title="Registered APIs" value={workspace.apis.length} detail="Across your projects" tone="violet" />
        <Metric title="Scans recorded" value={workspace.totalScans} detail="Across your registered APIs" tone="green" />
        <Metric title="Active recent scans" value={activeScans} detail={`Among ${workspace.scans.length} most recent scan records`} tone="amber" />
      </div>
      <section className="panel">
        <div className="panel-head">
          <div><small className="eyebrow">Latest activity</small><h2>Recent scans</h2></div>
          <button className="link" onClick={() => onNavigate("/scans")}>View scans →</button>
        </div>
        {!workspace.scans.length ? (
          <State>
            <h2>No scans yet</h2>
            <p>Register an API, import its endpoint inventory, and start a scan.</p>
            <button className="button primary" onClick={() => onNavigate("/apis")}>Manage APIs</button>
          </State>
        ) : (
          <ScanTable scans={workspace.scans.slice(0, 8)} onNavigate={onNavigate} />
        )}
      </section>
      <section className="panel">
        <div className="panel-head">
          <div><small className="eyebrow">Inventory</small><h2>Your APIs</h2></div>
          <button className="link" onClick={() => onNavigate("/apis")}>Manage APIs →</button>
        </div>
        {!workspace.apis.length ? (
          <p className="muted">No APIs are registered yet.</p>
        ) : (
          <div className="api-card-grid">
            {workspace.apis.slice(0, 6).map((api) => (
              <button
                className="api-card"
                key={api.id}
                onClick={() => onNavigate(`/apis/${api.id}`)}
              >
                <span className="eyebrow">{api.projectName}</span>
                <strong>{api.name}</strong>
                <small>{api.base_url || "Base URL not configured"}</small>
              </button>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

function ScanTable({ scans, onNavigate }) {
  return (
    <div className="table-panel">
      <div className="table-scroll">
        <table>
          <thead><tr><th>Scan</th><th>API</th><th>Status</th><th>Assessment</th><th>Created</th><th /></tr></thead>
          <tbody>
            {scans.map((scan) => (
              <tr key={scan.id}>
                <td><button className="issue" onClick={() => onNavigate(`/scans/${scan.id}`)}>Scan #{scan.id}</button></td>
                <td>
                  <button className="issue" onClick={() => onNavigate(`/apis/${scan.api_id}`)}>
                    {scan.apiName || `API #${scan.api_id}`}
                  </button>
                  {scan.projectName && <small>{scan.projectName}</small>}
                </td>
                <td><Pill value={scan.status} /></td>
                <td>{label(scan.assessment_status)}</td>
                <td>{new Date(scan.created_at).toLocaleString()}</td>
                <td><button className="arrow" onClick={() => onNavigate(`/scans/${scan.id}`)} aria-label={`Open scan ${scan.id}`}>→</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function ApiDirectory({ workspace, onCreateProject, onCreateApi, onNavigate }) {
  const [projectName, setProjectName] = useState("");
  const [projectBusy, setProjectBusy] = useState(false);
  const [projectError, setProjectError] = useState("");
  const [projectSuccess, setProjectSuccess] = useState("");
  const [selectedProject, setSelectedProject] = useState("");
  const [apiName, setApiName] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [apiBusy, setApiBusy] = useState(false);
  const [apiError, setApiError] = useState("");
  const [apiSuccess, setApiSuccess] = useState("");

  useEffect(() => {
    if (!workspace.projects.some((project) => String(project.id) === selectedProject)) {
      setSelectedProject(workspace.projects[0] ? String(workspace.projects[0].id) : "");
    }
  }, [workspace.projects, selectedProject]);

  const submitProject = async (event) => {
    event.preventDefault();
    setProjectBusy(true);
    setProjectError("");
    setProjectSuccess("");
    try {
      const project = await onCreateProject(projectName.trim());
      setProjectName("");
      setProjectSuccess(`Project "${project.name}" created.`);
    } catch (error) {
      setProjectError(error.message || "Could not create project.");
    } finally {
      setProjectBusy(false);
    }
  };

  const submitApi = async (event) => {
    event.preventDefault();
    setApiBusy(true);
    setApiError("");
    setApiSuccess("");
    try {
      const api = await onCreateApi(Number(selectedProject), {
        name: apiName.trim(),
        base_url: baseUrl.trim(),
      });
      setApiName("");
      setBaseUrl("");
      setApiSuccess(`API "${api.name}" registered.`);
      onNavigate(`/apis/${api.id}`);
    } catch (error) {
      setApiError(error.message || "Could not register API.");
    } finally {
      setApiBusy(false);
    }
  };

  return (
    <div className="stack">
      <div className="heading">
        <div><small className="eyebrow">Inventory</small><h1>API management</h1></div>
        <button className="button primary" onClick={() => document.getElementById("register-api")?.scrollIntoView({ behavior: "smooth" })}>
          Register API
        </button>
      </div>
      <section className="panel">
        <div className="panel-head"><div><small className="eyebrow">Owned projects</small><h2>Projects</h2></div></div>
        {!workspace.projects.length ? (
          <State><h2>Create a project to get started</h2><p>Projects organize APIs owned by your account.</p></State>
        ) : (
          <div className="project-list">
            {workspace.projects.map((project) => (
              <div className="project-row" key={project.id}>
                <strong>{project.name}</strong><span>Project #{project.id}</span>
              </div>
            ))}
          </div>
        )}
        <form className="inline-form" onSubmit={submitProject}>
          <label className="field"><span>New project</span><input value={projectName} onChange={(event) => setProjectName(event.target.value)} maxLength={200} required placeholder="Project name" /></label>
          <button className="button secondary" disabled={projectBusy || !projectName.trim()}>{projectBusy ? "Creating…" : "Create project"}</button>
          {projectError && <p className="form-error">{projectError}</p>}
          {projectSuccess && <p className="form-success" role="status">{projectSuccess}</p>}
        </form>
      </section>
      <section className="panel">
        <div className="panel-head"><div><small className="eyebrow">Registered targets</small><h2>APIs</h2></div></div>
        {!workspace.apis.length ? (
          <State><h2>No APIs registered</h2><p>Register an API with its controlled base URL, then import its endpoint inventory.</p></State>
        ) : (
          <div className="api-card-grid">
            {workspace.apis.map((api) => (
              <article className="api-card-wrap" key={api.id}>
                <button className="api-card" onClick={() => onNavigate(`/apis/${api.id}`)}>
                  <span className="eyebrow">{api.projectName}</span>
                  <strong>{api.name}</strong>
                  <small>{api.base_url || "Base URL not configured"}</small>
                  {api.version && <small>Version {api.version}</small>}
                </button>
                <div className="card-actions">
                  <button className="link" onClick={() => onNavigate(`/apis/${api.id}/discovery`)}>Discovery</button>
                  <button className="link" onClick={() => onNavigate(`/apis/${api.id}/scans`)}>Scans</button>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>
      <section className="panel" id="register-api">
        <div className="panel-head"><div><small className="eyebrow">Registration</small><h2>Register an API</h2></div></div>
        {!workspace.projects.length ? (
          <p className="muted">Create a project before registering an API.</p>
        ) : (
          <form className="form-grid" onSubmit={submitApi}>
            <label className="field"><span>Project</span>
              <select value={selectedProject} onChange={(event) => setSelectedProject(event.target.value)} required>
                {workspace.projects.map((project) => <option value={project.id} key={project.id}>{project.name}</option>)}
              </select>
            </label>
            <label className="field"><span>API name</span><input value={apiName} onChange={(event) => setApiName(event.target.value)} maxLength={200} required placeholder="Synthetic users API" /></label>
            <label className="field field-wide"><span>Base URL</span><input type="url" value={baseUrl} onChange={(event) => setBaseUrl(event.target.value)} required placeholder="http://127.0.0.1:8101" /></label>
            {apiError && <p className="form-error">{apiError}</p>}
            {apiSuccess && <p className="form-success" role="status">{apiSuccess}</p>}
            <button className="button primary" disabled={apiBusy || !apiName.trim() || !baseUrl.trim()}>
              {apiBusy ? "Registering…" : "Register API"}
            </button>
          </form>
        )}
      </section>
    </div>
  );
}

function ApiDetailPage({ apiId, onNavigate, onSessionExpired }) {
  const [data, setData] = useState(null);
  const [state, setState] = useState({ loading: true, error: "" });
  const load = useCallback(async () => {
    setState({ loading: true, error: "" });
    try {
      const [api, endpoints] = await Promise.all([
        getJson(`/apis/${apiId}`),
        getAllCollectionItems({ getJson }, `/apis/${apiId}/endpoints`),
      ]);
      setData({ api, endpoints });
      setState({ loading: false, error: "" });
    } catch (error) {
      if (error.status === 401) onSessionExpired();
      else setState({ loading: false, error: error.message || "Could not load API details." });
    }
  }, [apiId, onSessionExpired]);

  useEffect(() => { load(); }, [load]);
  if (state.loading) return <State>Loading API and endpoint inventory…</State>;
  if (state.error) return <Retry message={state.error} retry={load} />;

  return (
    <div className="stack">
      <div className="heading">
        <div>
          <small className="eyebrow">API inventory · Project #{data.api.project_id}</small>
          <h1>{data.api.name}</h1>
          <p className="lead">{data.api.base_url || "Base URL not configured"}</p>
        </div>
        <div className="heading-actions">
          <button className="button secondary" onClick={() => onNavigate(`/apis/${apiId}/discovery`)}>Import discovery</button>
          <button className="button primary" onClick={() => onNavigate(`/apis/${apiId}/scans/new`)}>Start scan</button>
        </div>
      </div>
      <section className="panel">
        <div className="panel-head">
          <div><small className="eyebrow">Discovered inventory</small><h2>Endpoints</h2></div>
          <span className="muted">{data.endpoints.length} endpoint{data.endpoints.length === 1 ? "" : "s"}</span>
        </div>
        {!data.endpoints.length ? (
          <State><h2>Endpoint inventory is empty</h2><p>Import an OpenAPI 3.x document or Postman Collection v2.1 to prepare this API for scanning.</p><button className="button primary" onClick={() => onNavigate(`/apis/${apiId}/discovery`)}>Import endpoints</button></State>
        ) : (
          <div className="table-panel"><div className="table-scroll"><table>
            <thead><tr><th>Method</th><th>Path</th><th>Source</th><th>Traffic seen</th><th>Deprecated</th></tr></thead>
            <tbody>{data.endpoints.map((endpoint) => (
              <tr key={endpoint.id}>
                <td><span className="method-chip">{endpoint.method}</span></td>
                <td><code>{endpoint.path}</code></td>
                <td>{label(endpoint.source)}</td>
                <td>{endpoint.seen_in_traffic ? "Yes" : "No"}</td>
                <td>{endpoint.deprecated ? "Yes" : "No"}</td>
              </tr>
            ))}</tbody>
          </table></div></div>
        )}
      </section>
      <section className="panel link-panel">
        <div><small className="eyebrow">Workflow</small><h2>Discovery and scans</h2><p className="muted">Imports add validated paths and methods to this API's inventory. Scans use the registered base URL and existing target-safety controls.</p></div>
        <div className="heading-actions">
          <button className="button secondary" onClick={() => onNavigate(`/apis/${apiId}/discovery`)}>Discovery import</button>
          <button className="button secondary" onClick={() => onNavigate(`/apis/${apiId}/scans`)}>View scans</button>
        </div>
      </section>
    </div>
  );
}

function DiscoveryPage({ apiId, apiName, onNavigate, onSessionExpired }) {
  const [format, setFormat] = useState("openapi");
  const [file, setFile] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const submit = async (event) => {
    event.preventDefault();
    if (!file) return;
    const form = event.currentTarget;
    setBusy(true);
    setError("");
    setSuccess("");
    try {
      const content = await file.text();
      const result = await postJson(`/apis/${apiId}/discovery/import`, { format, content });
      setSuccess(`Import complete: ${result.imported} new endpoint${result.imported === 1 ? "" : "s"} added. Existing path/method records were left unchanged.`);
      setFile(null);
      form.reset();
    } catch (requestError) {
      if (requestError.status === 401) onSessionExpired();
      else setError(requestError.message || "Could not import this document.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <button className="back" onClick={() => onNavigate(`/apis/${apiId}`)}>← Back to {apiName || `API #${apiId}`}</button>
      <div className="heading"><div><small className="eyebrow">Discovery</small><h1>Import endpoints</h1><p className="muted">Import endpoint metadata for {apiName || `API #${apiId}`}. Imported target URLs are not contacted.</p></div></div>
      <section className="panel">
        <form className="form-stack" onSubmit={submit}>
          <label className="field"><span>Document format</span>
            <select value={format} onChange={(event) => setFormat(event.target.value)}>
              <option value="openapi">OpenAPI 3.x</option>
              <option value="postman">Postman Collection v2.1</option>
            </select>
          </label>
          <label className="field"><span>Document file</span><input type="file" accept=".json,.yaml,.yml,application/json,text/yaml" onChange={(event) => setFile(event.target.files?.[0] || null)} required /></label>
          <p className="muted">The file is sent directly to the authenticated import endpoint and is not retained in browser storage. Postman scripts are not executed.</p>
          {error && <div className="notice error" role="alert">{error}</div>}
          {success && <div className="notice success" role="status">{success}</div>}
          <div className="heading-actions">
            <button className="button primary" disabled={busy || !file}>{busy ? "Importing…" : "Import document"}</button>
            <button type="button" className="button secondary" onClick={() => onNavigate(`/apis/${apiId}`)}>View endpoint inventory</button>
          </div>
        </form>
      </section>
    </div>
  );
}

function ScanSetupPage({ apiId, onNavigate, onSessionExpired }) {
  const [data, setData] = useState(null);
  const [selectedPath, setSelectedPath] = useState("");
  const [graphqlPath, setGraphqlPath] = useState("");
  const [state, setState] = useState({ loading: true, error: "" });
  const [busy, setBusy] = useState(false);
  const [createError, setCreateError] = useState("");

  const load = useCallback(async () => {
    setState({ loading: true, error: "" });
    try {
      const [api, endpoints] = await Promise.all([
        getJson(`/apis/${apiId}`),
        getAllCollectionItems({ getJson }, `/apis/${apiId}/endpoints`),
      ]);
      const methodsByPath = new Map();
      for (const endpoint of endpoints) {
        const methods = methodsByPath.get(endpoint.path) || new Set();
        methods.add(endpoint.method.toUpperCase());
        methodsByPath.set(endpoint.path, methods);
      }
      const supportedPaths = [...methodsByPath]
        .filter(([, methods]) => methods.has("GET") && methods.has("POST"))
        .map(([path]) => path);
      const postPaths = endpoints
        .filter((endpoint) => endpoint.method.toUpperCase() === "POST")
        .map((endpoint) => endpoint.path);
      setData({ api, supportedPaths, postPaths: [...new Set(postPaths)] });
      setSelectedPath(supportedPaths[0] || "");
      setState({ loading: false, error: "" });
    } catch (error) {
      if (error.status === 401) onSessionExpired();
      else setState({ loading: false, error: error.message || "Could not load scan configuration." });
    }
  }, [apiId, onSessionExpired]);

  useEffect(() => { load(); }, [load]);

  const submit = async (event) => {
    event.preventDefault();
    setBusy(true);
    setCreateError("");
    try {
      const detectorConfig = { endpoint_path: selectedPath };
      if (graphqlPath) detectorConfig.graphql_path = graphqlPath;
      const scan = await postJson(`/apis/${apiId}/scans`, {
        detectors: ["misconfiguration"],
        detector_config: { misconfiguration: detectorConfig },
      });
      onNavigate(`/scans/${scan.id}`);
    } catch (error) {
      if (error.status === 401) onSessionExpired();
      else setCreateError(error.message || "Could not start scan.");
    } finally {
      setBusy(false);
    }
  };

  if (state.loading) return <State>Loading endpoint inventory for scan setup…</State>;
  if (state.error) return <Retry message={state.error} retry={load} />;

  return (
    <div className="stack">
      <button className="back" onClick={() => onNavigate(`/apis/${apiId}`)}>← Back to API</button>
      <div className="heading"><div><small className="eyebrow">Scan setup</small><h1>{data.api.name}</h1><p className="muted">The dashboard starts the existing misconfiguration detector without requesting or storing credentials.</p></div></div>
      {!data.api.base_url && <div className="notice warning">This API has no base URL. Register it with a controlled base URL before scanning.</div>}
      {!data.supportedPaths.length ? (
        <State><h2>No scannable paths found</h2><p>This detector requires both GET and POST operations for a path. Import or ingest a suitable endpoint inventory first.</p><button className="button primary" onClick={() => onNavigate(`/apis/${apiId}/discovery`)}>Import endpoints</button></State>
      ) : (
        <section className="panel">
          <form className="form-stack" onSubmit={submit}>
            <label className="field"><span>Endpoint path</span>
              <select value={selectedPath} onChange={(event) => setSelectedPath(event.target.value)} required>
                {data.supportedPaths.map((path) => <option value={path} key={path}>{path}</option>)}
              </select>
            </label>
            <label className="field"><span>Optional GraphQL endpoint</span>
              <select value={graphqlPath} onChange={(event) => setGraphqlPath(event.target.value)}>
                <option value="">Do not run GraphQL introspection</option>
                {data.postPaths.map((path) => <option value={path} key={path}>{path}</option>)}
              </select>
            </label>
            <p className="muted">The backend validates endpoint methods and the target allowlist before executing requests. This form does not accept a replacement target URL.</p>
            {createError && <div className="notice error" role="alert">{createError}</div>}
            <button className="button primary" disabled={busy || !selectedPath || !data.api.base_url}>{busy ? "Starting scan…" : "Start scan"}</button>
          </form>
        </section>
      )}
    </div>
  );
}

function ApiScansPage({ apiId, onNavigate, onSessionExpired }) {
  const [data, setData] = useState(null);
  const [state, setState] = useState({ loading: true, error: "" });
  const load = useCallback(async () => {
    setState({ loading: true, error: "" });
    try {
      const [api, scans] = await Promise.all([
        getJson(`/apis/${apiId}`),
        getAllCollectionItems({ getJson }, `/apis/${apiId}/scans`, 100),
      ]);
      scans.sort((left, right) => Date.parse(right.created_at) - Date.parse(left.created_at));
      setData({ api, scans });
      setState({ loading: false, error: "" });
    } catch (error) {
      if (error.status === 401) onSessionExpired();
      else setState({ loading: false, error: error.message || "Could not load scans." });
    }
  }, [apiId, onSessionExpired]);
  useEffect(() => { load(); }, [load]);

  if (state.loading) return <State>Loading API scans…</State>;
  if (state.error) return <Retry message={state.error} retry={load} />;
  return (
    <div className="stack">
      <div className="heading">
        <div><small className="eyebrow">Scan management · {data.api.name}</small><h1>Scans</h1></div>
        <button className="button primary" onClick={() => onNavigate(`/apis/${apiId}/scans/new`)}>Start scan</button>
      </div>
      {!data.scans.length ? (
        <State><h2>No scans for this API</h2><p>Start a scan after confirming its endpoint inventory and registered base URL.</p><button className="button primary" onClick={() => onNavigate(`/apis/${apiId}/scans/new`)}>Configure scan</button></State>
      ) : <ScanTable scans={data.scans.map((scan) => ({ ...scan, apiName: data.api.name }))} onNavigate={onNavigate} />}
    </div>
  );
}

function ScansPage({ workspace, onNavigate, onRefresh, refreshing }) {
  const [apiFilter, setApiFilter] = useState("");
  const scans = workspace.scans.filter((scan) => !apiFilter || String(scan.api_id) === apiFilter);
  return (
    <div className="stack">
      <div className="heading">
        <div><small className="eyebrow">Scan management</small><h1>Scans</h1><p className="muted">{workspace.totalScans} scans recorded across your APIs. Recent table rows are loaded from each API's scan list.</p></div>
        <button className="button secondary" onClick={onRefresh} disabled={refreshing}>{refreshing ? "Refreshing…" : "Refresh"}</button>
      </div>
      <label className="field filter-field"><span>Filter by API</span>
        <select value={apiFilter} onChange={(event) => setApiFilter(event.target.value)}>
          <option value="">All APIs</option>
          {workspace.apis.map((api) => <option value={api.id} key={api.id}>{api.name} · {api.projectName}</option>)}
        </select>
      </label>
      {!scans.length ? (
        <State><h2>No scans to display</h2><p>{workspace.apis.length ? "Start a scan from an API's scan setup." : "Register an API before starting a scan."}</p><button className="button primary" onClick={() => onNavigate("/apis")}>View APIs</button></State>
      ) : <ScanTable scans={scans} onNavigate={onNavigate} />}
    </div>
  );
}

function downloadFile(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function ScanReportSection({ scanId, onSessionExpired }) {
  const [report, setReport] = useState(null);
  const [state, setState] = useState({ loading: true, error: "" });
  const [downloading, setDownloading] = useState("");
  const [downloadError, setDownloadError] = useState("");

  const load = useCallback(async () => {
    setState({ loading: true, error: "" });
    try {
      setReport(await getJson(`/scans/${scanId}/report`));
      setState({ loading: false, error: "" });
    } catch (error) {
      if (error.status === 401) onSessionExpired();
      else setState({ loading: false, error: error.message || "Could not load the scan report." });
    }
  }, [scanId, onSessionExpired]);

  useEffect(() => { load(); }, [load]);

  const downloadJson = () => {
    setDownloadError("");
    try {
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
      downloadFile(blob, `scan-report-${scanId}.json`);
    } catch (error) {
      setDownloadError(error.message || "Could not download the JSON report.");
    }
  };

  const downloadCsv = async () => {
    setDownloading("csv");
    setDownloadError("");
    try {
      const blob = await getBlob(`/scans/${scanId}/report.csv`);
      downloadFile(blob, `scan-report-${scanId}.csv`);
    } catch (error) {
      if (error.status === 401) onSessionExpired();
      else setDownloadError(error.message || "Could not download the CSV report.");
    } finally {
      setDownloading("");
    }
  };

  return (
    <section className="panel scan-report">
      <div className="panel-head">
        <div><small className="eyebrow">Reporting</small><h2>Completed scan report</h2></div>
        {report && (
          <div className="heading-actions">
            <button className="button secondary" onClick={downloadJson}>Download JSON</button>
            <button className="button secondary" onClick={downloadCsv} disabled={Boolean(downloading)}>
              {downloading === "csv" ? "Preparing CSV…" : "Download CSV"}
            </button>
          </div>
        )}
      </div>
      {state.loading ? (
        <State>Loading scan report…</State>
      ) : state.error ? (
        <State error><strong>Could not load report</strong><p>{state.error}</p><button className="button secondary" onClick={load}>Retry</button></State>
      ) : !report ? (
        <State>The scan report is unavailable.</State>
      ) : (
        <div className="report-content">
          {downloadError && <div className="notice error" role="alert">Export failed: {downloadError}</div>}
          <div className="report-meta">
            <span><small>API</small><strong>{report.api.name}</strong></span>
            <span><small>Completed</small><strong>{report.scan.completed_at ? new Date(report.scan.completed_at).toLocaleString() : "Not recorded"}</strong></span>
            <span><small>Detectors executed</small><strong>{report.detectors_executed.length ? report.detectors_executed.map(label).join(", ") : "None recorded"}</strong></span>
          </div>
          <div className="report-summary">
            <Metric title="Overall risk score" value={score(report.risk_summary.overall_risk_score)} detail={report.risk_summary.assessment_complete ? "Assessment complete" : "Assessment incomplete"} tone="violet" />
            <Metric title="Total findings" value={report.risk_summary.total_findings} detail="For this completed scan" />
            <Metric title="Assessment" value={label(report.risk_summary.assessment_status)} detail={report.risk_summary.scoring_version || "No completed score"} tone="amber" />
          </div>
          <div className="report-severity">
            <h3>Finding counts by severity</h3>
            <div>{Object.entries(report.severity_counts).map(([severity, count]) => (
              <span key={severity}><Pill value={severity} /> <strong>{count}</strong></span>
            ))}</div>
          </div>
          {!report.findings.length ? (
            <State>This completed scan has no findings to report.</State>
          ) : (
            <div className="report-findings">
              {report.findings.map((finding) => (
                <article className="report-finding" key={finding.id}>
                  <div className="report-finding-head">
                    <div><strong>{finding.issue_code || finding.category}</strong><small>{finding.endpoint ? `${finding.endpoint.method} ${finding.endpoint.path}` : "Endpoint information unavailable"}</small></div>
                    <div><Pill value={finding.severity} /> <Pill value={finding.status} /></div>
                  </div>
                  <p>{finding.description || "No per-finding description is available for this legacy finding."}</p>
                  {finding.remediations.length > 0 && (
                    <div className="report-remediations">
                      <strong>Remediation</strong>
                      {finding.remediations.map((item, index) => (
                        <div key={`${finding.id}-remediation-${index}`}>
                          <p>{item.recommendation}</p>
                          {item.notes && <small>{item.notes}</small>}
                          <Pill value={item.verification_status} />
                        </div>
                      ))}
                    </div>
                  )}
                </article>
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  );
}

function ScanDetailPage({ scanId, onNavigate, onSessionExpired }) {
  const [data, setData] = useState(null);
  const [state, setState] = useState({
    loading: true,
    error: "",
    summaryError: "",
    findingsError: "",
  });
  const [refreshing, setRefreshing] = useState(false);

  const load = useCallback(async (background = false) => {
    if (!background) setState((current) => ({ ...current, loading: true, error: "" }));
    setRefreshing(true);
    const [scanResult, summaryResult, findingsResult] = await Promise.allSettled([
      getJson(`/scans/${scanId}`),
      getJson(`/scans/${scanId}/summary`),
      getJson(`/scans/${scanId}/findings?limit=20&offset=0`),
    ]);
    const results = [scanResult, summaryResult, findingsResult];
    if (results.some((result) => result.status === "rejected" && result.reason?.status === 401)) {
      onSessionExpired();
      setRefreshing(false);
      return;
    }
    if (scanResult.status === "rejected") {
      setState({
        loading: false,
        error: scanResult.reason.message || "Could not load scan.",
        summaryError: "",
        findingsError: "",
      });
      setRefreshing(false);
      return;
    }
    setData({
      scan: scanResult.value,
      summary: summaryResult.status === "fulfilled" ? summaryResult.value : null,
      findings: findingsResult.status === "fulfilled" ? findingsResult.value : { items: [], total: 0 },
    });
    setState({
      loading: false,
      error: "",
      summaryError: summaryResult.status === "rejected"
        ? summaryResult.reason.message || "Scan summary is not available."
        : "",
      findingsError: findingsResult.status === "rejected"
        ? findingsResult.reason.message || "Findings are not available."
        : "",
    });
    setRefreshing(false);
  }, [scanId, onSessionExpired]);

  useEffect(() => { load(); }, [load]);
  const scanStatus = data?.scan.status;
  useEffect(() => {
    if (!["pending", "running"].includes(scanStatus)) return undefined;
    const timer = window.setInterval(() => load(true), 5000);
    return () => window.clearInterval(timer);
  }, [scanStatus, load]);

  if (state.loading && !data) return <State>Loading scan results…</State>;
  if (state.error) return <Retry message={state.error} retry={() => load()} />;
  if (!data) return <State>Scan details are unavailable.</State>;

  return (
    <div className="stack">
      <div className="heading">
        <div><small className="eyebrow">Scan #{data.scan.id} · API #{data.scan.api_id}</small><h1>Scan results</h1><p className="muted">Created {new Date(data.scan.created_at).toLocaleString()}</p></div>
        <div className="heading-actions"><Pill value={data.scan.status} /><button className="button secondary" onClick={() => load()} disabled={refreshing}>{refreshing ? "Refreshing…" : "Refresh status"}</button></div>
      </div>
      <div className="heading-actions">
        <button className="link" onClick={() => onNavigate(`/apis/${data.scan.api_id}`)}>View API inventory →</button>
        <button className="link" onClick={() => onNavigate(`/apis/${data.scan.api_id}/scans`)}>All scans for this API →</button>
      </div>
      {data.scan.error_summary && <div className="notice error">{data.scan.error_summary}</div>}
      {state.summaryError && <div className="notice warning">{state.summaryError}</div>}
      {data.summary && (
        <>
          {data.summary.assessment_incomplete && <div className="notice warning">Assessment incomplete. A missing score is not a zero-risk result.</div>}
          <div className="metrics">
            <Metric title="Overall risk score" value={score(data.summary.overall_risk_score)} detail={data.summary.scoring_version || "No completed score"} tone="violet" />
            <Metric title="Findings" value={data.summary.total_findings} detail="For this scan" />
            <Metric title="Detector coverage" value={`${Math.round(data.summary.detector_coverage * 100)}%`} detail={`${data.summary.executed_detectors} of ${data.summary.configured_detectors} executed`} tone="green" />
            <Metric title="Assessment" value={label(data.summary.assessment_status)} detail={data.summary.assessment_complete ? "Complete" : "Incomplete"} tone="amber" />
          </div>
        </>
      )}
      <section className="panel">
        <div className="panel-head"><div><small className="eyebrow">Execution</small><h2>Detector results</h2></div></div>
        {!data.scan.detector_results.length ? <State>No detector results have been recorded yet.</State> : (
          <div className="detector-list">
            {data.scan.detector_results.map((result, index) => (
              <article className="detector-row" key={`${result.detector}-${index}`}>
                <div><strong>{label(result.detector)}</strong><small>{result.reason || `${result.finding_count ?? 0} findings`}</small></div>
                <Pill value={result.status} />
              </article>
            ))}
          </div>
        )}
      </section>
      <section className="panel">
        <div className="panel-head"><div><small className="eyebrow">Findings</small><h2>Issues from this scan</h2></div><span className="muted">{data.findings.total} total</span></div>
        {state.findingsError ? <div className="notice warning">{state.findingsError}</div> : !data.findings.items.length ? <State>No findings are currently available.</State> : (
          <div className="table-panel"><div className="table-scroll"><table>
            <thead><tr><th>Issue</th><th>Endpoint</th><th>Severity</th><th>Status</th><th /></tr></thead>
            <tbody>{data.findings.items.map((finding) => (
              <tr key={finding.id}>
                <td><button className="issue" onClick={() => onNavigate(`/findings/${finding.id}`)}>{finding.issue_code || finding.category}</button><small>{finding.category}</small></td>
                <td><code>{finding.endpoint ? `${finding.endpoint.method} ${finding.endpoint.path}` : "Endpoint unavailable"}</code></td>
                <td><span className={`severity-text text-${finding.risk_severity || finding.severity}`}>{label(finding.risk_severity || finding.severity)}</span></td>
                <td><Pill value={finding.status} /></td>
                <td><button className="arrow" onClick={() => onNavigate(`/findings/${finding.id}`)} aria-label={`Open finding ${finding.id}`}>→</button></td>
              </tr>
            ))}</tbody>
          </table></div></div>
        )}
      </section>
      {data.scan.status === "completed" && (
        <ScanReportSection scanId={scanId} onSessionExpired={onSessionExpired} />
      )}
    </div>
  );
}

function FindingPage({ findingId, onNavigate, onSessionExpired }) {
  const [finding, setFinding] = useState(null);
  const [state, setState] = useState({ loading: true, error: "" });
  const load = useCallback(async () => {
    setState({ loading: true, error: "" });
    try {
      setFinding(await getJson(`/findings/${findingId}`));
      setState({ loading: false, error: "" });
    } catch (error) {
      if (error.status === 401) onSessionExpired();
      else setState({ loading: false, error: error.message || "Could not load finding." });
    }
  }, [findingId, onSessionExpired]);
  useEffect(() => { load(); }, [load]);

  return (
    <Detail
      finding={finding}
      loading={state.loading}
      error={state.error}
      back={() => onNavigate(finding ? `/scans/${finding.scan_id}` : "/scans")}
      retry={load}
      onFindingUpdated={setFinding}
      onSessionExpired={onSessionExpired}
    />
  );
}

// ---------------------------------------------------------------------------
// Root App
// ---------------------------------------------------------------------------
function App() {
  const [authenticated, setAuthenticated] = useState(Boolean(getToken()));
  const [menu, setMenu] = useState(false);
  const [pathname, setPathname] = useState(() => window.location.pathname);
  const [selectedApiId, setSelectedApiId] = useState(null);
  const [workspaceState, setWorkspaceState] = useState({
    data: null,
    loading: false,
    error: "",
  });

  const navigate = useCallback((path, { replace = false } = {}) => {
    if (replace) window.history.replaceState({}, "", path);
    else window.history.pushState({}, "", path);
    setPathname(path);
    setMenu(false);
  }, []);

  useEffect(() => {
    const handlePopState = () => setPathname(window.location.pathname);
    window.addEventListener("popstate", handlePopState);
    return () => window.removeEventListener("popstate", handlePopState);
  }, []);

  const handleSessionExpired = useCallback(() => {
    clearToken();
    setAuthenticated(false);
    setWorkspaceState({ data: null, loading: false, error: "" });
    navigate("/login", { replace: true });
  }, [navigate]);

  const refreshWorkspace = useCallback(async () => {
    setWorkspaceState((current) => ({
      ...current,
      loading: !current.data,
      error: "",
    }));
    try {
      const data = await loadWorkspace({ getJson });
      setWorkspaceState({ data, loading: false, error: "" });
    } catch (error) {
      if (error.status === 401) {
        handleSessionExpired();
        return;
      }
      setWorkspaceState((current) => ({
        ...current,
        loading: false,
        error: error.message || "Could not load workspace data.",
      }));
    }
  }, [handleSessionExpired]);

  useEffect(() => {
    if (authenticated) refreshWorkspace();
  }, [authenticated, refreshWorkspace]);

  const route = resolveRoute(pathname, authenticated);
  useEffect(() => {
    if (route.apiId) setSelectedApiId(route.apiId);
  }, [route.apiId]);

  const createProject = useCallback(async (name) => {
    try {
      const project = await postJson("/projects", { name });
      await refreshWorkspace();
      return project;
    } catch (error) {
      if (error.status === 401) handleSessionExpired();
      throw error;
    }
  }, [handleSessionExpired, refreshWorkspace]);

  const createApi = useCallback(async (projectId, payload) => {
    try {
      const api = await postJson(`/projects/${projectId}/apis`, payload);
      await refreshWorkspace();
      return api;
    } catch (error) {
      if (error.status === 401) handleSessionExpired();
      throw error;
    }
  }, [handleSessionExpired, refreshWorkspace]);

  const handleSignOut = () => {
    clearToken();
    setAuthenticated(false);
    setWorkspaceState({ data: null, loading: false, error: "" });
    navigate("/login", { replace: true });
  };

  if (!authenticated) {
    return (
      <AuthForm
        onAuthenticated={() => {
          setAuthenticated(true);
          navigate(route.returnTo || "/dashboard", { replace: true });
        }}
      />
    );
  }

  const workspace = workspaceState.data;
  const selectedApi = workspace?.apis.find((api) => api.id === route.apiId);
  let content;
  if (!workspace && workspaceState.loading) {
    content = <State>Loading your projects, APIs, and recent scans…</State>;
  } else if (!workspace) {
    content = <Retry message={workspaceState.error || "Workspace data is unavailable."} retry={refreshWorkspace} />;
  } else {
    switch (route.name) {
      case "dashboard":
        content = <Dashboard workspace={workspace} refreshing={workspaceState.loading} onRefresh={refreshWorkspace} onNavigate={navigate} />;
        break;
      case "apis":
        content = <ApiDirectory workspace={workspace} onCreateProject={createProject} onCreateApi={createApi} onNavigate={navigate} />;
        break;
      case "api":
        content = <ApiDetailPage apiId={route.apiId} onNavigate={navigate} onSessionExpired={handleSessionExpired} />;
        break;
      case "discovery":
        content = selectedApi
          ? <DiscoveryPage apiId={route.apiId} apiName={selectedApi.name} onNavigate={navigate} onSessionExpired={handleSessionExpired} />
          : <State error><h2>API unavailable</h2><p>This API is not in your owned inventory.</p><button className="button secondary" onClick={() => navigate("/apis")}>View APIs</button></State>;
        break;
      case "apiScans":
        content = <ApiScansPage apiId={route.apiId} onNavigate={navigate} onSessionExpired={handleSessionExpired} />;
        break;
      case "newScan":
        content = <ScanSetupPage apiId={route.apiId} onNavigate={navigate} onSessionExpired={handleSessionExpired} />;
        break;
      case "scans":
        content = <ScansPage workspace={workspace} onNavigate={navigate} onRefresh={refreshWorkspace} refreshing={workspaceState.loading} />;
        break;
      case "scan":
        content = <ScanDetailPage scanId={route.scanId} onNavigate={navigate} onSessionExpired={handleSessionExpired} />;
        break;
      case "finding":
        content = <FindingPage findingId={route.findingId} onNavigate={navigate} onSessionExpired={handleSessionExpired} />;
        break;
      default:
        content = <Dashboard workspace={workspace} refreshing={workspaceState.loading} onRefresh={refreshWorkspace} onNavigate={navigate} />;
    }
  }

  const discoveryApiId = selectedApiId && workspace?.apis.some((api) => api.id === selectedApiId)
    ? selectedApiId
    : workspace?.apis[0]?.id;
  const navActive = {
    dashboard: route.name === "dashboard",
    apis: ["apis", "api", "discovery", "apiScans", "newScan"].includes(route.name),
    discovery: route.name === "discovery",
    scans: ["scans", "scan"].includes(route.name),
  };

  return (
    <div className="shell">
      <button className="mobile-menu" onClick={() => setMenu(!menu)} aria-label="Toggle navigation">☰</button>
      {menu && <button className="scrim" onClick={() => setMenu(false)} aria-label="Close navigation" />}
      <aside className={`sidebar ${menu ? "open" : ""}`}>
        <div className="brand">
          <span>⌁</span>
          <div><b>Sentinel</b><small>API security workspace</small></div>
        </div>
        <nav aria-label="Main navigation">
          <button className={navActive.dashboard ? "active" : ""} aria-current={navActive.dashboard ? "page" : undefined} onClick={() => navigate("/dashboard")}>◈ <span>Dashboard</span></button>
          <button className={navActive.apis ? "active" : ""} aria-current={navActive.apis ? "page" : undefined} onClick={() => navigate("/apis")}>⌘ <span>APIs</span></button>
          <button className={navActive.discovery ? "active" : ""} aria-current={navActive.discovery ? "page" : undefined} disabled={!discoveryApiId} onClick={() => discoveryApiId && navigate(`/apis/${discoveryApiId}/discovery`)}>⌕ <span>Discovery</span></button>
          <button className={navActive.scans ? "active" : ""} aria-current={navActive.scans ? "page" : undefined} onClick={() => navigate("/scans")}>◷ <span>Scans</span></button>
        </nav>
        <footer>
          <i /> Controlled lab mode
          <br />
          <button className="sign-out-btn" onClick={handleSignOut}>Sign out</button>
        </footer>
      </aside>
      <main className="main">
        <header>
          <strong>{route.name === "dashboard" ? "Dashboard" : route.name === "apis" || route.name === "api" ? "API management" : route.name === "discovery" ? "Discovery import" : ["apiScans", "newScan", "scans", "scan"].includes(route.name) ? "Scan management" : "Finding detail"}</strong>
          {workspace && <span className="scan-context">{workspace.apis.length} owned API{workspace.apis.length === 1 ? "" : "s"}</span>}
        </header>
        <div className="content">
          {workspace && workspaceState.error && <div className="notice warning" role="status">Workspace refresh failed: {workspaceState.error}</div>}
          {content}
        </div>
      </main>
    </div>
  );
}

export default App;
