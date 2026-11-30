import React from "react";
import { asList } from "./dashboard_helpers.js";

export function StatusMessage({ message }) {
  return <div className="scope-badge" id="dashboard-message" role="status" aria-live="polite">{message}</div>;
}

export function ThemeButton({ onToggle }) {
  return (
    <button className="icon-btn" title="Toggle Theme" aria-label="Toggle color theme" onClick={onToggle}>
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true">
        <circle cx="12" cy="12" r="5" />
        <path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42" />
      </svg>
    </button>
  );
}

// UploadScanDialog validates an operator-supplied YAML configuration with the
// server before dispatching it, so the review step and the run use identical
// parsing and scope checks.
export function UploadScanDialog({ onCancel, onValidate, onStart }) {
  const [file, setFile] = React.useState(null);
  const [yaml, setYaml] = React.useState("");
  const [summary, setSummary] = React.useState(null);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const selectFile = async event => {
    const selected = event.target.files && event.target.files[0];
    setSummary(null);
    setError("");
    if (!selected) return;
    if (!/\.ya?ml$/i.test(selected.name)) {
      setFile(null);
      setYaml("");
      setError("Choose an enumscan YAML configuration (.yaml or .yml).");
      return;
    }
    if (selected.size > 512 * 1024) {
      setFile(null);
      setYaml("");
      setError("The configuration exceeds the 512 KiB upload limit.");
      return;
    }
    try {
      setYaml(await selected.text());
      setFile(selected);
    } catch (err) {
      setFile(null);
      setYaml("");
      setError(err.message || "Unable to read the selected file.");
    }
  };

  const validate = async () => {
    setBusy(true);
    setError("");
    try {
      setSummary(await onValidate(yaml));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const start = async () => {
    setBusy(true);
    setError("");
    try {
      await onStart(yaml);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="dialog-backdrop" role="presentation" onMouseDown={onCancel}>
      <div className="dialog-card upload-dialog" role="dialog" aria-modal="true" aria-labelledby="upload-scan-title" aria-describedby="upload-scan-help" onMouseDown={event => event.stopPropagation()}>
        <h2 id="upload-scan-title">Start a scan from YAML</h2>
        <p id="upload-scan-help">Upload a scope-locked enumscan configuration. It is parsed by the same loader as the CLI, and every target must already be inside this server&apos;s authorized scope — the file can narrow the scope but never widen it.</p>
        <label htmlFor="upload-scan-file">Configuration file</label>
        <input id="upload-scan-file" className="scan-input upload-input" type="file" accept=".yaml,.yml,application/yaml,text/yaml" onChange={selectFile} disabled={busy} />
        {file && <div className="feed-sub">{file.name} · {Math.ceil(file.size / 1024)} KiB</div>}
        {summary && (
          <dl className="upload-summary">
            <div><dt>Targets</dt><dd>{asList(summary.targets).join(", ") || "none declared"}</dd></div>
            <div><dt>Profile</dt><dd>{summary.profile || "custom"}</dd></div>
            <div><dt>Authorization</dt><dd>{summary.authorization || "not declared"}</dd></div>
          </dl>
        )}
        {error && <div className="dialog-error" role="alert">{error}</div>}
        <div className="dialog-actions">
          <button className="btn" type="button" onClick={onCancel} disabled={busy}>Cancel</button>
          {summary ? (
            <button className="btn primary" type="button" onClick={start} disabled={busy}>{busy ? "Starting…" : "Start scan"}</button>
          ) : (
            <button className="btn primary" type="button" onClick={validate} disabled={busy || !yaml}>{busy ? "Validating…" : "Review configuration"}</button>
          )}
        </div>
      </div>
    </div>
  );
}

export function SaveQueryDialog({ initialName, onCancel, onSave }) {
  const [name, setName] = React.useState(initialName);
  const submit = event => {
    event.preventDefault();
    const value = name.trim();
    if (value) onSave(value);
  };
  return (
    <div className="dialog-backdrop" role="presentation" onMouseDown={onCancel}>
      <div
        className="dialog-card"
        role="dialog"
        aria-modal="true"
        aria-labelledby="save-query-title"
        onKeyDown={event => {
          if (event.key === "Escape") {
            event.preventDefault();
            onCancel();
          }
        }}
        onMouseDown={event => event.stopPropagation()}
      >
        <form onSubmit={submit}>
          <h2 id="save-query-title">Save search query</h2>
          <p id="save-query-help">Choose a descriptive name. The current search text is saved, not target evidence or credentials.</p>
          <label htmlFor="saved-query-name">Query name</label>
          <input id="saved-query-name" className="scan-input" autoFocus value={name} onChange={event => setName(event.target.value)} aria-describedby="save-query-help" />
          <div className="dialog-actions">
            <button className="btn" type="button" onClick={onCancel}>Cancel</button>
            <button className="btn primary" type="submit">Save query</button>
          </div>
        </form>
      </div>
    </div>
  );
}

// Fallback list used only when the backend template catalog is unavailable. The
// dialog prefers the catalog so the wizard can never offer a template the
// generator does not accept.
const ENGAGEMENT_PROFILES = [
  { value: "quick", label: "Quick" },
  { value: "standard", label: "Standard" },
  { value: "exhaustive", label: "Exhaustive" },
  { value: "all", label: "All scan types" },
  { value: "web", label: "Web application" },
  { value: "network", label: "Internal network" },
  { value: "api", label: "API assessment" },
  { value: "external", label: "External infrastructure" },
  { value: "cloud", label: "Cloud infrastructure" },
  { value: "active_directory", label: "Active Directory endpoints" },
  { value: "kubernetes", label: "Kubernetes & containers" },
  { value: "bug_bounty", label: "Bug bounty surface" },
  { value: "compliance", label: "Compliance & hardening" }
];

const ENGAGEMENT_OPT_INS = [
  { key: "enable_dnssec_validation", label: "DNSSEC validation", hint: "Verify DNSKEY/RRSIG via the configured resolver." },
  { key: "enable_nsec_walking", label: "NSEC walking", hint: "Bounded NSEC traversal; requires written authorization." },
  { key: "enable_nsec3_walking", label: "NSEC3 walking", hint: "Bounded NSEC3 traversal; requires written authorization." },
  { key: "enable_udp", label: "UDP service probes", hint: "Protocol-shaped UDP probes on authorized services." },
  { key: "enable_snmp_mib_walk", label: "SNMP MIB walking", hint: "Bounded RFC 1213 / HOST-RESOURCES-MIB inventory." },
  { key: "enable_cloud_bucket_discovery", label: "Cloud storage discovery", hint: "Candidate-name object-storage checks." },
  { key: "enable_database_enumeration", label: "Database enumeration", hint: "Non-intrusive handshake and version extraction." }
];

// templateInitialID picks the catalog entry that matches the dashboard's current
// profile, falling back to the catalog default when nothing matches.
function templateInitialID(catalog, initialProfile) {
  if (!catalog.length) return initialProfile || "standard";
  const wanted = String(initialProfile || "").trim().toLowerCase();
  const match = catalog.find(item => String(item.id).toLowerCase() === wanted || String(item.profile || "").toLowerCase() === wanted);
  return match ? match.id : catalog[0].id;
}

export function EngagementWizardDialog({ initialTarget, initialProfile, templates, onCancel, onGenerate }) {
  const catalog = Array.isArray(templates) ? templates.filter(item => item && item.id) : [];
  const [target, setTarget] = React.useState(initialTarget);
  const [profile, setProfile] = React.useState(() => templateInitialID(catalog, initialProfile));
  const selectedTemplate = catalog.find(item => item.id === profile);
  const [filename, setFilename] = React.useState("enumscan-engagement.yaml");
  const [authorization, setAuthorization] = React.useState("");
  const [showAdvanced, setShowAdvanced] = React.useState(false);
  const [options, setOptions] = React.useState({});
  const [udpPorts, setUdpPorts] = React.useState("");
  const [snmpCommunities, setSnmpCommunities] = React.useState("");
  const [passiveSources, setPassiveSources] = React.useState("");
  const [maxDepth, setMaxDepth] = React.useState("");
  const [maxPages, setMaxPages] = React.useState("");
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const toggleOption = key => setOptions(prev => ({ ...prev, [key]: !prev[key] }));
  const csvList = value => value.split(",").map(item => item.trim()).filter(Boolean);
  const positiveInt = value => {
    const parsed = Number.parseInt(value, 10);
    return Number.isInteger(parsed) && parsed > 0 ? parsed : 0;
  };

  const submit = async event => {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      await onGenerate({
        target: target.trim(),
        profile,
        authorization: authorization.trim(),
        filename: filename.trim() || "enumscan-engagement.yaml",
        ...options,
        udp_ports: csvList(udpPorts).map(positiveInt).filter(port => port > 0),
        snmp_communities: csvList(snmpCommunities),
        passive_intel_sources: csvList(passiveSources),
        max_depth: positiveInt(maxDepth),
        max_pages_per_host: positiveInt(maxPages)
      });
      onCancel();
    } catch (err) {
      setError(err.message || "Unable to create the engagement configuration.");
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="dialog-backdrop" role="presentation" onMouseDown={onCancel}>
      <div className="dialog-card engagement-wizard" role="dialog" aria-modal="true" aria-labelledby="engagement-wizard-title" aria-describedby="engagement-wizard-help" onMouseDown={event => event.stopPropagation()}>
        <form onSubmit={submit}>
          <h2 id="engagement-wizard-title">New authorized engagement</h2>
          <p id="engagement-wizard-help">This downloads a reviewable YAML plan locked to one target. It enables safe discovery, port scanning, and HTTP enumeration only; it never enables active testing or includes credentials. Advanced enumeration stays disabled unless you explicitly opt in below.</p>
          <label htmlFor="engagement-target">Authorized target</label>
          <input id="engagement-target" className="scan-input" autoFocus required value={target} onChange={event => setTarget(event.target.value)} placeholder="192.168.56.0/24 or app.example.com" />
          <label htmlFor="engagement-filename">Configuration file name</label>
          <input id="engagement-filename" className="scan-input" required value={filename} onChange={event => setFilename(event.target.value)} placeholder="enumscan-engagement.yaml" />
          <label htmlFor="engagement-profile">Scan type / template</label>
          <select id="engagement-profile" className="scan-input" value={profile} onChange={event => setProfile(event.target.value)} aria-describedby="engagement-template-guidance">
            {catalog.length
              ? catalog.map(item => <option key={item.id} value={item.id}>{item.name}</option>)
              : ENGAGEMENT_PROFILES.map(item => <option key={item.value} value={item.value}>{item.label}</option>)}
          </select>
          <div className="engagement-template" id="engagement-template-guidance" role="note">
            {selectedTemplate ? (
              <>
                <div className="feed-sub">{selectedTemplate.description}</div>
                {asList(selectedTemplate.focus).length > 0 && (
                  <div className="engagement-focus">
                    {asList(selectedTemplate.focus).map(area => <span className="tag" key={area}>{area}</span>)}
                  </div>
                )}
                {asList(selectedTemplate.recommended_opt_ins).length > 0 && (
                  <div className="feed-sub" style={{ marginTop: "9px" }}>
                    Recommended opt-ins: {asList(selectedTemplate.recommended_opt_ins).join("; ")}
                  </div>
                )}
                <div className="feed-sub" style={{ marginTop: "9px" }}>
                  Generated profile: <b>{selectedTemplate.profile}</b>
                </div>
              </>
            ) : (
              <div className="feed-sub">The template catalog could not be loaded, so only the built-in profiles are offered.</div>
            )}
          </div>
          <label htmlFor="engagement-authorization">Written authorization reference</label>
          <input id="engagement-authorization" className="scan-input" required value={authorization} onChange={event => setAuthorization(event.target.value)} placeholder="ENG-2026-004" aria-describedby="engagement-wizard-help" />
          <button className="btn" type="button" aria-expanded={showAdvanced} aria-controls="engagement-advanced" onClick={() => setShowAdvanced(open => !open)}>
            {showAdvanced ? "Hide advanced enumeration" : "Advanced enumeration opt-ins"}
          </button>
          {showAdvanced && (
            <fieldset id="engagement-advanced" className="engagement-advanced">
              <legend>Optional opt-ins (disabled by default)</legend>
              {ENGAGEMENT_OPT_INS.map(optIn => (
                <label key={optIn.key} className="engagement-option">
                  <input type="checkbox" checked={Boolean(options[optIn.key])} onChange={() => toggleOption(optIn.key)} />
                  <span><b>{optIn.label}</b> — {optIn.hint}</span>
                </label>
              ))}
              {options.enable_udp && (
                <label htmlFor="engagement-udp-ports">UDP ports<input id="engagement-udp-ports" className="scan-input" value={udpPorts} onChange={event => setUdpPorts(event.target.value)} placeholder="53,123,161 (blank for safe defaults)" /></label>
              )}
              {options.enable_snmp_mib_walk && (
                <label htmlFor="engagement-snmp-communities">Authorized SNMP communities<input id="engagement-snmp-communities" className="scan-input" value={snmpCommunities} onChange={event => setSnmpCommunities(event.target.value)} placeholder="REPLACE_WITH_AUTHORIZED_COMMUNITY" /></label>
              )}
              <label htmlFor="engagement-passive-sources">Approved passive-intelligence sources<input id="engagement-passive-sources" className="scan-input" value={passiveSources} onChange={event => setPassiveSources(event.target.value)} placeholder="virustotal,shodan (blank to skip)" /></label>
              <div className="engagement-inline">
                <label htmlFor="engagement-max-depth">HTTP crawl depth<input id="engagement-max-depth" className="scan-input" inputMode="numeric" value={maxDepth} onChange={event => setMaxDepth(event.target.value)} placeholder="profile default" /></label>
                <label htmlFor="engagement-max-pages">Max pages per host<input id="engagement-max-pages" className="scan-input" inputMode="numeric" value={maxPages} onChange={event => setMaxPages(event.target.value)} placeholder="profile default" /></label>
              </div>
            </fieldset>
          )}
          {error && <div className="dialog-error" role="alert">{error}</div>}
          <div className="dialog-actions">
            <button className="btn" type="button" onClick={onCancel} disabled={busy}>Cancel</button>
            <button className="btn primary" type="submit" disabled={busy}>{busy ? "Generating…" : "Download config"}</button>
          </div>
        </form>
      </div>
    </div>
  );
}
