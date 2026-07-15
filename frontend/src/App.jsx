import { useState, useEffect, useMemo } from 'react';
import './App.css';

const API_BASE = 'http://127.0.0.1:8000';
const API_KEY = 'cloudsentinel-dev-key-change-me';

const SEVERITY_CONFIG = {
  CRITICAL: { color: '#f43f5e', label: 'Critical' },
  HIGH: { color: '#f59e0b', label: 'High' },
  MEDIUM: { color: '#eab308', label: 'Medium' },
  LOW: { color: '#22c55e', label: 'Low' },
};

const RESOURCE_LABELS = {
  iam_user: 'IAM Users',
  s3_bucket: 'S3 Buckets',
  security_group: 'Security Groups',
  ec2_instance: 'EC2 Instances',
  password_policy: 'Password Policy',
};

const CATEGORY_MAP = { 'CIS-1': 'IAM', 'CIS-2': 'S3', 'CIS-4': 'EC2' };
function getCategory(checkId) { return CATEGORY_MAP[checkId.split('.')[0]] || 'Other'; }

const Icon = {
  Shield: () => (<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M12 2l8 3v6c0 5-3.4 8.4-8 11-4.6-2.6-8-6-8-11V5l8-3z"/></svg>),
  Refresh: () => (<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M21 12a9 9 0 1 1-3-6.7M21 3v6h-6"/></svg>),
  Search: () => (<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/></svg>),
  Check: () => (<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M20 6L9 17l-5-5"/></svg>),
  Alert: () => (<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 9v4M12 17h.01M10.3 3.9l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.7-3l-8-14a2 2 0 0 0-3.4 0z"/></svg>),
  Box: () => (<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M21 8l-9-5-9 5 9 5 9-5zM3 8v8l9 5 9-5V8M12 13v8"/></svg>),
  X: () => (<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M18 6L6 18M6 6l12 12"/></svg>),
  Copy: () => (<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>),
  ExternalLink: () => (<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><path d="M15 3h6v6M10 14L21 3"/></svg>),
  ChevronRight: () => (<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M9 18l6-6-6-6"/></svg>),
  Grid: () => (<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>),
  Layers: () => (<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M12 2l9 5-9 5-9-5 9-5zM3 12l9 5 9-5M3 17l9 5 9-5"/></svg>),
  Settings: () => (<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1-1.6 1.7 1.7 0 0 0-1.9.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.6-1 1.7 1.7 0 0 0-.3-1.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.9.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.9V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/></svg>),
};

function scoreLabel(score) {
  if (score >= 80) return 'Good';
  if (score >= 60) return 'Fair';
  if (score >= 40) return 'Weak';
  return 'Poor';
}

function DetailDrawer({ finding, onClose }) {
  const [copied, setCopied] = useState(false);
  if (!finding) return null;

  const copyRemediation = () => {
    navigator.clipboard.writeText(finding.remediation);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="drawer-overlay" onClick={onClose}>
      <div className="drawer" onClick={(e) => e.stopPropagation()}>
        <div className="drawer-header">
          <span className="sev-tag" style={{ '--accent': SEVERITY_CONFIG[finding.severity].color }}>{finding.severity}</span>
          <button className="drawer-close" onClick={onClose}><Icon.X /></button>
        </div>
        <h2>{finding.title}</h2>
        <div className="drawer-resource"><Icon.Box />{finding.resource_id}</div>

        <div className="drawer-stats">
          <div><span className="stat-label">Risk Score</span><span className="stat-value">{finding.risk_score}/100</span></div>
          <div><span className="stat-label">CIS Control</span><span className="stat-value">{finding.check_id}</span></div>
          <div><span className="stat-label">MITRE ATT&CK</span><span className="stat-value">{finding.mitre}</span></div>
        </div>

        <div className="drawer-section">
          <h4>Why It Matters</h4>
          <p>{finding.why_it_matters}</p>
        </div>

        <div className="drawer-section">
          <h4>Attacker Impact</h4>
          <p>{finding.attacker_impact}</p>
        </div>

        <div className="drawer-section">
          <div className="drawer-section-head">
            <h4>Remediation</h4>
            <button className="mini-btn" onClick={copyRemediation}>
              <Icon.Copy /> {copied ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre>{finding.remediation}</pre>
        </div>

        {finding.reference && (
          <a className="drawer-link" href={finding.reference} target="_blank" rel="noreferrer">
            <Icon.ExternalLink /> AWS Documentation
          </a>
        )}

        <div className="drawer-actions">
          <button className="action-btn primary" disabled title="Prototype only">Mark Resolved</button>
          <button className="action-btn" disabled title="Prototype only">Export Finding</button>
        </div>
      </div>
    </div>
  );
}

function App() {
  const [findings, setFindings] = useState([]);
  const [allChecks, setAllChecks] = useState([]);
  const [inventory, setInventory] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [filter, setFilter] = useState('ALL');
  const [tab, setTab] = useState('findings');
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState('risk');
  const [lastScanTime, setLastScanTime] = useState(null);
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [page, setPage] = useState('overview');
  const fetchAll = async () => {
    setLoading(true);
    setError(null);
    try {
      const [findingsRes, checksRes, invRes] = await Promise.all([
        fetch(`${API_BASE}/findings`, { headers: { 'x-api-key': API_KEY } }),
        fetch(`${API_BASE}/checks`, { headers: { 'x-api-key': API_KEY } }),
        fetch(`${API_BASE}/inventory`, { headers: { 'x-api-key': API_KEY } }),
      ]);
      if (!findingsRes.ok || !checksRes.ok || !invRes.ok) throw new Error('API error');
      setFindings((await findingsRes.json()).findings);
      setAllChecks((await checksRes.json()).results);
      setInventory(await invRes.json());
      setLastScanTime(new Date());
    } catch {
      setError('Could not reach CloudSentinel API. Is main.py running on port 8000?');
    } finally {
      setLoading(false);
    }
  };

  const runScan = async () => {
    setScanning(true);
    try {
      const res = await fetch(`${API_BASE}/scan`, { method: 'POST', headers: { 'x-api-key': API_KEY } });
      if (!res.ok) throw new Error();
      await fetchAll();
    } catch {
      setError('Scan failed. Check the API server logs.');
    } finally {
      setScanning(false);
    }
  };

  useEffect(() => { fetchAll(); }, []);

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  findings.forEach((f) => { counts[f.severity] = (counts[f.severity] || 0) + 1; });
  const maxCount = Math.max(1, ...Object.values(counts));
  const totalFindings = findings.length || 1;

  const passingChecks = useMemo(() => allChecks.filter((c) => c.status === 'PASS'), [allChecks]);

  const categoryBreakdown = useMemo(() => {
    const b = { IAM: 0, S3: 0, EC2: 0, Other: 0 };
    findings.forEach((f) => b[getCategory(f.check_id)]++);
    return b;
  }, [findings]);

  const displayedFindings = useMemo(() => {
    let list = filter === 'ALL' ? findings : findings.filter((f) => f.severity === filter);
    if (search.trim()) {
      const q = search.toLowerCase();
      list = list.filter((f) => f.title.toLowerCase().includes(q) || f.resource_id.toLowerCase().includes(q) || f.check_id.toLowerCase().includes(q));
    }
    return [...list].sort((a, b) => sortBy === 'risk' ? b.risk_score - a.risk_score : a.title.localeCompare(b.title));
  }, [findings, filter, search, sortBy]);

  const overallScore = findings.length > 0
    ? Math.round(100 - (findings.reduce((s, f) => s + f.risk_score, 0) / findings.length))
    : 100;
  const scoreState = overallScore >= 70 ? 'good' : overallScore >= 40 ? 'warn' : 'bad';

  const copyToClipboard = (text, e) => {
    e.stopPropagation();
    navigator.clipboard.writeText(text);
  };

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="nav-logo"><Icon.Shield /></div>
          <div>
            <div className="nav-title">CloudSentinel</div>
            <div className="nav-badge">CSPM Platform</div>
          </div>
        </div>

        <nav className="sidebar-nav">
          <div className="nav-section-label">Monitor</div>
          <button className={`side-link ${page === 'overview' ? 'active' : ''}`} onClick={() => setPage('overview')}><Icon.Grid /> Overview</button>
          <button className={`side-link ${page === 'resources' ? 'active' : ''}`} onClick={() => setPage('resources')}><Icon.Layers /> Resources</button>
          <div className="nav-section-label">System</div>
          <button className={`side-link ${page === 'settings' ? 'active' : ''}`} onClick={() => setPage('settings')}><Icon.Settings /> Settings</button>
        </nav>

        <div className="sidebar-footer">
          <div className="footer-row"><span>Last scan</span><span>{lastScanTime ? lastScanTime.toLocaleTimeString() : '—'}</span></div>
          <div className="footer-row"><span>Checks run</span><span>15</span></div>
          <div className="footer-row"><span>Environment</span><span className="env-tag">moto-mocked</span></div>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <div>
            <h1>Overview</h1>
            <p>AWS Cloud Security Posture Management</p>
          </div>
          <button onClick={runScan} disabled={scanning} className="scan-btn">
            {scanning ? <span className="spinner" /> : <Icon.Refresh />}
            {scanning ? 'Scanning' : 'Run Scan'}
          </button>
        </header>

        <div className="page">
          {page !== 'overview' ? (
            <div className="state-msg" style={{ padding: '80px 20px' }}>
              {page === 'resources' ? 'Resource inventory browser — coming soon.' : 'Settings — coming soon.'}
            </div>
          ) : (
          <>
          {error && <div className="error-banner"><Icon.Alert />{error}</div>}

          <div className="overview-grid">
            <div className="score-panel">
              <div className="score-panel-top">
                <div className={`score-ring state-${scoreState}`}>
                  <svg viewBox="0 0 120 120">
                    <circle cx="60" cy="60" r="52" className="ring-track" />
                    <circle cx="60" cy="60" r="52" className="ring-value"
                      style={{ strokeDasharray: 327, strokeDashoffset: 327 - (327 * overallScore) / 100 }} />
                  </svg>
                  <div className="score-value">{overallScore}</div>
                </div>
                <div className="score-info">
                  <span className="panel-label">Posture Score <span className={`score-pill state-${scoreState}`}>{scoreLabel(overallScore)}</span></span>
                  <span className="panel-sub">{findings.length} open findings · {passingChecks.length} controls passing</span>
                  <div className="category-row">
                    {Object.entries(categoryBreakdown).filter(([, v]) => v > 0).map(([cat, n]) => (
                      <span key={cat} className="category-chip"><b>{n}</b>{cat}</span>
                    ))}
                  </div>
                </div>
              </div>
              <div className="inventory-row">
                <span className="panel-label" style={{ marginBottom: 8, display: 'block' }}>Resources Scanned</span>
                <div className="inventory-chips">
                  {Object.entries(inventory).map(([type, count]) => (
                    <div key={type} className="inv-chip">
                      <span className="inv-count">{count}</span>
                      <span className="inv-label">{RESOURCE_LABELS[type] || type}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div className="severity-panel">
              <span className="panel-label">Findings by Severity</span>
              <div className="bar-list">
                {Object.entries(counts).map(([sev, count]) => (
                  <button key={sev} className={`bar-row ${filter === sev ? 'active' : ''}`}
                    onClick={() => { setFilter(filter === sev ? 'ALL' : sev); setTab('findings'); }}>
                    <span className="bar-label" style={{ color: SEVERITY_CONFIG[sev].color }}>{SEVERITY_CONFIG[sev].label}</span>
                    <div className="bar-track">
                      <div className="bar-fill" style={{ width: `${(count / maxCount) * 100}%`, background: SEVERITY_CONFIG[sev].color }} />
                    </div>
                    <span className="bar-count">{count}</span>
                    <span className="bar-pct">{Math.round((count / totalFindings) * 100)}%</span>
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="tabbar">
            <button className={`tabbtn ${tab === 'findings' ? 'active' : ''}`} onClick={() => setTab('findings')}>
              <Icon.Search /> Findings <span className="tab-count">{findings.length}</span>
            </button>
            <button className={`tabbtn ${tab === 'secure' ? 'active' : ''}`} onClick={() => setTab('secure')}>
              <Icon.Check /> Passing <span className="tab-count">{passingChecks.length}</span>
            </button>
          </div>

          {tab === 'findings' && (
            <>
              <div className="toolbar">
                <div className="search-wrap">
                  <Icon.Search />
                  <input placeholder="Search by title, resource, or check ID..." value={search} onChange={(e) => setSearch(e.target.value)} />
                </div>
                <select value={sortBy} onChange={(e) => setSortBy(e.target.value)}>
                  <option value="risk">Risk Score</option>
                  <option value="title">Title</option>
                </select>
                {filter !== 'ALL' && (
                  <button className="filter-chip" onClick={() => setFilter('ALL')}>{filter}<Icon.X /></button>
                )}
              </div>

              <div className="list">
                {loading ? (
                  <div className="state-msg"><span className="spinner" />Loading findings...</div>
                ) : displayedFindings.length === 0 ? (
                  <div className="state-msg">No matching findings.</div>
                ) : (
                  displayedFindings.map((f, i) => (
                    <article key={i} className="finding clickable" style={{ '--accent': SEVERITY_CONFIG[f.severity].color }}
                      onClick={() => setSelectedFinding(f)}>
                      <div className="finding-top">
                        <h3>{f.title}</h3>
                        <span className="sev-tag">{f.severity}</span>
                      </div>
                      <div className="finding-resource"><Icon.Box />{f.resource_id}</div>
                      <div className="finding-meta">
                        <span className="risk-badge"><b>{f.risk_score}</b>/100 risk</span>
                        <span>{f.check_id}</span>
                        <span>{f.mitre}</span>
                      </div>
                      <p className="finding-desc">{f.why_it_matters}</p>
                      <div className="finding-footer">
                        <button className="mini-btn" onClick={(e) => copyToClipboard(f.remediation, e)}>
                          <Icon.Copy /> Copy CLI
                        </button>
                        <span className="view-more">View details <Icon.ChevronRight /></span>
                      </div>
                    </article>
                  ))
                )}
              </div>
            </>
          )}

          {tab === 'secure' && (
            <div className="list">
              {passingChecks.length === 0 ? (
                <div className="state-msg">No passing checks yet — run a scan.</div>
              ) : (
                passingChecks.map((c, i) => (
                  <div key={i} className="pass-row">
                    <Icon.Check />
                    <div>
                      <div className="pass-resource">{c.resource_id}</div>
                      <div className="pass-reason">{c.check_id} — {c.reason}</div>
                    </div>
                  </div>
                ))
              )}
            </div>
)}
          </>
          )}
        </div>
      </div>

      <DetailDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
}

export default App;