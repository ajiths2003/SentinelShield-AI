import { useEffect, useRef, useState } from 'react'
import {
  Activity,
  ArrowRight,
  BellRing,
  BrainCircuit,
  Cpu,
  Database,
  FileWarning,
  LayoutDashboard,
  LogOut,
  Menu,
  Play,
  Radar,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Siren,
  SlidersHorizontal,
  X,
  Zap,
} from 'lucide-react'
import { api } from '../services/api'
import DdosAlarm from '../components/DdosAlarm'
import TrafficChart from '../components/TrafficChart'
import LiveTraffic from './LiveTraffic'
import Detection from './Detection'
import ThreatAnalysis from './ThreatAnalysis'
import Mitigation from './Mitigation'
import Alerts from './Alerts'
import Incidents from './Incidents'
import Settings from './Settings'

const navGroups = [
  {
    label: 'Monitoring',
    items: [
      { id: 'overview', label: 'Overview', icon: LayoutDashboard, subtitle: 'Unified defense command center' },
      { id: 'traffic', label: 'Live Traffic', icon: Activity, subtitle: 'Rolling 60s request telemetry' },
    ],
  },
  {
    label: 'Detection & AI',
    items: [
      { id: 'dos', label: 'DoS Detection', icon: ShieldAlert, subtitle: 'Single-source flood rules' },
      { id: 'ddos', label: 'DDoS Detection', icon: Radar, subtitle: 'Distributed surge & error rules' },
      { id: 'ai', label: 'AI Threat Analysis', icon: BrainCircuit, subtitle: 'Explainable anomaly scoring' },
    ],
  },
  {
    label: 'Response',
    items: [
      { id: 'mitigation', label: 'Attack Mitigation', icon: ShieldBan, subtitle: 'IP/CIDR blocklist & audit log' },
      { id: 'alerts', label: 'Security Alerts', icon: BellRing, subtitle: 'Triage and resolve detections' },
      { id: 'incidents', label: 'Incident History', icon: FileWarning, subtitle: 'Track response lifecycle' },
    ],
  },
  {
    label: 'System',
    items: [
      { id: 'settings', label: 'Settings', icon: SlidersHorizontal, subtitle: 'Thresholds & auto-mitigation' },
    ],
  },
]

const allNavItems = navGroups.flatMap((g) => g.items)

const threatStyles = {
  normal: { badge: 'border-emerald-200 bg-emerald-50 text-emerald-700', bar: 'bg-emerald-500', tint: 'from-emerald-50/70 via-white to-white' },
  elevated: { badge: 'border-indigo-200 bg-indigo-50 text-indigo-700', bar: 'bg-indigo-500', tint: 'from-indigo-50/70 via-white to-white' },
  suspicious: { badge: 'border-amber-200 bg-amber-50 text-amber-800', bar: 'bg-amber-500', tint: 'from-amber-50/70 via-white to-white' },
  critical: { badge: 'border-rose-200 bg-rose-50 text-rose-700', bar: 'bg-rose-500', tint: 'from-rose-50/70 via-white to-white' },
}

const severityStyle = {
  critical: 'bg-rose-50 text-rose-700 border-rose-200',
  high: 'bg-orange-50 text-orange-700 border-orange-200',
  medium: 'bg-amber-50 text-amber-800 border-amber-200',
  low: 'bg-slate-100 text-slate-600 border-slate-200',
}

const featureLabel = {
  requests_per_sec: 'Requests / sec',
  unique_ips: 'Unique IPs',
  error_rate: 'Error rate',
  avg_latency_ms: 'Avg latency',
  path_entropy: 'Path entropy',
}

export default function Overview({ token, onSignOut }) {
  const [page, setPage] = useState('overview')
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [chartMode, setChartMode] = useState('combined')
  const [data, setData] = useState(null)
  const [live, setLive] = useState(null)
  const [detection, setDetection] = useState(null)
  const [recentAlerts, setRecentAlerts] = useState([])
  const [lastUpdated, setLastUpdated] = useState(null)
  const [error, setError] = useState('')
  const [toast, setToast] = useState('')
  const [scanBusy, setScanBusy] = useState(false)
  const [alarmMuted, setAlarmMuted] = useState(false)
  const [alarmSnoozed, setAlarmSnoozed] = useState(false)
  const [alarmTestMode, setAlarmTestMode] = useState(false)
  const onSignOutRef = useRef(onSignOut)

  useEffect(() => {
    onSignOutRef.current = onSignOut
  }, [onSignOut])

  useEffect(() => {
    if (!toast) return
    const id = setTimeout(() => setToast(''), 4000)
    return () => clearTimeout(id)
  }, [toast])

  useEffect(() => {
    let cancelled = false
    let timerId = null
    let controller = null

    async function load() {
      controller?.abort()
      if (cancelled || document.hidden) {
        controller = null
        if (!cancelled) timerId = setTimeout(load, 3000)
        return
      }
      const reqController = new AbortController()
      controller = reqController
      try {
        if (page === 'overview') {
          const [healthData, liveData, detData, alertData] = await Promise.all([
            api('/system/health', { token, signal: reqController.signal }),
            api('/traffic/live', { token, signal: reqController.signal }),
            api('/detection/status', { token, signal: reqController.signal }),
            api('/alerts?status=open&limit=4', { token, signal: reqController.signal }),
          ])
          if (!cancelled && controller === reqController) {
            setData(healthData)
            setLive(liveData)
            setDetection(detData)
            setRecentAlerts(alertData)
            setLastUpdated(new Date())
            setError('')
          }
        } else {
          const healthData = await api('/system/health', { token, signal: reqController.signal })
          if (!cancelled && controller === reqController) {
            setData(healthData)
            setLastUpdated(new Date())
          }
        }
      } catch (e) {
        if (cancelled || e.name === 'AbortError' || controller !== reqController) return
        if (e.status === 401) {
          onSignOutRef.current()
          return
        }
        if (page === 'overview') setError(e.message)
      }
      if (!cancelled && controller === reqController) {
        controller = null
        timerId = setTimeout(load, 3000)
      }
    }

    function handleVisibilityChange() {
      if (!document.hidden && !cancelled) {
        clearTimeout(timerId)
        load()
      }
    }

    document.addEventListener('visibilitychange', handleVisibilityChange)
    load()

    return () => {
      cancelled = true
      clearTimeout(timerId)
      controller?.abort()
      document.removeEventListener('visibilitychange', handleVisibilityChange)
    }
  }, [token, page])

  async function runQuickScan() {
    setScanBusy(true)
    setError('')
    try {
      const res = await api('/detection/run', { method: 'POST', token })
      setDetection(res.evaluation)
      setToast(
        `Scan complete: ${res.alerts_created} alert(s), ${res.incidents_created} incident(s), ${res.auto_blocked.length} enforced block(s), ${res.mitigation_pending.length} pending gateway.`
      )
      const [healthData, alertData] = await Promise.all([
        api('/system/health', { token }),
        api('/alerts?status=open&limit=4', { token }),
      ])
      setData(healthData)
      setRecentAlerts(alertData)
    } catch (e) {
      if (e.status === 401) return onSignOut()
      setError(e.message)
    } finally {
      setScanBusy(false)
    }
  }

  async function quickSimulate(pattern, count) {
    setScanBusy(true)
    setError('')
    try {
      await api('/traffic/simulate', { method: 'POST', token, body: { pattern, count } })
      const [liveData, detData] = await Promise.all([
        api('/traffic/live', { token }),
        api('/detection/status', { token }),
      ])
      setLive(liveData)
      setDetection(detData)
      setToast(`Injected ${count} synthetic "${pattern}" events (tagged SIM).`)
    } catch (e) {
      if (e.status === 401) return onSignOut()
      setError(e.message)
    } finally {
      setScanBusy(false)
    }
  }

  function navigate(id) {
    setPage(id)
    setMobileNavOpen(false)
  }

  const activeNav = allNavItems.find((n) => n.id === page) ?? allNavItems[0]
  const threatLevel = detection?.threat_level ?? 'normal'
  const tStyle = threatStyles[threatLevel] ?? threatStyles.normal
  const scorePct = detection ? Math.round(detection.overall_score * 100) : 0
  const ruleHits = detection ? detection.dos_findings.length + detection.ddos_findings.length : 0

  const sidebarContent = (
    <div className="flex h-full flex-col bg-white">
      <div className="flex items-center justify-between border-b border-slate-200 px-4 py-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-600 shadow-sm shadow-indigo-600/25">
            <ShieldCheck className="text-white" size={20} />
          </div>
          <div>
            <p className="text-sm font-bold tracking-tight text-slate-900">SentinelShield AI</p>
            <p className="font-mono text-[10px] text-slate-400">Console · v0.4</p>
          </div>
        </div>
        <button
          onClick={() => setMobileNavOpen(false)}
          aria-label="Close menu"
          className="rounded p-1 text-slate-500 hover:bg-slate-100 md:hidden"
        >
          <X size={18} />
        </button>
      </div>

      <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-4">
        {navGroups.map((group) => (
          <div key={group.label}>
            <p className="mb-1.5 px-3 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              {group.label}
            </p>
            <div className="space-y-0.5">
              {group.items.map(({ id, label, icon: Icon }) => {
                const active = page === id
                const showAlertBadge = id === 'alerts' && data && data.open_alerts > 0
                const showBlockBadge = id === 'mitigation' && data && data.active_ip_blocks > 0
                return (
                  <button
                    key={id}
                    onClick={() => navigate(id)}
                    className={`group relative flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-sm transition ${
                      active
                        ? 'bg-indigo-50 font-semibold text-indigo-700'
                        : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                    }`}
                  >
                    {active && (
                      <span className="absolute bottom-1.5 left-0 top-1.5 w-0.5 rounded-r bg-indigo-600" />
                    )}
                    <Icon size={16} className={active ? 'text-indigo-600' : 'text-slate-400 group-hover:text-slate-600'} />
                    <span className="truncate">{label}</span>
                    {showAlertBadge && (
                      <span className="ml-auto rounded-full bg-rose-100 px-1.5 py-0.5 text-[10px] font-semibold text-rose-700 tabular-nums">
                        {data.open_alerts}
                      </span>
                    )}
                    {showBlockBadge && (
                      <span className="ml-auto rounded-full bg-slate-200 px-1.5 py-0.5 text-[10px] font-medium text-slate-700 tabular-nums">
                        {data.active_ip_blocks}
                      </span>
                    )}
                  </button>
                )
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="border-t border-slate-200 p-4 text-xs">
        <div className="space-y-1.5 rounded-lg border border-slate-200 bg-slate-50 p-3">
          <div className="flex items-center justify-between">
            <span className="text-slate-500">Detection</span>
            <span className={`inline-flex items-center gap-1.5 font-semibold ${data?.detection_status === 'active' ? 'text-emerald-700' : 'text-amber-700'}`}>
              <span className={`h-1.5 w-1.5 rounded-full ${data?.detection_status === 'active' ? 'animate-pulse bg-emerald-500' : 'bg-amber-500'}`} />
              {data ? (data.detection_status === 'active' ? 'Active' : 'Paused') : '—'}
            </span>
          </div>
          <div className="flex items-center justify-between text-slate-500">
            <span>Storage</span>
            <span className="font-mono text-[11px] font-medium text-slate-700">{data?.database_backend ?? '—'}</span>
          </div>
        </div>
      </div>
    </div>
  )

  return (
    <div className="min-h-screen bg-[#f4f6fa] md:flex">
      <aside className="hidden w-64 shrink-0 border-r border-slate-200 bg-white md:sticky md:top-0 md:block md:h-screen">
        {sidebarContent}
      </aside>

      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 flex md:hidden">
          <div className="fixed inset-0 bg-slate-900/40 backdrop-blur-xs" onClick={() => setMobileNavOpen(false)} />
          <aside className="relative z-10 w-64 border-r border-slate-200 bg-white shadow-xl">
            {sidebarContent}
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-white/90 px-5 py-3.5 backdrop-blur-md">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open menu"
              className="rounded-lg border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-100 md:hidden"
            >
              <Menu size={18} />
            </button>
            <div>
              <h1 className="text-lg font-bold tracking-tight text-slate-900">{activeNav.label}</h1>
              <p className="text-xs text-slate-500">{activeNav.subtitle}</p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <span className="hidden items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[11px] font-semibold text-emerald-700 sm:inline-flex">
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-500" />
              LIVE
              {lastUpdated && (
                <span className="font-mono text-[10px] font-normal text-emerald-600">
                  · {lastUpdated.toLocaleTimeString()}
                </span>
              )}
            </span>
            <button
              disabled={scanBusy}
              onClick={runQuickScan}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white shadow-xs transition hover:bg-indigo-700 disabled:opacity-50"
            >
              <Play size={12} /> Run scan
            </button>
            <button
              onClick={() => {
                setAlarmTestMode((active) => !active)
                setAlarmSnoozed(false)
              }}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold shadow-xs transition ${
                alarmTestMode
                  ? 'border-rose-300 bg-rose-100 text-rose-700'
                  : 'border-rose-200 bg-rose-50 text-rose-700 hover:bg-rose-100'
              }`}
            >
              <Siren size={13} /> {alarmTestMode ? 'Stop alarm test' : 'Test heavy alarm'}
            </button>
            <button
              onClick={onSignOut}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-600 transition hover:bg-slate-50 hover:text-slate-900"
            >
              <LogOut size={13} /> Sign out
            </button>
          </div>
        </header>

        <DdosAlarm
          detection={detection}
          testMode={alarmTestMode}
          muted={alarmMuted}
          snoozed={alarmSnoozed}
          onToggleMute={() => setAlarmMuted((muted) => !muted)}
          onSnooze={() => setAlarmSnoozed(true)}
          onStopTest={() => setAlarmTestMode(false)}
          onOpenDdos={() => navigate('ddos')}
          onOpenAlerts={() => navigate('alerts')}
        />

        <main className="mx-auto w-full max-w-7xl flex-1 p-5 sm:p-6">
          {toast && (
            <div className="animate-soc-fade mb-5 flex items-center justify-between gap-3 rounded-lg border border-indigo-200 bg-indigo-50 px-4 py-2.5 text-sm text-indigo-800 shadow-xs">
              <span>{toast}</span>
              <button onClick={() => setToast('')} className="text-indigo-500 hover:text-indigo-900">
                <X size={14} />
              </button>
            </div>
          )}

          {page === 'overview' && (
            <div className="animate-soc-fade space-y-6">
              {error && (
                <p role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2.5 text-sm text-rose-700">
                  {error}
                </p>
              )}

              <section className={`relative overflow-hidden rounded-2xl border border-slate-200 bg-gradient-to-r ${tStyle.tint} p-6 shadow-sm`}>
                <div className="soc-grid-bg pointer-events-none absolute inset-0 opacity-60" />
                <div className="relative flex flex-wrap items-center justify-between gap-6">
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <span className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${tStyle.badge}`}>
                        Posture: {threatLevel}
                      </span>
                      <span className="font-mono text-xs text-slate-500">
                        {ruleHits} active rule hit{ruleHits === 1 ? '' : 's'}
                      </span>
                    </div>
                    <div className="flex items-end gap-3">
                      <span className="text-4xl font-bold tabular-nums text-slate-900">{scorePct}</span>
                      <span className="pb-1 text-sm text-slate-500">/ 100 statistical threat index</span>
                    </div>
                    <div className="h-2 w-64 max-w-full overflow-hidden rounded-full bg-slate-200">
                      <div className={`h-full transition-all duration-500 ${tStyle.bar}`} style={{ width: `${scorePct}%` }} />
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      disabled={scanBusy}
                      onClick={() => quickSimulate('burst', 50)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs font-semibold text-amber-800 transition hover:bg-amber-100 disabled:opacity-50"
                    >
                      <Zap size={13} /> Test Burst
                    </button>
                    <button
                      disabled={scanBusy}
                      onClick={() => quickSimulate('flood', 120)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs font-semibold text-rose-700 transition hover:bg-rose-100 disabled:opacity-50"
                    >
                      <Radar size={13} /> Test Flood
                    </button>
                    <button
                      onClick={() => navigate('ai')}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 shadow-xs transition hover:bg-slate-50"
                    >
                      Deep Analysis <ArrowRight size={13} />
                    </button>
                  </div>
                </div>
                <div className="relative mt-5 flex flex-wrap gap-x-6 gap-y-1 border-t border-slate-200/70 pt-3 text-xs text-slate-600">
                  <span>Statistical score: <strong className="font-mono text-slate-800">{detection?.statistical_score?.toFixed(3) ?? '—'}</strong></span>
                  <span>Isolation Forest: <strong className={detection?.ml_model_status === 'ready' ? 'text-emerald-700' : 'text-slate-500'}>
                    {detection?.ml_model_status === 'ready'
                      ? detection.ml_prediction?.is_anomaly ? 'Anomaly predicted' : 'No anomaly predicted'
                      : 'Model not trained'}
                  </strong></span>
                </div>
              </section>

              <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
                <button
                  onClick={() => navigate('traffic')}
                  className="group rounded-xl border border-slate-200 bg-white p-4 text-left shadow-xs transition hover:border-indigo-300 hover:shadow-sm"
                >
                  <div className="flex items-center justify-between text-slate-500">
                    <dt className="text-xs font-medium">Requests / sec</dt>
                    <Activity size={14} className="text-indigo-500" />
                  </div>
                  <dd className="mt-2 text-2xl font-bold tabular-nums text-slate-900">
                    {data ? data.requests_per_sec.toFixed(2) : '—'}
                  </dd>
                  <p className="mt-1 text-[11px] text-slate-400 group-hover:text-indigo-600">60s rolling avg →</p>
                </button>

                <button
                  onClick={() => navigate('alerts')}
                  className="group rounded-xl border border-slate-200 bg-white p-4 text-left shadow-xs transition hover:border-rose-300 hover:shadow-sm"
                >
                  <div className="flex items-center justify-between text-slate-500">
                    <dt className="text-xs font-medium">Open alerts</dt>
                    <BellRing size={14} className={data?.open_alerts ? 'text-rose-500' : 'text-slate-400'} />
                  </div>
                  <dd className={`mt-2 text-2xl font-bold tabular-nums ${data?.open_alerts ? 'text-rose-600' : 'text-slate-900'}`}>
                    {data ? data.open_alerts : '—'}
                  </dd>
                  <p className="mt-1 text-[11px] text-slate-400 group-hover:text-rose-600">Triage queue →</p>
                </button>

                <button
                  onClick={() => navigate('mitigation')}
                  className="group rounded-xl border border-slate-200 bg-white p-4 text-left shadow-xs transition hover:border-indigo-300 hover:shadow-sm"
                >
                  <div className="flex items-center justify-between text-slate-500">
                    <dt className="text-xs font-medium">Blocked IPs</dt>
                    <ShieldBan size={14} className="text-amber-500" />
                  </div>
                  <dd className="mt-2 text-2xl font-bold tabular-nums text-slate-900">
                    {data ? data.active_ip_blocks : '—'}
                  </dd>
                  <p className="mt-1 text-[11px] text-slate-400 group-hover:text-indigo-600">Manage rules →</p>
                </button>

                <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
                  <div className="flex items-center justify-between text-slate-500">
                    <dt className="text-xs font-medium">CPU usage</dt>
                    <Cpu size={14} className="text-sky-500" />
                  </div>
                  <dd className="mt-2 text-2xl font-bold tabular-nums text-slate-900">
                    {data ? `${data.cpu_percent}%` : '—'}
                  </dd>
                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
                    <div className="h-full bg-sky-500 transition-all duration-500" style={{ width: `${Math.min(100, data?.cpu_percent ?? 0)}%` }} />
                  </div>
                </div>

                <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
                  <div className="flex items-center justify-between text-slate-500">
                    <dt className="text-xs font-medium">Memory usage</dt>
                    <Database size={14} className="text-indigo-500" />
                  </div>
                  <dd className="mt-2 text-2xl font-bold tabular-nums text-slate-900">
                    {data ? `${data.memory_percent}%` : '—'}
                  </dd>
                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
                    <div className="h-full bg-indigo-500 transition-all duration-500" style={{ width: `${Math.min(100, data?.memory_percent ?? 0)}%` }} />
                  </div>
                </div>

                <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
                  <div className="flex items-center justify-between text-slate-500">
                    <dt className="text-xs font-medium">Error rate</dt>
                    <ShieldAlert size={14} className="text-slate-400" />
                  </div>
                  <dd className="mt-2 text-2xl font-bold tabular-nums text-slate-900">
                    {data ? `${(data.error_rate * 100).toFixed(1)}%` : '—'}
                  </dd>
                  <p className="mt-1 text-[11px] text-slate-400">
                    {data ? `${data.rate_limit_backend} / ${data.database_backend}` : '—'}
                  </p>
                </div>
              </dl>

              <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="font-semibold text-slate-900">Real-time traffic telemetry</h2>
                    <p className="text-xs text-slate-500">Hover any point for exact second-level counts.</p>
                  </div>
                  <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 p-1 text-xs">
                    {[
                      ['combined', 'All'],
                      ['requests', 'Requests'],
                      ['errors', 'Errors'],
                      ['unique_ips', 'Unique IPs'],
                    ].map(([key, label]) => (
                      <button
                        key={key}
                        onClick={() => setChartMode(key)}
                        className={`rounded-md px-2.5 py-1 transition ${
                          chartMode === key ? 'bg-white font-semibold text-indigo-700 shadow-xs' : 'text-slate-500 hover:text-slate-800'
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>
                <TrafficChart series={live?.series ?? []} height={210} mode={chartMode} />
              </section>

              <div className="grid gap-6 lg:grid-cols-2">
                <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                  <div className="mb-3 flex items-center justify-between">
                    <h2 className="font-semibold text-slate-900">Recent open alerts</h2>
                    <button onClick={() => navigate('alerts')} className="text-xs font-medium text-indigo-600 hover:underline">
                      View all →
                    </button>
                  </div>
                  {recentAlerts.length > 0 ? (
                    <ul className="space-y-2.5">
                      {recentAlerts.map((a) => (
                        <li key={a.id} className="rounded-lg border border-slate-200 bg-slate-50/70 p-3">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${severityStyle[a.severity] ?? severityStyle.low}`}>
                                {a.severity}
                              </span>
                              <span className="font-mono text-xs font-medium uppercase text-slate-700">{a.alert_type}</span>
                            </div>
                            <span className="text-[11px] text-slate-400">
                              {new Date(a.created_at).toLocaleTimeString()}
                            </span>
                          </div>
                          <p className="mt-1.5 text-xs text-slate-600">{a.message}</p>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <div className="rounded-lg border border-dashed border-slate-300 bg-slate-50 p-6 text-center text-xs text-slate-500">
                      No open security alerts. Click <span className="font-medium text-slate-700">Run scan</span> after testing Burst/Flood traffic.
                    </div>
                  )}
                </section>

                <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                  <div className="mb-3 flex items-center justify-between">
                    <h2 className="font-semibold text-slate-900">AI feature signals</h2>
                    <button onClick={() => navigate('ai')} className="text-xs font-medium text-indigo-600 hover:underline">
                      Full breakdown →
                    </button>
                  </div>
                  <div className="space-y-3">
                    {(detection?.feature_breakdown ?? []).map((f) => (
                      <div key={f.feature}>
                        <div className="mb-1 flex items-center justify-between text-xs">
                          <span className="font-medium text-slate-700">{featureLabel[f.feature] ?? f.feature}</span>
                          <span className="font-mono text-[11px] text-slate-500">
                            {f.value} <span className="text-slate-400">(z {f.z_score})</span>
                          </span>
                        </div>
                        <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
                          <div
                            className={`h-full transition-all duration-500 ${
                              f.score >= 0.7 ? 'bg-rose-500' : f.score >= 0.45 ? 'bg-amber-500' : 'bg-indigo-500'
                            }`}
                            style={{ width: `${Math.round(f.score * 100)}%` }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </section>
              </div>
            </div>
          )}

          {page === 'traffic' && <div className="animate-soc-fade"><LiveTraffic token={token} onSignOut={onSignOut} /></div>}
          {page === 'dos' && <div className="animate-soc-fade"><Detection mode="dos" token={token} onSignOut={onSignOut} /></div>}
          {page === 'ddos' && <div className="animate-soc-fade"><Detection mode="ddos" token={token} onSignOut={onSignOut} /></div>}
          {page === 'ai' && <div className="animate-soc-fade"><ThreatAnalysis token={token} onSignOut={onSignOut} /></div>}
          {page === 'mitigation' && <div className="animate-soc-fade"><Mitigation token={token} onSignOut={onSignOut} /></div>}
          {page === 'alerts' && <div className="animate-soc-fade"><Alerts token={token} onSignOut={onSignOut} /></div>}
          {page === 'incidents' && <div className="animate-soc-fade"><Incidents token={token} onSignOut={onSignOut} /></div>}
          {page === 'settings' && <div className="animate-soc-fade"><Settings token={token} onSignOut={onSignOut} /></div>}
        </main>
      </div>
    </div>
  )
}
