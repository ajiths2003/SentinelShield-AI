import { useEffect, useRef, useState } from 'react'
import { Play, ShieldAlert, ShieldBan } from 'lucide-react'
import { api } from '../services/api'

const severityStyle = {
  critical: 'bg-rose-50 text-rose-700 border-rose-200',
  high: 'bg-orange-50 text-orange-700 border-orange-200',
  medium: 'bg-amber-50 text-amber-800 border-amber-200',
  low: 'bg-slate-100 text-slate-600 border-slate-200',
}

export default function Detection({ mode = 'dos', token, onSignOut }) {
  const [status, setStatus] = useState(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const onSignOutRef = useRef(onSignOut)

  useEffect(() => {
    onSignOutRef.current = onSignOut
  }, [onSignOut])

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
        const res = await api('/detection/status', { token, signal: reqController.signal })
        if (!cancelled && controller === reqController) {
          setStatus(res)
          setError('')
        }
      } catch (e) {
        if (cancelled || e.name === 'AbortError' || controller !== reqController) return
        if (e.status === 401) {
          onSignOutRef.current()
          return
        }
        setError(e.message)
      }
      if (!cancelled && controller === reqController) {
        controller = null
        timerId = setTimeout(load, 3000)
      }
    }

    function handleVisibility() {
      if (!document.hidden && !cancelled) {
        clearTimeout(timerId)
        load()
      }
    }

    document.addEventListener('visibilitychange', handleVisibility)
    load()
    return () => {
      cancelled = true
      clearTimeout(timerId)
      controller?.abort()
      document.removeEventListener('visibilitychange', handleVisibility)
    }
  }, [token])

  async function runCycle() {
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const res = await api('/detection/run', { method: 'POST', token })
      setStatus(res.evaluation)
      setNotice(
        `Scan complete: ${res.alerts_created} alert(s), ${res.incidents_created} incident(s), ${res.auto_blocked.length} enforced block(s), ${res.mitigation_pending.length} pending gateway.`
      )
    } catch (e) {
      if (e.status === 401) return onSignOut()
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }

  async function blockIp(ip) {
    setError('')
    setNotice('')
    try {
      const result = await api('/mitigation/blocked-ips', {
        method: 'POST',
        token,
        body: { ip_address: ip, reason: `Flagged by ${mode.toUpperCase()} detector` },
      })
      setNotice(result.gateway_enforced ? `Gateway is enforcing the block for ${ip}.` : `Saved ${ip}; enforcement is pending an Nginx gateway.`)
    } catch (e) {
      if (e.status === 401) return onSignOut()
      setError(e.message)
    }
  }

  const isDos = mode === 'dos'
  const findings = status ? (isDos ? status.dos_findings : status.ddos_findings) : []
  const wm = status?.window_metrics
  const th = status?.thresholds

  const summary = isDos
    ? [
        ['Detector status', status ? (status.detection_enabled ? 'Enabled' : 'Paused') : '—'],
        ['Active DoS hits', status ? `${findings.length}` : '—'],
        ['Single-IP threshold', th ? `${th.dos_single_ip_threshold} req / 60s` : '—'],
        ['Auto-mitigation', status ? (status.auto_mitigate ? 'On' : 'Off') : '—'],
      ]
    : [
        ['Detector status', status ? (status.detection_enabled ? 'Enabled' : 'Paused') : '—'],
        ['Active DDoS hits', status ? `${findings.length}` : '—'],
        ['Current RPS / threshold', wm && th ? `${wm.requests_per_sec.toFixed(2)} / ${th.ddos_rps_threshold}` : '—'],
        ['Unique IPs / threshold', wm && th ? `${wm.unique_ips} / ${th.ddos_min_unique_ips}` : '—'],
      ]

  return (
    <div className="space-y-6">
      {error && <p role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700">{error}</p>}
      {notice && <p className="rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-2 text-sm text-indigo-800">{notice}</p>}

      <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {summary.map(([label, value]) => (
          <div key={label} className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
            <dt className="text-xs font-medium text-slate-500">{label}</dt>
            <dd className="mt-1.5 text-xl font-bold tabular-nums text-slate-900">{value}</dd>
          </div>
        ))}
      </dl>

      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <ShieldAlert className="text-indigo-600" size={18} />
            <h2 className="font-semibold text-slate-900">
              {isDos ? 'Single-source DoS findings (60s window)' : 'Distributed DDoS & error surge findings'}
            </h2>
          </div>
          <button
            disabled={busy}
            onClick={runCycle}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
          >
            <Play size={13} /> {busy ? 'Scanning...' : 'Run detection now'}
          </button>
        </div>

        {findings.length > 0 ? (
          <ul className="space-y-3">
            {findings.map((f, idx) => (
              <li
                key={isDos ? f.source_ip : `${f.rule}-${idx}`}
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 p-4"
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className={`rounded border px-2 py-0.5 text-[11px] font-semibold uppercase ${severityStyle[f.severity] ?? severityStyle.low}`}>
                      {f.severity}
                    </span>
                    <span className="font-mono text-sm font-medium text-slate-900">
                      {isDos ? f.source_ip : f.rule.replace('_', ' ')}
                    </span>
                    {isDos && f.simulated && <span className="rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800">SIM</span>}
                  </div>
                  <p className="text-sm text-slate-600">{f.reason}</p>
                </div>
                {isDos && (
                  <button
                    onClick={() => blockIp(f.source_ip)}
                    className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-700 hover:bg-rose-100"
                  >
                    <ShieldBan size={13} /> Block IP
                  </button>
                )}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-slate-500">
            No {isDos ? 'single-IP DoS' : 'distributed DDoS'} rule triggers right now. Try injecting{' '}
            <span className="font-medium text-slate-700">{isDos ? 'Burst' : 'Flood'}</span> traffic in{' '}
            <span className="font-medium text-slate-700">Live Traffic</span> and running detection.
          </p>
        )}
      </section>
    </div>
  )
}
