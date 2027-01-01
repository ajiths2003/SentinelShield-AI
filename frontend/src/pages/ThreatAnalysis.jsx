import { useEffect, useRef, useState } from 'react'
import { BrainCircuit, Play } from 'lucide-react'
import { api } from '../services/api'

const levelBadge = {
  normal: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  elevated: 'bg-indigo-50 text-indigo-700 border-indigo-200',
  suspicious: 'bg-amber-50 text-amber-800 border-amber-200',
  critical: 'bg-rose-50 text-rose-700 border-rose-200',
}

const featureLabel = {
  requests_per_sec: 'Requests / sec',
  unique_ips: 'Unique IPs',
  error_rate: 'Error rate',
  avg_latency_ms: 'Avg latency (ms)',
  path_entropy: 'Path entropy',
}

export default function ThreatAnalysis({ token, onSignOut }) {
  const [status, setStatus] = useState(null)
  const [snapshots, setSnapshots] = useState([])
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
        const [det, snaps] = await Promise.all([
          api('/detection/status', { token, signal: reqController.signal }),
          api('/traffic/snapshots?limit=12', { token, signal: reqController.signal }),
        ])
        if (!cancelled && controller === reqController) {
          setStatus(det)
          setSnapshots(snaps)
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
    setNotice('')
    setError('')
    try {
      const res = await api('/detection/run', { method: 'POST', token })
      setStatus(res.evaluation)
      setNotice(`Analysis ran: ${res.alerts_created} new alert(s), ${res.incidents_created} incident(s).`)
    } catch (e) {
      if (e.status === 401) return onSignOut()
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }

  const pct = status ? Math.round(status.overall_score * 100) : 0
  const level = status?.threat_level ?? 'normal'
  const barColor =
    level === 'critical' ? 'bg-rose-500' : level === 'suspicious' ? 'bg-amber-500' : level === 'elevated' ? 'bg-indigo-500' : 'bg-emerald-500'

  return (
    <div className="space-y-6">
      {error && <p role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700">{error}</p>}
      {notice && <p className="rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-2 text-sm text-indigo-800">{notice}</p>}

      <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="rounded-lg bg-indigo-50 p-2 text-indigo-600">
              <BrainCircuit size={24} />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-slate-900">Statistical anomaly score</h2>
              <p className="text-xs text-slate-500">
                Statistical baseline: <span className="font-mono font-medium text-slate-700">{status?.baseline_source ?? '—'}</span>
                {status?.thresholds ? ` · alert threshold ${(status.thresholds.anomaly_score_threshold * 100).toFixed(0)}%` : ''}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <span className={`rounded-full border px-3 py-1 text-xs font-semibold uppercase ${levelBadge[level] ?? levelBadge.normal}`}>
              {level}
            </span>
            <button
              disabled={busy}
              onClick={runCycle}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              <Play size={13} /> Evaluate &amp; alert
            </button>
          </div>
        </div>

        <div className="mt-5 flex items-end gap-3">
          <span className="text-4xl font-bold tabular-nums text-slate-900">{pct}</span>
          <span className="pb-1 text-sm text-slate-500">/ 100</span>
        </div>
        <div className="mt-3 h-3 w-full overflow-hidden rounded-full bg-slate-100">
          <div className={`h-full transition-all duration-300 ${barColor}`} style={{ width: `${pct}%` }} />
        </div>
        <div className="mt-4 grid gap-3 border-t border-slate-100 pt-4 sm:grid-cols-2">
          <div>
            <p className="text-[11px] font-semibold uppercase text-slate-500">Statistical anomaly score</p>
            <p className="mt-1 font-mono text-sm font-semibold text-slate-800">{status?.statistical_score?.toFixed(3) ?? '—'}</p>
          </div>
          <div>
            <p className="text-[11px] font-semibold uppercase text-slate-500">Isolation Forest</p>
            <p className={`mt-1 text-sm font-semibold ${status?.ml_model_status === 'ready' ? 'text-emerald-700' : 'text-slate-500'}`}>
              {status?.ml_model_status === 'ready'
                ? status.ml_prediction?.is_anomaly
                  ? `Anomaly predicted (score ${status.ml_prediction.anomaly_score})`
                  : `No anomaly predicted (score ${status.ml_prediction?.anomaly_score ?? '—'})`
                : 'Model not trained'}
            </p>
          </div>
        </div>
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
          <h2 className="mb-4 font-semibold text-slate-900">Feature contribution breakdown</h2>
          <div className="space-y-4">
            {(status?.feature_breakdown ?? []).map((f) => (
              <div key={f.feature}>
                <div className="mb-1 flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-800">{featureLabel[f.feature] ?? f.feature}</span>
                  <span className="font-mono text-slate-500">
                    val {f.value} · base {f.baseline_mean} · z {f.z_score}
                  </span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-100">
                  <div className="h-full bg-indigo-500" style={{ width: `${Math.round(f.score * 100)}%` }} />
                </div>
                <p className="mt-1 text-[11px] text-slate-500">
                  Weight {(f.weight * 100).toFixed(0)}% · score {(f.score * 100).toFixed(0)}% · contribution +{f.contribution.toFixed(3)}
                </p>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
          <h2 className="mb-4 font-semibold text-slate-900">Recent snapshot anomaly trend</h2>
          {snapshots.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 text-slate-500">
                  <tr>
                    <th className="py-2 pr-3">Window</th>
                    <th className="py-2 pr-3">RPS</th>
                    <th className="py-2 pr-3">IPs</th>
                    <th className="py-2 pr-3">Err %</th>
                    <th className="py-2 text-right">Score</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 tabular-nums text-slate-700">
                  {snapshots.map((s) => (
                    <tr key={s.id}>
                      <td className="py-1.5 pr-3 text-slate-500">{new Date(s.window_start).toLocaleTimeString()}</td>
                      <td className="py-1.5 pr-3">{s.requests_per_sec.toFixed(2)}</td>
                      <td className="py-1.5 pr-3">{s.unique_ips}</td>
                      <td className="py-1.5 pr-3">{(s.error_rate * 100).toFixed(1)}%</td>
                      <td className="py-1.5 text-right font-mono font-semibold text-indigo-600">
                        {s.anomaly_score !== null ? s.anomaly_score.toFixed(2) : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-sm text-slate-500">Snapshots appear every 30s or when saved from Live Traffic.</p>
          )}
        </section>
      </div>
    </div>
  )
}
