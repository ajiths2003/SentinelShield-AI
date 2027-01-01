import { useEffect, useRef, useState } from 'react'
import { Activity, Camera, ShieldBan, Zap } from 'lucide-react'
import { api } from '../services/api'
import TrafficChart from '../components/TrafficChart'

function formatBytes(bytes) {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${Math.round(bytes)} B`
}

export default function LiveTraffic({ token, onSignOut }) {
  const [live, setLive] = useState(null)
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
        if (!cancelled) timerId = setTimeout(load, 2000)
        return
      }
      const reqController = new AbortController()
      controller = reqController
      try {
        const [liveData, snapData] = await Promise.all([
          api('/traffic/live', { token, signal: reqController.signal }),
          api('/traffic/snapshots?limit=8', { token, signal: reqController.signal }),
        ])
        if (!cancelled && controller === reqController) {
          setLive(liveData)
          setSnapshots(snapData)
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
        timerId = setTimeout(load, 2000)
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

  async function refreshNow() {
    const [liveData, snapData] = await Promise.all([
      api('/traffic/live', { token }),
      api('/traffic/snapshots?limit=8', { token }),
    ])
    setLive(liveData)
    setSnapshots(snapData)
  }

  async function simulate(pattern, count) {
    setBusy(true)
    setNotice('')
    setError('')
    try {
      await api('/traffic/simulate', { method: 'POST', token, body: { pattern, count } })
      await refreshNow()
      setNotice(`Injected ${count} synthetic "${pattern}" events (marked SIM).`)
    } catch (e) {
      if (e.status === 401) return onSignOut()
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }

  async function saveSnapshot() {
    setBusy(true)
    setNotice('')
    setError('')
    try {
      await api('/traffic/snapshot', { method: 'POST', token })
      await refreshNow()
      setNotice('Saved current 60s window snapshot to database.')
    } catch (e) {
      if (e.status === 401) return onSignOut()
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }

  async function blockIp(ip) {
    setNotice('')
    setError('')
    try {
      await api('/mitigation/blocked-ips', {
        method: 'POST',
        token,
        body: { ip_address: ip, reason: 'Flagged from Live Traffic view' },
      })
      setNotice(`Added ${ip} to blocked IP list.`)
    } catch (e) {
      if (e.status === 401) return onSignOut()
      setError(e.message)
    }
  }

  const metrics = [
    ['Requests / sec', live ? live.requests_per_sec.toFixed(2) : '—'],
    ['Unique IPs (60s)', live ? `${live.unique_ips}` : '—'],
    ['Error rate', live ? `${(live.error_rate * 100).toFixed(1)}%` : '—'],
    ['Avg latency', live ? `${live.avg_latency_ms.toFixed(1)} ms` : '—'],
    ['Path entropy', live ? live.path_entropy.toFixed(2) : '—'],
    ['Inbound / sec', live ? formatBytes(live.bytes_in_per_sec) : '—'],
  ]

  return (
    <div className="space-y-6">
      {error && <p role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700">{error}</p>}
      {notice && <p className="rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-2 text-sm text-indigo-800">{notice}</p>}

      <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        {metrics.map(([label, value]) => (
          <div key={label} className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
            <dt className="text-xs font-medium text-slate-500">{label}</dt>
            <dd className="mt-1.5 text-xl font-bold tabular-nums text-slate-900">{value}</dd>
          </div>
        ))}
      </dl>

      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Activity className="text-indigo-600" size={18} />
            <h2 className="font-semibold text-slate-900">Live traffic (rolling 60s window)</h2>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-slate-500">Test traffic (synthetic):</span>
            <button disabled={busy} onClick={() => simulate('normal', 25)} className="rounded-md border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50">
              Normal
            </button>
            <button disabled={busy} onClick={() => simulate('burst', 60)} className="inline-flex items-center gap-1 rounded-md border border-amber-200 bg-amber-50 px-2.5 py-1 font-medium text-amber-800 hover:bg-amber-100 disabled:opacity-50">
              <Zap size={12} /> Burst
            </button>
            <button disabled={busy} onClick={() => simulate('flood', 140)} className="rounded-md border border-rose-200 bg-rose-50 px-2.5 py-1 font-medium text-rose-700 hover:bg-rose-100 disabled:opacity-50">
              Flood
            </button>
            <button disabled={busy} onClick={saveSnapshot} className="inline-flex items-center gap-1 rounded-md bg-indigo-50 px-2.5 py-1 font-medium text-indigo-700 hover:bg-indigo-100 disabled:opacity-50">
              <Camera size={12} /> Save snapshot
            </button>
          </div>
        </div>
        <div className="mb-2 flex items-center gap-4 text-xs text-slate-500">
          <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-indigo-600" /> Requests</span>
          <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-rose-500" /> Errors (4xx/5xx)</span>
          <span className="ml-auto tabular-nums">
            {live
              ? `${live.total_requests_window} requests · ${live.synthetic_requests_window} synthetic · ${live.traffic_counter_backend} counters`
              : 'Loading...'}
          </span>
        </div>
        <TrafficChart series={live?.series ?? []} height={220} />
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
          <h2 className="mb-3 font-semibold text-slate-900">Top source IPs</h2>
          {live && live.top_ips.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 text-xs text-slate-500">
                  <tr>
                    <th className="py-2 pr-3">IP address</th>
                    <th className="py-2 pr-3">Reqs</th>
                    <th className="py-2 pr-3">Errors</th>
                    <th className="py-2 pr-3">Volume</th>
                    <th className="py-2 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {live.top_ips.map((row) => (
                    <tr key={row.ip_address} className="hover:bg-slate-50">
                      <td className="py-2 pr-3 font-mono text-xs text-slate-800">{row.ip_address}</td>
                      <td className="py-2 pr-3 tabular-nums text-slate-700">{row.requests}</td>
                      <td className="py-2 pr-3 tabular-nums text-slate-600">{(row.error_rate * 100).toFixed(0)}%</td>
                      <td className="py-2 pr-3 tabular-nums text-slate-500">{formatBytes(row.bytes_in)}</td>
                      <td className="py-2 text-right">
                        <button
                          onClick={() => blockIp(row.ip_address)}
                          className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-0.5 text-xs font-medium text-slate-600 hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700"
                        >
                          <ShieldBan size={12} /> Block
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-sm text-slate-500">No tracked requests in the current 60s window yet. Use the synthetic test buttons above or send requests to the API.</p>
          )}
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
          <h2 className="mb-3 font-semibold text-slate-900">Top paths &amp; saved snapshots</h2>
          {live && live.top_paths.length > 0 ? (
            <ul className="mb-5 space-y-1.5 text-sm">
              {live.top_paths.map((row) => (
                <li key={row.path} className="flex items-center justify-between gap-3">
                  <span className="truncate font-mono text-xs text-slate-700">{row.path}</span>
                  <span className="shrink-0 tabular-nums font-medium text-slate-500">{row.requests}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mb-5 text-sm text-slate-500">No endpoint activity recorded yet.</p>
          )}
          <h3 className="mb-2 border-t border-slate-200 pt-3 text-xs font-semibold uppercase tracking-wide text-slate-500">
            Recent DB snapshots (auto-saved every 30s)
          </h3>
          {snapshots.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-slate-500">
                  <tr>
                    <th className="py-1 pr-3">Window</th>
                    <th className="py-1 pr-3">RPS</th>
                    <th className="py-1 pr-3">IPs</th>
                    <th className="py-1">Err %</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 tabular-nums text-slate-700">
                  {snapshots.map((s) => (
                    <tr key={s.id}>
                      <td className="py-1.5 pr-3 text-slate-500">{new Date(s.window_start).toLocaleTimeString()}</td>
                      <td className="py-1.5 pr-3">{s.requests_per_sec.toFixed(2)}</td>
                      <td className="py-1.5 pr-3">{s.unique_ips}</td>
                      <td className="py-1.5">{(s.error_rate * 100).toFixed(1)}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Waiting for first snapshot.</p>
          )}
        </section>
      </div>

      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
        <h2 className="mb-3 font-semibold text-slate-900">Recent requests · LIVE and SIM tags</h2>
        {live && live.recent.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-slate-500">
                <tr>
                  <th className="py-2 pr-3">Time</th>
                  <th className="py-2 pr-3">Source IP</th>
                  <th className="py-2 pr-3">Method</th>
                  <th className="py-2 pr-3">Path</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Latency</th>
                  <th className="py-2">Tag</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-mono">
                {live.recent.map((ev, idx) => (
                  <tr key={`${ev.timestamp}-${idx}`} className="hover:bg-slate-50">
                    <td className="py-1.5 pr-3 text-slate-500">{new Date(ev.timestamp).toLocaleTimeString()}</td>
                    <td className="py-1.5 pr-3 text-slate-800">{ev.client_ip}</td>
                    <td className="py-1.5 pr-3 font-semibold text-indigo-600">{ev.method}</td>
                    <td className="max-w-xs truncate py-1.5 pr-3 text-slate-600">{ev.path}</td>
                    <td className={`py-1.5 pr-3 font-semibold ${ev.status_code >= 400 ? 'text-rose-600' : 'text-emerald-600'}`}>
                      {ev.status_code}
                    </td>
                    <td className="py-1.5 pr-3 text-slate-500">{ev.duration_ms.toFixed(1)} ms</td>
                    <td className="py-1.5">
                      {ev.simulated ? (
                        <span className="rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 font-sans text-[10px] font-semibold text-amber-800">SIM</span>
                      ) : (
                        <span className="rounded border border-emerald-200 bg-emerald-50 px-1.5 py-0.5 font-sans text-[10px] font-semibold text-emerald-700">LIVE</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-sm text-slate-500">No requests captured yet.</p>
        )}
      </section>
    </div>
  )
}
