import { useCallback, useEffect, useState } from 'react'
import { BellRing, Check, CheckCheck, Play, ShieldBan } from 'lucide-react'
import { api } from '../services/api'

const severityStyle = {
  critical: 'bg-rose-50 text-rose-700 border-rose-200',
  high: 'bg-orange-50 text-orange-700 border-orange-200',
  medium: 'bg-amber-50 text-amber-800 border-amber-200',
  low: 'bg-slate-100 text-slate-600 border-slate-200',
}

export default function Alerts({ token, onSignOut }) {
  const [filter, setFilter] = useState('all')
  const [alerts, setAlerts] = useState([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      const qs = filter === 'all' ? '' : `?status=${filter}`
      setAlerts(await api(`/alerts${qs}`, { token }))
      setError('')
    } catch (e) {
      if (e.status === 401) return onSignOut()
      setError(e.message)
    }
  }, [token, filter, onSignOut])

  useEffect(() => {
    load()
  }, [load])

  async function setStatus(id, status) {
    setError('')
    try {
      await api(`/alerts/${id}`, { method: 'PATCH', token, body: { status } })
      await load()
    } catch (e) {
      if (e.status === 401) return onSignOut()
      setError(e.message)
    }
  }

  async function runScan() {
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const res = await api('/detection/run', { method: 'POST', token })
      await load()
      setNotice(`Scan complete: ${res.alerts_created} new alert(s).`)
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
      await api('/mitigation/blocked-ips', {
        method: 'POST',
        token,
        body: { ip_address: ip, reason: 'Blocked from Security Alerts' },
      })
      setNotice(`Blocked ${ip}.`)
    } catch (e) {
      if (e.status === 401) return onSignOut()
      setError(e.message)
    }
  }

  return (
    <div className="space-y-5">
      {error && <p role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700">{error}</p>}
      {notice && <p className="rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-2 text-sm text-indigo-800">{notice}</p>}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex gap-1 rounded-lg border border-slate-200 bg-white p-1 text-xs shadow-xs">
          {['all', 'open', 'acknowledged', 'resolved'].map((key) => (
            <button
              key={key}
              onClick={() => setFilter(key)}
              className={`rounded-md px-3 py-1.5 capitalize transition ${filter === key ? 'bg-indigo-50 font-semibold text-indigo-700' : 'text-slate-500 hover:text-slate-800'}`}
            >
              {key}
            </button>
          ))}
        </div>
        <button
          disabled={busy}
          onClick={runScan}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
        >
          <Play size={13} /> Run detection
        </button>
      </div>

      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
        <div className="mb-3 flex items-center gap-2">
          <BellRing className="text-indigo-600" size={18} />
          <h2 className="font-semibold text-slate-900">Alerts ({alerts.length})</h2>
        </div>

        {alerts.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 text-xs text-slate-500">
                <tr>
                  <th className="py-2 pr-3">Time</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">Source</th>
                  <th className="py-2 pr-3">Message</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {alerts.map((a) => (
                  <tr key={a.id} className="hover:bg-slate-50">
                    <td className="whitespace-nowrap py-2 pr-3 text-xs text-slate-500">{new Date(a.created_at).toLocaleTimeString()}</td>
                    <td className="py-2 pr-3">
                      <span className={`rounded border px-2 py-0.5 text-[11px] font-semibold uppercase ${severityStyle[a.severity] ?? severityStyle.low}`}>
                        {a.severity}
                      </span>
                    </td>
                    <td className="py-2 pr-3 font-mono text-xs font-medium uppercase text-slate-700">{a.alert_type}</td>
                    <td className="py-2 pr-3 font-mono text-xs text-slate-700">{a.source_ip ?? 'distributed'}</td>
                    <td className="max-w-md py-2 pr-3 text-xs text-slate-600">{a.message}</td>
                    <td className="py-2 pr-3 text-xs capitalize text-slate-500">{a.status}</td>
                    <td className="whitespace-nowrap py-2 text-right">
                      <div className="inline-flex gap-1.5">
                        {a.source_ip && (
                          <button
                            onClick={() => blockIp(a.source_ip)}
                            title="Block IP"
                            className="rounded border border-slate-200 bg-white p-1 text-slate-500 hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700"
                          >
                            <ShieldBan size={13} />
                          </button>
                        )}
                        {a.status === 'open' && (
                          <button
                            onClick={() => setStatus(a.id, 'acknowledged')}
                            title="Acknowledge"
                            className="rounded border border-slate-200 bg-white p-1 text-slate-500 hover:border-amber-300 hover:bg-amber-50 hover:text-amber-800"
                          >
                            <Check size={13} />
                          </button>
                        )}
                        {a.status !== 'resolved' && (
                          <button
                            onClick={() => setStatus(a.id, 'resolved')}
                            title="Resolve"
                            className="rounded border border-slate-200 bg-white p-1 text-slate-500 hover:border-emerald-300 hover:bg-emerald-50 hover:text-emerald-700"
                          >
                            <CheckCheck size={13} />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-sm text-slate-500">No security alerts match this filter yet.</p>
        )}
      </section>
    </div>
  )
}
