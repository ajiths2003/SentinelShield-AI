import { useCallback, useEffect, useState } from 'react'
import { FileWarning, Plus } from 'lucide-react'
import { api } from '../services/api'

const severityStyle = {
  critical: 'bg-rose-50 text-rose-700 border-rose-200',
  high: 'bg-orange-50 text-orange-700 border-orange-200',
  medium: 'bg-amber-50 text-amber-800 border-amber-200',
  low: 'bg-slate-100 text-slate-600 border-slate-200',
}

export default function Incidents({ token, onSignOut }) {
  const [filter, setFilter] = useState('all')
  const [incidents, setIncidents] = useState([])
  const [title, setTitle] = useState('')
  const [severity, setSeverity] = useState('medium')
  const [summary, setSummary] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      const qs = filter === 'all' ? '' : `?status=${filter}`
      setIncidents(await api(`/incidents${qs}`, { token }))
      setError('')
    } catch (e) {
      if (e.status === 401) return onSignOut()
      setError(e.message)
    }
  }, [token, filter, onSignOut])

  useEffect(() => {
    load()
  }, [load])

  async function create(e) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await api('/incidents', {
        method: 'POST',
        token,
        body: { title: title.trim(), severity, summary: summary.trim() },
      })
      setTitle('')
      setSummary('')
      setSeverity('medium')
      await load()
    } catch (err) {
      if (err.status === 401) return onSignOut()
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function setStatus(id, status) {
    setError('')
    try {
      await api(`/incidents/${id}`, { method: 'PATCH', token, body: { status } })
      await load()
    } catch (e) {
      if (e.status === 401) return onSignOut()
      setError(e.message)
    }
  }

  const input = 'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder-slate-400 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/20'
  return (
    <div className="space-y-6">
      {error && <p role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700">{error}</p>}

      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
        <div className="mb-3 flex items-center gap-2">
          <Plus className="text-indigo-600" size={18} />
          <h2 className="font-semibold text-slate-900">Log security incident</h2>
        </div>
        <form onSubmit={create} className="grid gap-3 sm:grid-cols-[2fr_140px_2fr_auto]">
          <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Incident title" required className={input} />
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} className={input}>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
          <input value={summary} onChange={(e) => setSummary(e.target.value)} placeholder="Short summary (optional)" className={input} />
          <button disabled={busy} className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50">
            {busy ? 'Saving' : 'Create'}
          </button>
        </form>
      </section>

      <div className="flex w-fit gap-1 rounded-lg border border-slate-200 bg-white p-1 text-xs shadow-xs">
        {['all', 'open', 'mitigated', 'closed'].map((key) => (
          <button
            key={key}
            onClick={() => setFilter(key)}
            className={`rounded-md px-3 py-1.5 capitalize transition ${filter === key ? 'bg-indigo-50 font-semibold text-indigo-700' : 'text-slate-500 hover:text-slate-800'}`}
          >
            {key}
          </button>
        ))}
      </div>

      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
        <div className="mb-3 flex items-center gap-2">
          <FileWarning className="text-indigo-600" size={18} />
          <h2 className="font-semibold text-slate-900">Incidents ({incidents.length})</h2>
        </div>

        {incidents.length > 0 ? (
          <ul className="space-y-3">
            {incidents.map((inc) => (
              <li key={inc.id} className="rounded-lg border border-slate-200 bg-slate-50 p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`rounded border px-2 py-0.5 text-[11px] font-semibold uppercase ${severityStyle[inc.severity] ?? severityStyle.low}`}>
                        {inc.severity}
                      </span>
                      <span className="font-semibold text-slate-900">{inc.title}</span>
                      <span className="rounded bg-white px-2 py-0.5 text-[11px] font-medium capitalize text-slate-600 ring-1 ring-inset ring-slate-200">
                        {inc.status}
                      </span>
                    </div>
                    {inc.summary && <p className="text-sm text-slate-600">{inc.summary}</p>}
                    <p className="text-xs text-slate-500">
                      Started {new Date(inc.started_at).toLocaleString()}
                      {inc.resolved_at ? ` · Resolved ${new Date(inc.resolved_at).toLocaleString()}` : ''}
                    </p>
                  </div>
                  <div className="flex gap-1.5 text-xs">
                    {inc.status === 'open' && (
                      <button
                        onClick={() => setStatus(inc.id, 'mitigated')}
                        className="rounded border border-indigo-200 bg-indigo-50 px-2.5 py-1 font-medium text-indigo-700 hover:bg-indigo-100"
                      >
                        Mark mitigated
                      </button>
                    )}
                    {inc.status !== 'closed' ? (
                      <button
                        onClick={() => setStatus(inc.id, 'closed')}
                        className="rounded border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-600 hover:bg-slate-100"
                      >
                        Close
                      </button>
                    ) : (
                      <button
                        onClick={() => setStatus(inc.id, 'open')}
                        className="rounded border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-600 hover:bg-slate-100"
                      >
                        Reopen
                      </button>
                    )}
                  </div>
                </div>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-slate-500">No incidents match this filter yet.</p>
        )}
      </section>
    </div>
  )
}
