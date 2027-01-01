import { useEffect, useState } from 'react'
import { Save, SlidersHorizontal } from 'lucide-react'
import { api } from '../services/api'

export default function Settings({ token, onSignOut }) {
  const [form, setForm] = useState(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let cancelled = false
    api('/settings', { token })
      .then((data) => {
        if (!cancelled) setForm(data)
      })
      .catch((e) => {
        if (cancelled) return
        if (e.status === 401) return onSignOut()
        setError(e.message)
      })
    return () => {
      cancelled = true
    }
  }, [token, onSignOut])

  function updateField(key, value) {
    setForm((prev) => ({ ...prev, [key]: value }))
  }

  async function save(e) {
    e.preventDefault()
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const payload = {
        detection_enabled: Boolean(form.detection_enabled),
        auto_mitigate: Boolean(form.auto_mitigate),
        dos_single_ip_threshold: Number(form.dos_single_ip_threshold),
        ddos_rps_threshold: Number(form.ddos_rps_threshold),
        ddos_min_unique_ips: Number(form.ddos_min_unique_ips),
        error_rate_threshold: Number(form.error_rate_threshold),
        anomaly_score_threshold: Number(form.anomaly_score_threshold),
      }
      const updated = await api('/settings', { method: 'PUT', token, body: payload })
      setForm(updated)
      setNotice('Detection settings saved and applied.')
    } catch (err) {
      if (err.status === 401) return onSignOut()
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  if (!form) {
    return error ? (
      <p role="alert" className="text-sm text-rose-600">{error}</p>
    ) : (
      <p className="text-sm text-slate-500">Loading settings...</p>
    )
  }

  const input = 'mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm tabular-nums text-slate-900 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/20'
  return (
    <form onSubmit={save} className="max-w-2xl space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs">
      <div className="flex items-center gap-2">
        <SlidersHorizontal className="text-indigo-600" size={20} />
        <h2 className="text-lg font-semibold text-slate-900">Detection &amp; mitigation thresholds</h2>
      </div>

      {error && <p role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700">{error}</p>}
      {notice && <p className="rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-2 text-sm text-indigo-800">{notice}</p>}

      <div className="space-y-3 border-b border-slate-200 pb-5">
        <label className="flex items-center justify-between gap-4 rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-sm">
          <div>
            <p className="font-semibold text-slate-900">Detection engine enabled</p>
            <p className="text-xs text-slate-500">Evaluate rules &amp; AI anomaly scoring automatically every 30s.</p>
          </div>
          <input
            type="checkbox"
            checked={form.detection_enabled}
            onChange={(e) => updateField('detection_enabled', e.target.checked)}
            className="h-4 w-4 accent-indigo-600"
          />
        </label>

        <label className="flex items-center justify-between gap-4 rounded-lg border border-amber-200 bg-amber-50/70 p-3.5 text-sm">
          <div>
            <p className="font-semibold text-amber-900">Auto-mitigate DoS sources</p>
            <p className="text-xs text-amber-800/80">
              Automatically adds offending non-loopback single-IP DoS sources to the blocked IP list. Loopback addresses are never auto-blocked.
            </p>
          </div>
          <input
            type="checkbox"
            checked={form.auto_mitigate}
            onChange={(e) => updateField('auto_mitigate', e.target.checked)}
            className="h-4 w-4 accent-amber-600"
          />
        </label>
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        <label className="block text-sm">
          <span className="font-medium text-slate-700">DoS single-IP threshold (req / 60s)</span>
          <input
            type="number"
            min={5}
            max={10000}
            value={form.dos_single_ip_threshold}
            onChange={(e) => updateField('dos_single_ip_threshold', e.target.value)}
            className={input}
          />
        </label>
        <label className="block text-sm">
          <span className="font-medium text-slate-700">DDoS RPS threshold (req / s)</span>
          <input
            type="number"
            step="0.1"
            min={0.2}
            max={10000}
            value={form.ddos_rps_threshold}
            onChange={(e) => updateField('ddos_rps_threshold', e.target.value)}
            className={input}
          />
        </label>
        <label className="block text-sm">
          <span className="font-medium text-slate-700">DDoS minimum unique IPs</span>
          <input
            type="number"
            min={2}
            max={10000}
            value={form.ddos_min_unique_ips}
            onChange={(e) => updateField('ddos_min_unique_ips', e.target.value)}
            className={input}
          />
        </label>
        <label className="block text-sm">
          <span className="font-medium text-slate-700">Error rate threshold (0.05 – 1.00)</span>
          <input
            type="number"
            step="0.05"
            min={0.05}
            max={1}
            value={form.error_rate_threshold}
            onChange={(e) => updateField('error_rate_threshold', e.target.value)}
            className={input}
          />
        </label>
        <label className="block text-sm sm:col-span-2">
          <span className="font-medium text-slate-700">AI anomaly score alert threshold (0.20 – 0.99)</span>
          <input
            type="number"
            step="0.05"
            min={0.2}
            max={0.99}
            value={form.anomaly_score_threshold}
            onChange={(e) => updateField('anomaly_score_threshold', e.target.value)}
            className={input}
          />
        </label>
      </div>

      <div className="flex items-center justify-between border-t border-slate-200 pt-4">
        <span className="text-xs text-slate-500">
          Last updated: {new Date(form.updated_at).toLocaleString()}
        </span>
        <button
          disabled={busy}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
        >
          <Save size={15} /> {busy ? 'Saving...' : 'Save settings'}
        </button>
      </div>
    </form>
  )
}
