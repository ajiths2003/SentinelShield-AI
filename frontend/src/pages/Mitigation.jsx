import { useCallback, useEffect, useState } from 'react'
import { ShieldBan, Trash2 } from 'lucide-react'
import { api } from '../services/api'

export default function Mitigation({ token, onSignOut }) {
  const [blocks, setBlocks] = useState([])
  const [logs, setLogs] = useState([])
  const [gatewayStatus, setGatewayStatus] = useState('unavailable')
  const [ip, setIp] = useState('')
  const [reason, setReason] = useState('')
  const [expiresAt, setExpiresAt] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      const [blockData, logData, healthData] = await Promise.all([
        api('/mitigation/blocked-ips', { token }),
        api('/audit-logs?limit=20', { token }),
        api('/system/health', { token }),
      ])
      setBlocks(blockData)
      setLogs(logData)
      setGatewayStatus(healthData.gateway_enforcement_status)
      setError('')
    } catch (e) {
      if (e.status === 401) return onSignOut()
      setError(e.message)
    }
  }, [token, onSignOut])

  useEffect(() => {
    load()
  }, [load])

  async function addBlock(e) {
    e.preventDefault()
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const created = await api('/mitigation/blocked-ips', {
        method: 'POST',
        token,
        body: {
          ip_address: ip.trim(),
          reason: reason.trim(),
          ...(expiresAt && { expires_at: new Date(expiresAt).toISOString() }),
        },
      })
      setIp('')
      setReason('')
      setExpiresAt('')
      setNotice(
        created.gateway_enforced
          ? `Gateway is enforcing ${created.ip_address}.`
          : `Saved ${created.ip_address}; it is not blocked until the Nginx gateway is active.`
      )
      await load()
    } catch (err) {
      if (err.status === 401) return onSignOut()
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function removeBlock(id) {
    setError('')
    try {
      await api(`/mitigation/blocked-ips/${id}`, { method: 'DELETE', token })
      await load()
    } catch (err) {
      if (err.status === 401) return onSignOut()
      setError(err.message)
    }
  }

  const input = 'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder-slate-400 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/20'
  return (
    <div className="space-y-6">
      {error && <p role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700">{error}</p>}
      {notice && <p role="status" className="rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-2 text-sm text-indigo-800">{notice}</p>}

      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <ShieldBan className="text-indigo-600" size={18} />
            <h2 className="font-semibold text-slate-900">Block an IP or CIDR subnet</h2>
          </div>
          <span className={`rounded border px-2 py-1 text-xs font-semibold ${gatewayStatus === 'active' ? 'border-emerald-200 bg-emerald-50 text-emerald-700' : 'border-amber-200 bg-amber-50 text-amber-800'}`}>
            Gateway {gatewayStatus === 'active' ? 'enforcing' : 'not active'}
          </span>
        </div>
        <form onSubmit={addBlock} className="grid gap-3 sm:grid-cols-2 xl:grid-cols-[1fr_1.5fr_1fr_auto]">
          <input
            value={ip}
            onChange={(e) => setIp(e.target.value)}
            placeholder="203.0.113.42 or 198.51.100.0/24"
            required
            className={input}
          />
          <input
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Reason (e.g. SYN flood / excessive 429s)"
            required
            className={input}
          />
          <label className="text-xs text-slate-500">
            <span className="mb-1 block">Optional expiry</span>
            <input
              type="datetime-local"
              value={expiresAt}
              min={new Date(Date.now() + 60_000).toISOString().slice(0, 16)}
              onChange={(e) => setExpiresAt(e.target.value)}
              className={input}
            />
          </label>
          <button
            disabled={busy}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
          >
            {busy ? 'Saving' : 'Block IP'}
          </button>
        </form>
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
          <h2 className="mb-3 font-semibold text-slate-900">Blocked IPs ({blocks.length})</h2>
          {blocks.length > 0 ? (
            <ul className="divide-y divide-slate-100 text-sm">
              {blocks.map((item) => (
                <li key={item.id} className="flex items-start justify-between gap-3 py-2.5">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <p className="font-mono text-xs font-medium text-slate-900">{item.ip_address}</p>
                      <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${item.enforcement_status === 'enforced' ? 'border-emerald-200 bg-emerald-50 text-emerald-700' : item.enforcement_status === 'expired' ? 'border-slate-200 bg-slate-100 text-slate-500' : 'border-amber-200 bg-amber-50 text-amber-800'}`}>
                        {item.enforcement_status === 'pending_gateway' ? 'Pending gateway' : item.enforcement_status}
                      </span>
                    </div>
                    <p className="truncate text-xs text-slate-500">{item.reason}</p>
                    {item.expires_at && <p className="text-[11px] text-slate-400">Expires {new Date(item.expires_at).toLocaleString()}</p>}
                  </div>
                  <button
                    onClick={() => removeBlock(item.id)}
                    aria-label={`Unblock ${item.ip_address}`}
                    className="rounded border border-slate-200 p-1.5 text-slate-500 hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700"
                  >
                    <Trash2 size={14} />
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-slate-500">No IPs are blocked yet.</p>
          )}
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
          <h2 className="mb-3 font-semibold text-slate-900">Recent audit log</h2>
          {logs.length > 0 ? (
            <ul className="divide-y divide-slate-100 text-xs">
              {logs.map((entry) => (
                <li key={entry.id} className="py-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-indigo-600">{entry.action}</span>
                    <span className="text-slate-400">{new Date(entry.created_at).toLocaleTimeString()}</span>
                  </div>
                  <p className="mt-0.5 text-slate-600">
                    {entry.actor} → <span className="font-mono text-slate-800">{entry.target}</span>
                    {entry.details ? ` (${entry.details})` : ''}
                  </p>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-slate-500">No audit events recorded yet.</p>
          )}
        </section>
      </div>
    </div>
  )
}
