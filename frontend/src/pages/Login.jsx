import { useEffect, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  BrainCircuit,
  Eye,
  EyeOff,
  Loader2,
  Lock,
  ShieldCheck,
  User,
} from 'lucide-react'
import { api } from '../services/api'

const REMEMBER_KEY = 'sentinelshield_last_user'

const capabilities = [
  {
    icon: Activity,
    title: 'Real-Time Telemetry & Entropy',
    desc: 'Rolling 60-second traffic window with per-IP tracking and Shannon path entropy.',
  },
  {
    icon: BrainCircuit,
    title: 'Hybrid Rule + AI Anomaly Engine',
    desc: 'Combines DoS/DDoS signatures with explainable multi-feature anomaly scoring.',
  },
  {
    icon: ShieldCheck,
    title: 'Audited Response & Mitigation',
    desc: 'IP/CIDR blocking, cooldown-deduplicated alerts, and full incident lifecycle.',
  },
]

export default function Login({ onLogin }) {
  const [username, setUsername] = useState(() => {
    try {
      return localStorage.getItem(REMEMBER_KEY) ?? ''
    } catch {
      return ''
    }
  })
  const [password, setPassword] = useState('')
  const [rememberUser, setRememberUser] = useState(() => {
    try {
      return Boolean(localStorage.getItem(REMEMBER_KEY))
    } catch {
      return false
    }
  })
  const [showPassword, setShowPassword] = useState(false)
  const [capsLock, setCapsLock] = useState(false)
  const [error, setError] = useState('')
  const [errorKey, setErrorKey] = useState(0)
  const [busy, setBusy] = useState(false)
  const [lockoutSeconds, setLockoutSeconds] = useState(0)
  const [apiStatus, setApiStatus] = useState('checking')

  useEffect(() => {
    let cancelled = false
    async function checkHealth() {
      try {
        await api('/health')
        if (!cancelled) setApiStatus('online')
      } catch {
        if (!cancelled) setApiStatus('offline')
      }
    }
    checkHealth()
    const id = setInterval(checkHealth, 8000)
    return () => {
      cancelled = true
      clearInterval(id)
    }
  }, [])

  useEffect(() => {
    if (lockoutSeconds <= 0) return
    const id = setTimeout(() => setLockoutSeconds((s) => Math.max(0, s - 1)), 1000)
    return () => clearTimeout(id)
  }, [lockoutSeconds])

  function handleKeyEvent(e) {
    if (typeof e.getModifierState === 'function') {
      setCapsLock(e.getModifierState('CapsLock'))
    }
  }

  async function submit(e) {
    e.preventDefault()
    if (lockoutSeconds > 0 || busy) return
    setBusy(true)
    setError('')
    try {
      const cleanUser = username.trim()
      const res = await api('/auth/login', {
        body: { username: cleanUser, password },
      })
      try {
        if (rememberUser) {
          localStorage.setItem(REMEMBER_KEY, cleanUser)
        } else {
          localStorage.removeItem(REMEMBER_KEY)
        }
      } catch {
        // Ignore storage errors
      }
      onLogin(res.access_token)
    } catch (err) {
      setError(err.message)
      setErrorKey((k) => k + 1)
      if (err.status === 429) {
        setLockoutSeconds(60)
      }
      setBusy(false)
    }
  }

  const statusPill =
    apiStatus === 'online'
      ? { dot: 'bg-emerald-500', text: 'text-emerald-700', border: 'border-emerald-200 bg-emerald-50', label: 'API Gateway Online' }
      : apiStatus === 'offline'
        ? { dot: 'bg-rose-500', text: 'text-rose-700', border: 'border-rose-200 bg-rose-50', label: 'Backend Unreachable' }
        : { dot: 'bg-amber-500', text: 'text-amber-800', border: 'border-amber-200 bg-amber-50', label: 'Checking Backend...' }

  return (
    <main className="relative min-h-screen overflow-hidden bg-[#f4f6fa]">
      <div className="soc-grid-bg pointer-events-none absolute inset-0" />
      <div className="pointer-events-none absolute -left-24 -top-24 h-96 w-96 rounded-full bg-indigo-200/45 blur-3xl" />
      <div className="pointer-events-none absolute -bottom-28 -right-20 h-96 w-96 rounded-full bg-sky-200/50 blur-3xl" />

      <div className="relative mx-auto grid min-h-screen max-w-6xl items-center gap-12 px-6 py-10 lg:grid-cols-[1.15fr_0.85fr]">
        <section className="space-y-8">
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative flex h-12 w-12 items-center justify-center rounded-xl bg-indigo-600 shadow-md shadow-indigo-600/25">
              <span className="animate-soc-ring absolute inset-0 rounded-xl border border-indigo-400" />
              <ShieldCheck className="text-white" size={26} />
            </div>
            <div>
              <p className="text-lg font-bold tracking-tight text-slate-900">SentinelShield AI</p>
              <p className="text-xs text-slate-500">Enterprise DoS &amp; DDoS Protection</p>
            </div>
            <span className={`ml-auto inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium ${statusPill.border} ${statusPill.text}`}>
              <span className={`h-2 w-2 rounded-full ${statusPill.dot} ${apiStatus === 'online' ? 'animate-pulse' : ''}`} />
              {statusPill.label}
            </span>
          </div>

          <div className="space-y-4">
            <h1 className="text-3xl font-bold leading-tight tracking-tight text-slate-900 sm:text-4xl lg:text-5xl">
              Clear visibility to stop traffic floods{' '}
              <span className="bg-gradient-to-r from-indigo-600 to-sky-600 bg-clip-text text-transparent">
                before impact.
              </span>
            </h1>
            <p className="max-w-xl text-sm leading-relaxed text-slate-600 sm:text-base">
              Modern security console combining live HTTP telemetry, rule-based DoS/DDoS detection,
              explainable AI anomaly scoring, and audited IP mitigation.
            </p>
          </div>

          <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-1 xl:grid-cols-3">
            {capabilities.map(({ icon: Icon, title, desc }) => (
              <div
                key={title}
                className="group rounded-xl border border-slate-200/90 bg-white/90 p-4 shadow-sm transition-all duration-200 hover:-translate-y-0.5 hover:border-indigo-200 hover:shadow-md"
              >
                <div className="mb-2.5 inline-flex rounded-lg bg-indigo-50 p-2 text-indigo-600 transition-colors group-hover:bg-indigo-600 group-hover:text-white">
                  <Icon size={16} />
                </div>
                <h2 className="text-sm font-semibold text-slate-900">{title}</h2>
                <p className="mt-1 text-xs leading-relaxed text-slate-500">{desc}</p>
              </div>
            ))}
          </div>

          <div className="hidden items-center gap-4 rounded-xl border border-slate-200 bg-white/80 px-4 py-3 text-xs text-slate-600 shadow-xs lg:flex">
            <span className="font-mono font-semibold text-indigo-600">SECURITY</span>
            <span className="h-3 w-px bg-slate-200" />
            <span>HS256 JWT + jti revocation</span>
            <span className="h-3 w-px bg-slate-200" />
            <span>scrypt password hashing</span>
            <span className="h-3 w-px bg-slate-200" />
            <span>5-fail / 60s rate limit</span>
          </div>
        </section>

        <section className="animate-soc-fade mx-auto w-full max-w-md">
          <form
            onSubmit={submit}
            className="space-y-5 rounded-2xl border border-slate-200 bg-white p-8 shadow-xl shadow-slate-900/5"
          >
            <div className="space-y-1.5">
              <div className="inline-flex items-center gap-1.5 rounded-full bg-indigo-50 px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-indigo-700">
                Admin Access
              </div>
              <h2 className="text-2xl font-bold tracking-tight text-slate-900">Welcome back</h2>
              <p className="text-sm text-slate-500">Sign in to manage traffic defense and alerts.</p>
            </div>

            <div className="space-y-4">
              <label className="block text-sm">
                <span className="font-medium text-slate-700">Username</span>
                <div className="relative mt-1.5">
                  <User className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" size={16} />
                  <input
                    name="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    autoComplete="username"
                    placeholder="admin"
                    required
                    disabled={busy || lockoutSeconds > 0}
                    className="w-full rounded-lg border border-slate-300 bg-white py-2.5 pl-10 pr-3 text-sm text-slate-900 placeholder-slate-400 transition focus:border-indigo-500 focus:outline-none focus:ring-3 focus:ring-indigo-500/15 disabled:bg-slate-50 disabled:opacity-60"
                  />
                </div>
              </label>

              <label className="block text-sm">
                <div className="flex items-center justify-between">
                  <span className="font-medium text-slate-700">Password</span>
                  {capsLock && (
                    <span className="text-[11px] font-semibold text-amber-700">Caps Lock is on</span>
                  )}
                </div>
                <div className="relative mt-1.5">
                  <Lock className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" size={16} />
                  <input
                    name="password"
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    onKeyUp={handleKeyEvent}
                    onKeyDown={handleKeyEvent}
                    autoComplete="current-password"
                    placeholder="Enter your password"
                    required
                    disabled={busy || lockoutSeconds > 0}
                    className="w-full rounded-lg border border-slate-300 bg-white py-2.5 pl-10 pr-10 text-sm text-slate-900 placeholder-slate-400 transition focus:border-indigo-500 focus:outline-none focus:ring-3 focus:ring-indigo-500/15 disabled:bg-slate-50 disabled:opacity-60"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-1 text-slate-400 transition hover:bg-slate-100 hover:text-slate-700"
                  >
                    {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
              </label>
            </div>

            <div className="flex items-center justify-between text-xs text-slate-500">
              <label className="inline-flex cursor-pointer items-center gap-2 select-none">
                <input
                  type="checkbox"
                  checked={rememberUser}
                  onChange={(e) => setRememberUser(e.target.checked)}
                  className="h-3.5 w-3.5 rounded accent-indigo-600"
                />
                Remember username
              </label>
              <span className="font-mono text-[11px] text-slate-400">Memory-only session</span>
            </div>

            {error && (
              <div
                key={errorKey}
                role="alert"
                className="animate-soc-shake flex items-start gap-2.5 rounded-lg border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-700"
              >
                <AlertTriangle className="mt-0.5 shrink-0" size={16} />
                <span>
                  {error}
                  {lockoutSeconds > 0 ? ` Retry available in ${lockoutSeconds}s.` : ''}
                </span>
              </div>
            )}

            <button
              disabled={busy || lockoutSeconds > 0}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-indigo-600 py-2.5 text-sm font-semibold text-white shadow-sm shadow-indigo-600/25 transition hover:bg-indigo-700 focus:outline-none focus:ring-3 focus:ring-indigo-500/30 disabled:cursor-not-allowed disabled:opacity-55"
            >
              {busy ? (
                <>
                  <Loader2 className="animate-spin" size={16} />
                  Signing in...
                </>
              ) : lockoutSeconds > 0 ? (
                `Locked (${lockoutSeconds}s)`
              ) : (
                'Sign in to Console'
              )}
            </button>

            <p className="text-center text-[11px] text-slate-400">
              Protected by per-IP rate limiting and audit logging. Tokens clear on page refresh.
            </p>
          </form>
        </section>
      </div>
    </main>
  )
}
