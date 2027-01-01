import { useEffect } from 'react'
import { AlertTriangle, BellOff, Radar, ShieldAlert, Siren, Volume2, VolumeX, X } from 'lucide-react'
import { alarmPlayer } from '../utils/alarmAudio'

export default function DdosAlarm({
  detection,
  testMode,
  muted,
  snoozed,
  onToggleMute,
  onSnooze,
  onStopTest,
  onOpenDdos,
  onOpenAlerts,
}) {
  const hasCriticalDdos = Boolean(detection?.ddos_findings?.some((f) => f.severity === 'critical'))
  const hasCriticalThreat = detection?.threat_level === 'critical'
  const isCritical = testMode || hasCriticalDdos || hasCriticalThreat

  const hasWarningDdos =
    !isCritical &&
    Boolean(
      detection?.ddos_findings?.length > 0 ||
        detection?.threat_level === 'suspicious'
    )

  // Manage synthesized siren playback
  useEffect(() => {
    const shouldPlay = isCritical && !muted && !snoozed
    if (shouldPlay) {
      alarmPlayer.unlock()
      alarmPlayer.start()
    } else {
      alarmPlayer.stop()
    }
    return () => {
      alarmPlayer.stop()
    }
  }, [isCritical, muted, snoozed])

  // Flash browser tab title while a critical DDoS alarm is active
  useEffect(() => {
    if (!isCritical || snoozed) {
      document.title = 'SentinelShield AI'
      return
    }
    let flip = false
    const label = testMode ? '⚠ TEST ALARM — SentinelShield AI' : '🚨 HEAVY DDoS ATTACK — SentinelShield AI'
    document.title = label
    const id = setInterval(() => {
      flip = !flip
      document.title = flip ? 'SentinelShield AI' : label
    }, 900)
    return () => {
      clearInterval(id)
      document.title = 'SentinelShield AI'
    }
  }, [isCritical, snoozed, testMode])

  if (isCritical && !snoozed) {
    const wm = detection?.window_metrics
    const scorePct = detection ? Math.round(detection.overall_score * 100) : 95
    const primaryReason = testMode
      ? 'Manual heavy DDoS alarm test active. Sound and visual alerts are working.'
      : detection?.ddos_findings?.[0]?.reason ??
        `AI threat index reached critical level (${scorePct}/100). Immediate investigation recommended.`

    return (
      <>
        {/* Pulsing screen-edge warning frame */}
        <div
          aria-hidden="true"
          className="animate-ddos-frame pointer-events-none fixed inset-0 z-50 border-[6px] border-rose-500/80"
        />

        <div
          role="alertdialog"
          aria-live="assertive"
          aria-label="Heavy DDoS attack warning alarm"
          className="animate-ddos-banner relative overflow-hidden border-b-2 border-rose-700 bg-rose-600 px-5 py-3.5 text-white shadow-lg shadow-rose-900/20"
        >
          <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4">
            <div className="flex items-start gap-3">
              <div className="mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-white/20 ring-4 ring-white/20">
                <Siren className="animate-pulse text-white" size={22} />
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-white px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-rose-700">
                    {testMode ? 'TEST ALARM' : 'CRITICAL ALARM'}
                  </span>
                  <h2 className="text-sm font-bold tracking-wide uppercase sm:text-base">
                    Heavy DDoS Attack Warning
                  </h2>
                </div>
                <p className="mt-0.5 text-xs text-rose-50 sm:text-sm">{primaryReason}</p>
                {wm && (
                  <p className="mt-1 font-mono text-[11px] text-rose-100">
                    RPS: {wm.requests_per_sec.toFixed(2)} · Unique IPs: {wm.unique_ips} · Error Rate:{' '}
                    {(wm.error_rate * 100).toFixed(1)}% · Risk Score: {scorePct}/100
                  </p>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs font-semibold">
              <button
                onClick={onOpenDdos}
                className="inline-flex items-center gap-1.5 rounded-lg bg-white px-3 py-1.5 text-rose-700 shadow-xs transition hover:bg-rose-50"
              >
                <Radar size={14} /> Inspect DDoS
              </button>
              <button
                onClick={onOpenAlerts}
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/40 bg-white/10 px-3 py-1.5 text-white transition hover:bg-white/20"
              >
                <ShieldAlert size={14} /> Alerts
              </button>
              <button
                onClick={() => {
                  alarmPlayer.unlock()
                  onToggleMute()
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/40 bg-white/10 px-3 py-1.5 text-white transition hover:bg-white/20"
                title={muted ? 'Unmute alarm siren' : 'Mute alarm siren'}
              >
                {muted ? <VolumeX size={14} /> : <Volume2 size={14} />}
                {muted ? 'Unmute' : 'Mute'}
              </button>
              {testMode ? (
                <button
                  onClick={onStopTest}
                  className="inline-flex items-center gap-1 rounded-lg bg-rose-900/70 px-3 py-1.5 text-white transition hover:bg-rose-900"
                >
                  <X size={14} /> Stop Test
                </button>
              ) : (
                <button
                  onClick={onSnooze}
                  className="inline-flex items-center gap-1 rounded-lg bg-rose-900/70 px-3 py-1.5 text-white transition hover:bg-rose-900"
                >
                  <BellOff size={14} /> Silence
                </button>
              )}
            </div>
          </div>
        </div>
      </>
    )
  }

  if (hasWarningDdos) {
    const msg =
      detection?.ddos_findings?.[0]?.reason ??
      `Elevated suspicious activity detected (score ${Math.round((detection?.overall_score ?? 0) * 100)}/100).`
    return (
      <div
        role="alert"
        className="border-b border-amber-200 bg-amber-50 px-5 py-2.5 text-amber-900"
      >
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 text-xs sm:text-sm">
          <div className="flex items-center gap-2">
            <AlertTriangle className="shrink-0 text-amber-600" size={16} />
            <span className="font-semibold">DDoS Warning:</span>
            <span>{msg}</span>
          </div>
          <button
            onClick={onOpenDdos}
            className="rounded-md border border-amber-300 bg-white px-2.5 py-1 text-xs font-semibold text-amber-800 hover:bg-amber-100"
          >
            View DDoS status →
          </button>
        </div>
      </div>
    )
  }

  return null
}
