import { useId, useMemo, useState } from 'react'

const modeConfig = {
  combined: { label: 'Requests & Errors', key: 'requests', color: '#4f46e5', showErrors: true },
  requests: { label: 'Requests', key: 'requests', color: '#4f46e5', showErrors: false },
  errors: { label: 'Errors', key: 'errors', color: '#e11d48', showErrors: false },
  unique_ips: { label: 'Unique IPs', key: 'unique_ips', color: '#0284c7', showErrors: false },
}

export default function TrafficChart({ series = [], height = 220, mode = 'combined' }) {
  const gradId = useId()
  const [hovered, setHovered] = useState(null)
  const cfg = modeConfig[mode] ?? modeConfig.combined

  const chart = useMemo(() => {
    const width = 760
    const padL = 38
    const padR = 12
    const padT = 14
    const padB = 26
    const plotW = width - padL - padR
    const plotH = height - padT - padB

    const values = series.map((p) => Number(p[cfg.key] ?? 0))
    const maxVal = Math.max(4, ...values, ...(cfg.showErrors ? series.map((p) => p.errors) : []))
    const step = series.length > 1 ? plotW / (series.length - 1) : plotW

    const pts = series.map((p, i) => {
      const val = Number(p[cfg.key] ?? 0)
      const x = padL + i * step
      const y = padT + plotH - (val / maxVal) * plotH
      const errY = padT + plotH - (p.errors / maxVal) * plotH
      return { ...p, val, x, y, errY, i }
    })

    const linePath = pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ')
    const areaPath = pts.length
      ? `${linePath} L${pts[pts.length - 1].x.toFixed(1)},${(padT + plotH).toFixed(1)} L${pts[0].x.toFixed(1)},${(padT + plotH).toFixed(1)} Z`
      : ''
    const errPath = cfg.showErrors
      ? pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x.toFixed(1)},${p.errY.toFixed(1)}`).join(' ')
      : ''

    const yTicks = [0, 0.5, 1].map((t) => ({
      val: Math.round(maxVal * t),
      y: padT + plotH - t * plotH,
    }))

    return { width, padL, padR, padT, padB, plotW, plotH, pts, linePath, areaPath, errPath, yTicks }
  }, [series, height, cfg.key, cfg.showErrors])

  const active = hovered !== null ? chart.pts[hovered] : null

  return (
    <div className="relative w-full">
      <svg
        viewBox={`0 0 ${chart.width} ${height}`}
        className="w-full overflow-visible"
        role="img"
        aria-label={`Live ${cfg.label} chart`}
        onMouseLeave={() => setHovered(null)}
      >
        <defs>
          <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={cfg.color} stopOpacity="0.22" />
            <stop offset="100%" stopColor={cfg.color} stopOpacity="0.01" />
          </linearGradient>
        </defs>

        {chart.yTicks.map((tick) => (
          <g key={`${tick.val}-${tick.y}`}>
            <line
              x1={chart.padL}
              x2={chart.width - chart.padR}
              y1={tick.y}
              y2={tick.y}
              stroke="#e2e8f0"
              strokeWidth="1"
              strokeDasharray={tick.val === 0 ? undefined : '3 3'}
            />
            <text
              x={chart.padL - 8}
              y={tick.y + 4}
              textAnchor="end"
              fontSize="11"
              fill="#64748b"
            >
              {tick.val}
            </text>
          </g>
        ))}

        {chart.areaPath && <path d={chart.areaPath} fill={`url(#${gradId})`} />}
        {chart.linePath && (
          <path d={chart.linePath} fill="none" stroke={cfg.color} strokeWidth="2.2" strokeLinejoin="round" strokeLinecap="round" />
        )}
        {chart.errPath && (
          <path d={chart.errPath} fill="none" stroke="#e11d48" strokeWidth="1.6" strokeDasharray="4 3" strokeLinecap="round" />
        )}

        {active && (
          <g>
            <line
              x1={active.x}
              x2={active.x}
              y1={chart.padT}
              y2={chart.padT + chart.plotH}
              stroke="#94a3b8"
              strokeWidth="1"
              strokeDasharray="2 2"
            />
            <circle cx={active.x} cy={active.y} r="4.5" fill={cfg.color} stroke="#ffffff" strokeWidth="2" />
            {cfg.showErrors && active.errors > 0 && (
              <circle cx={active.x} cy={active.errY} r="3.5" fill="#e11d48" stroke="#ffffff" strokeWidth="1.5" />
            )}
          </g>
        )}

        {chart.pts.map((p) => (
          <rect
            key={p.i}
            x={p.x - chart.plotW / Math.max(2, chart.pts.length * 2)}
            y={chart.padT}
            width={Math.max(4, chart.plotW / Math.max(1, chart.pts.length))}
            height={chart.plotH}
            fill="transparent"
            onMouseEnter={() => setHovered(p.i)}
          />
        ))}

        <text x={chart.padL} y={height - 6} fontSize="11" fill="#64748b">
          -{series.length}s
        </text>
        <text x={chart.width - chart.padR} y={height - 6} textAnchor="end" fontSize="11" fill="#64748b">
          now
        </text>
      </svg>

      {active && (
        <div className="pointer-events-none absolute right-3 top-2 rounded-lg border border-slate-200 bg-white/95 px-3 py-2 text-xs text-slate-700 shadow-lg backdrop-blur">
          <div className="mb-1 font-mono text-[10px] text-slate-500">
            {new Date(active.timestamp).toLocaleTimeString()}
          </div>
          <div className="flex items-center justify-between gap-4">
            <span className="text-slate-500">Requests</span>
            <span className="font-mono font-semibold text-indigo-600">{active.requests}</span>
          </div>
          <div className="flex items-center justify-between gap-4">
            <span className="text-slate-500">Errors</span>
            <span className="font-mono font-semibold text-rose-600">{active.errors}</span>
          </div>
          <div className="flex items-center justify-between gap-4">
            <span className="text-slate-500">Unique IPs</span>
            <span className="font-mono font-semibold text-sky-600">{active.unique_ips}</span>
          </div>
        </div>
      )}
    </div>
  )
}
