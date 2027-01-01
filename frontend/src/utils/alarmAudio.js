// Synthesized dual-tone SOC warning alarm using the browser Web Audio API (zero external audio files).
class AlarmPlayer {
  constructor() {
    this.ctx = null
    this.intervalId = null
    this.running = false
    this.toggle = false
  }

  _ensureContext() {
    if (!this.ctx && typeof window !== 'undefined') {
      const AudioCtx = window.AudioContext || window.webkitAudioContext
      if (AudioCtx) {
        this.ctx = new AudioCtx()
      }
    }
    return this.ctx
  }

  _beepOnce() {
    try {
      const ctx = this._ensureContext()
      if (!ctx) return
      if (ctx.state === 'suspended') {
        ctx.resume().catch(() => {})
      }
      if (ctx.state !== 'running') return

      const now = ctx.currentTime
      const osc = ctx.createOscillator()
      const gain = ctx.createGain()

      // Alternating dual-tone siren (880 Hz / 620 Hz)
      osc.type = 'sawtooth'
      osc.frequency.setValueAtTime(this.toggle ? 880 : 620, now)
      this.toggle = !this.toggle

      gain.gain.setValueAtTime(0.001, now)
      gain.gain.linearRampToValueAtTime(0.09, now + 0.04)
      gain.gain.linearRampToValueAtTime(0.09, now + 0.24)
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.36)

      osc.connect(gain)
      gain.connect(ctx.destination)
      osc.start(now)
      osc.stop(now + 0.38)
    } catch {
      // Ignore audio errors if browser restricts autoplay
    }
  }

  unlock() {
    try {
      const ctx = this._ensureContext()
      if (ctx && ctx.state === 'suspended') {
        ctx.resume().catch(() => {})
      }
    } catch {
      // Ignore
    }
  }

  start() {
    if (this.running) return
    this.running = true
    this._beepOnce()
    this.intervalId = setInterval(() => {
      if (this.running) this._beepOnce()
    }, 650)
  }

  stop() {
    this.running = false
    if (this.intervalId !== null) {
      clearInterval(this.intervalId)
      this.intervalId = null
    }
  }
}

export const alarmPlayer = new AlarmPlayer()
