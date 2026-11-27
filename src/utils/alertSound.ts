let sharedAudioCtx: AudioContext | null = null;

function getAudioContext(): AudioContext | null {
  if (typeof window === 'undefined') return null;
  const AudioCtx =
    window.AudioContext ||
    (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!AudioCtx) return null;
  if (!sharedAudioCtx) {
    sharedAudioCtx = new AudioCtx();
  }
  if (sharedAudioCtx.state === 'suspended') {
    void sharedAudioCtx.resume().catch(() => {});
  }
  return sharedAudioCtx;
}

/**
 * Synthesizes a sharp, tactical red-alert two-pulse sonar beep via Web Audio API
 * when ONNX Ghost detects an infected model.
 */
export function playInfectedAlertSound(): void {
  const ctx = getAudioContext();
  if (!ctx) return;

  try {
    const now = ctx.currentTime;
    const pulses = [
      { start: 0, freq: 880, endFreq: 660, duration: 0.14 },
      { start: 0.18, freq: 940, endFreq: 520, duration: 0.22 },
    ];

    for (const p of pulses) {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sawtooth';
      osc.frequency.setValueAtTime(p.freq, now + p.start);
      osc.frequency.exponentialRampToValueAtTime(p.endFreq, now + p.start + p.duration);

      gain.gain.setValueAtTime(0.0001, now + p.start);
      gain.gain.exponentialRampToValueAtTime(0.09, now + p.start + 0.015);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + p.start + p.duration);

      osc.connect(gain);
      gain.connect(ctx.destination);

      osc.start(now + p.start);
      osc.stop(now + p.start + p.duration + 0.02);
    }
  } catch {
    // Ignore autoplay-policy restrictions silently
  }
}

/**
 * Synthesizes a clean emerald confirmation chime when a model verifies SAFE.
 */
export function playSafeChimeSound(): void {
  const ctx = getAudioContext();
  if (!ctx) return;

  try {
    const now = ctx.currentTime;
    const notes = [
      { start: 0, freq: 587.33, duration: 0.12 },
      { start: 0.11, freq: 880, duration: 0.18 },
    ];

    for (const n of notes) {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(n.freq, now + n.start);

      gain.gain.setValueAtTime(0.0001, now + n.start);
      gain.gain.exponentialRampToValueAtTime(0.06, now + n.start + 0.015);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + n.start + n.duration);

      osc.connect(gain);
      gain.connect(ctx.destination);

      osc.start(now + n.start);
      osc.stop(now + n.start + n.duration + 0.02);
    }
  } catch {
    // Ignore autoplay-policy restrictions silently
  }
}
