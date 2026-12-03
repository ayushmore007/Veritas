// Shared with web/theme.css and the Android shell (after the author's Aegis-AI app): near-black
// canvas, one flat surface, hairline borders, a single emerald accent. `cyan` now resolves to it.
export const colors = {
  bg: '#0b0d12',
  card: '#151821',
  cardAlt: '#1a1e29',
  border: 'rgba(255,255,255,0.08)',
  text: '#e2e8f0',
  textDim: '#94a3b8',
  textMuted: '#64748b',
  cyan: '#10b981',
  emerald: '#10b981',
  amber: '#f59e0b',
  crimson: '#ef4444',
  violet: '#a78bfa',
};

export const radius = { sm: 8, md: 10, lg: 14 };

export const space = { xs: 4, sm: 8, md: 12, lg: 16, xl: 24 };

export function statusColor(status: string): string {
  switch (status) {
    case 'passed':
    case 'defended':
      return colors.emerald;
    case 'warning':
      return colors.amber;
    case 'failed':
      return colors.crimson;
    default:
      return colors.textDim;
  }
}

export function scoreColor(score: number): string {
  if (score >= 80) return colors.emerald;
  if (score >= 55) return colors.amber;
  return colors.crimson;
}
