/**
 * Chart colours. Chart.js draws on a canvas and does not read CSS variables, so this
 * mirrors the design tokens of src/styles/_tokens.scss: keep both in sync.
 */
export const PALETTE = {
  red: '#E50914',
  blue: '#B6D3FF',
  green: '#D2E1C1',
  ok: '#7ADF9B',
  warn: '#F5B841',
  text: '#FFFFFF',
  muted: '#A1A1AA',
  dim: '#52525B',
  surface: '#14151B',
} as const;

/** One colour per node, in configuration order. */
export const NODE_COLOURS = ['#B6D3FF', '#D2E1C1', '#C4B5FD', '#F5B841', '#5EEAD4', '#FDA4AF'];

export const SEVERITY_COLOURS: Record<string, string> = {
  info: '#71717A', low: '#B6D3FF', medium: '#F5B841', high: '#FF8A4C', critical: '#E50914',
};

/** Voting round statuses, in the order provisional, quorum reached, final, insufficient participation. */
export const ROUND_STATUS_COLOURS = ['#F5B841', '#B6D3FF', '#7ADF9B', '#52525B'];

export const DECISION_COLOURS = { confirm: '#E50914', reject: '#B6D3FF', abstain: '#52525B' };

export const AVAILABILITY_COLOURS = { online: PALETTE.ok, offline: PALETTE.red };

/** "#RRGGBB" with an opacity, as rgba(). */
export function withAlpha(hex: string, alpha: number): string {
  const n = parseInt(hex.slice(1), 16);
  return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${alpha})`;
}

/** A scriptable background: the colour fading downwards over the chart area (area charts). */
export function verticalFade(hex: string, top = 0.42, bottom = 0.02) {
  type Area = { top: number; bottom: number };
  return (context: { chart: { ctx: CanvasRenderingContext2D; chartArea?: Area | null } }): CanvasGradient | string => {
    const { ctx, chartArea } = context.chart;
    if (!chartArea) return withAlpha(hex, top);
    const gradient = ctx.createLinearGradient(0, chartArea.top, 0, chartArea.bottom);
    gradient.addColorStop(0, withAlpha(hex, top));
    gradient.addColorStop(1, withAlpha(hex, bottom));
    return gradient;
  };
}
