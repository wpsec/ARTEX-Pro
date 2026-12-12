const TOKENS_PER_MILLION = 1_000_000;

export function tokensFromMillions(value: number): number | null {
  if (!Number.isFinite(value) || value < 0) return null;
  if (value === 0) return 0;

  const tokens = Math.ceil(value * TOKENS_PER_MILLION);
  return Number.isSafeInteger(tokens) && tokens > 0 ? tokens : null;
}
