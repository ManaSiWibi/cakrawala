const regionNames = new Intl.DisplayNames(undefined, { type: 'region' });

// DisplayNames throws on malformed codes and echoes unknown ones; fall back to the bare code either way.
export function countryLabel(code: string | undefined): string {
  if (!code) return '—';
  try {
    const name = regionNames.of(code.trim().toUpperCase());
    return name && name !== code.trim().toUpperCase() ? `${name} (${code})` : code;
  } catch {
    return code;
  }
}

export const numberFormat = new Intl.NumberFormat();

const percentFormat = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 1 });

export const percent = (part: number, whole: number) => (whole > 0 ? percentFormat.format(Math.min(part / whole, 1)) : '—');
