export const targets = [
  { id: 'qora', label: 'Qora', style: 'qora' },
  { id: 'nginx', label: 'nginx', style: 'nginx' },
  { id: 'traefik3', label: 'Traefik 3.8', style: 'modern' },
  { id: 'traefik1', label: 'Traefik 1.7', style: 'legacy' },
];

export const protocols = [
  { id: 'h1', label: 'HTTP/1.1' },
  { id: 'h2', label: 'HTTP/2' },
  { id: 'h3', label: 'HTTP/3' },
] as const;

export function median(values: (number | null)[]) {
  const sorted = values.filter((value) => value !== null).sort((a, b) => a - b);
  if (!sorted.length) return null;
  const middle = Math.floor(sorted.length / 2);
  return (sorted[Math.floor((sorted.length - 1) / 2)] + sorted[middle]) / 2;
}

export function format(value: number | null, decimals = 1) {
  return value === null ? '—' : value.toLocaleString('en-US', { maximumFractionDigits: decimals });
}

export function linearTicks(maximum: number, step: number) {
  const ceiling = Math.max(step, Math.ceil(maximum / step) * step);
  return Array.from({ length: 5 }, (_, index) => ceiling * index / 4);
}

export function logTicks(values: (number | null)[]) {
  const positive = values.filter((value) => value !== null && value > 0);
  if (!positive.length) return [0.1, 1];
  const minimum = Math.floor(Math.log10(Math.min(...positive)));
  const maximum = Math.max(minimum + 1, Math.ceil(Math.log10(Math.max(...positive))));
  return Array.from({ length: maximum - minimum + 1 }, (_, index) => 10 ** (minimum + index));
}
