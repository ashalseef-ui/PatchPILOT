/**
 * Pure cross-tier helpers shared across `shared/`, `server/`, and `src/`.
 * Keeps validation, CSV escaping, and error extraction single-sourced.
 */

export type Ipv4Octets = [number, number, number, number];

export function parseIpv4Octets(raw: string): Ipv4Octets | null {
  const parts = raw.trim().split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    octets.push(n);
  }
  return octets as Ipv4Octets;
}

export function isValidIpv4(raw: string): boolean {
  return parseIpv4Octets(raw) !== null;
}

export function ipv4ToUint32(raw: string): number {
  const octets = parseIpv4Octets(raw);
  if (!octets) return 0;
  return (((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0);
}

/**
 * Escapes a CSV cell and neutralizes spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`).
 */
export function escapeCsvCell(value: unknown, alwaysQuote = false): string {
  const str = String(value ?? '');
  const neutralized = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (alwaysQuote || /[",\n\r]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

export function getErrorMessage(err: unknown, fallback = 'Unexpected error.'): string {
  if (err instanceof Error && err.message.trim()) return err.message;
  if (typeof err === 'string' && err.trim()) return err;
  return fallback;
}
