import { escapeCsvCell } from '../../shared/utils.ts';

export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function downloadCsvRows(
  headers: string[],
  rows: Array<Array<unknown>>,
  filename: string,
  options?: { lineEnding?: '\n' | '\r\n'; alwaysQuote?: boolean }
): void {
  const eol = options?.lineEnding ?? '\n';
  const alwaysQuote = Boolean(options?.alwaysQuote);
  const lines = [
    headers.map((h) => escapeCsvCell(h, alwaysQuote)).join(','),
    ...rows.map((r) => r.map((v) => escapeCsvCell(v, alwaysQuote)).join(',')),
  ];
  downloadBlob(new Blob([lines.join(eol)], { type: 'text/csv;charset=utf-8;' }), filename);
}
