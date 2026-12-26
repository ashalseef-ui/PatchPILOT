export interface CollectionDiffRecord {
  id: string;
  sortOrder: number;
  item: unknown;
}

export function toBoolInt(val: boolean | null | undefined): number | null {
  if (val === undefined || val === null) return null;
  return val ? 1 : 0;
}

export function fromBoolInt(val: number | null | undefined): boolean | undefined {
  if (val === null || val === undefined) return undefined;
  return Boolean(val);
}

export function fromNullableBoolInt(val: number | null | undefined): boolean | null | undefined {
  if (val === null || val === undefined) return null;
  return Boolean(val);
}

export function groupByKey<T>(rows: T[], keyFn: (row: T) => string): Map<string, T[]> {
  const map = new Map<string, T[]>();
  for (const row of rows) {
    const key = keyFn(row);
    const list = map.get(key);
    if (list) list.push(row);
    else map.set(key, [row]);
  }
  return map;
}
