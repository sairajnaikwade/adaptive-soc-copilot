/**
 * useSortableData.js
 * Client-side column sorting for tables whose rows are fully loaded.
 * (Server-paginated tables pass sort_by / order to the API instead and only use toggleSortState.)
 */
import { useMemo, useState } from 'react';

const ISO_DATE = /^\d{4}-\d{2}-\d{2}[T ]/;
const NO_ACCESSORS = Object.freeze({});
const NUMERIC = /^-?\d+(\.\d+)?$/;

/** Rank used wherever severity is sorted, so CRITICAL > HIGH > MEDIUM > LOW > INFO (not alphabetical). */
export const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };

function normalize(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number') return value;
  if (typeof value === 'boolean') return value ? 1 : 0;
  if (value instanceof Date) return value.getTime();
  const text = String(value);
  if (ISO_DATE.test(text)) {
    const time = Date.parse(text);
    if (!Number.isNaN(time)) return time;
  }
  if (NUMERIC.test(text)) return Number(text);
  return text;
}

/** Next sort state when a header is clicked: new column -> ascending, same column -> flip. */
export function toggleSortState(prev, key) {
  if (prev && prev.key === key) return { key, dir: prev.dir === 'asc' ? 'desc' : 'asc' };
  return { key, dir: 'asc' };
}

/**
 * @param {Array} rows
 * @param {Object} accessors  optional { columnKey: (row) => value } for computed/nested values;
 *                            columns without an accessor read row[columnKey]
 * @param {{key: string, dir: 'asc'|'desc'}|null} initialSort
 */
export function useSortableData(rows, accessors = NO_ACCESSORS, initialSort = null) {
  const [sort, setSort] = useState(initialSort);

  const sorted = useMemo(() => {
    if (!sort || !Array.isArray(rows)) return rows;
    const read = accessors[sort.key] || ((row) => row[sort.key]);
    const direction = sort.dir === 'asc' ? 1 : -1;
    return [...rows].sort((a, b) => {
      const x = normalize(read(a));
      const y = normalize(read(b));
      // Empty values always sort last, whatever the direction
      if (x === null || y === null) return x === y ? 0 : x === null ? 1 : -1;
      if (typeof x === 'number' && typeof y === 'number') return (x - y) * direction;
      return String(x).localeCompare(String(y), undefined, { numeric: true, sensitivity: 'base' }) * direction;
    });
  }, [rows, sort, accessors]);

  return { sorted, sort, toggleSort: (key) => setSort((prev) => toggleSortState(prev, key)) };
}
