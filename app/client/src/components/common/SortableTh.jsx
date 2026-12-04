/**
 * SortableTh.jsx
 * Table header cell with a sort toggle. Works with useSortableData (client-side)
 * or with a server-side sort state ({ key, dir }).
 */
import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react';

export default function SortableTh({ label, sortKey, sort, onSort, children, ...thProps }) {
  const active = sort?.key === sortKey;
  const ascending = active && sort.dir === 'asc';
  const Icon = !active ? ArrowUpDown : ascending ? ArrowUp : ArrowDown;

  return (
    <th aria-sort={active ? (ascending ? 'ascending' : 'descending') : 'none'} {...thProps}>
      <button
        type="button"
        className={`sortable-th-btn${active ? ' active' : ''}`}
        onClick={() => onSort(sortKey)}
        title={`Sort by ${label}`}
      >
        <span>{children || label}</span>
        <Icon size={12} aria-hidden="true" />
      </button>
    </th>
  );
}
