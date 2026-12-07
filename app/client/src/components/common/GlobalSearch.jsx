/**
 * GlobalSearch.jsx
 * Topbar search with live, grouped results (events, websites, people, pages…).
 *
 * Props
 *  - search(query): async → [{ label, items: [{ id, title, subtitle?, to }] }]
 *  - onSubmitAll(query): Enter with nothing highlighted — open the full results page
 *  - inputId / placeholder / formClassName / inputClassName / icon / hint: presentation
 *
 * Keyboard: ↑/↓ move, Enter opens, Esc closes. Requests are debounced, and stale
 * responses are ignored so fast typing never shows results for an older query.
 */
import { useEffect, useId, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';

const DEBOUNCE_MS = 250;

export default function GlobalSearch({
  search,
  onSubmitAll,
  inputId,
  placeholder,
  formClassName,
  inputClassName,
  icon,
  hint,
}) {
  const navigate = useNavigate();
  const listId = useId();
  const rootRef = useRef(null);
  const timerRef = useRef(null);
  const requestRef = useRef(0);
  const [query, setQuery] = useState('');
  const [groups, setGroups] = useState([]);
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [active, setActive] = useState(-1);

  const items = groups.flatMap((g) => g.items);

  // Debounced lookup; only the newest request may update the results
  useEffect(() => {
    clearTimeout(timerRef.current);
    const term = query.trim();
    if (term.length < 2) return undefined;
    timerRef.current = setTimeout(async () => {
      const requestId = ++requestRef.current;
      setLoading(true);
      try {
        const result = await search(term);
        if (requestId === requestRef.current) {
          setGroups(result.filter((g) => g.items.length > 0));
          setActive(-1);
        }
      } finally {
        if (requestId === requestRef.current) setLoading(false);
      }
    }, DEBOUNCE_MS);
    return () => clearTimeout(timerRef.current);
  }, [query, search]);

  // Close when clicking anywhere outside the search
  useEffect(() => {
    function handlePointer(e) {
      if (rootRef.current && !rootRef.current.contains(e.target)) setOpen(false);
    }
    document.addEventListener('mousedown', handlePointer);
    return () => document.removeEventListener('mousedown', handlePointer);
  }, []);

  function go(to) {
    setOpen(false);
    setQuery('');
    setGroups([]);
    navigate(to);
  }

  function handleChange(e) {
    const value = e.target.value;
    setQuery(value);
    setOpen(true);
    if (value.trim().length < 2) {
      requestRef.current += 1; // drop any in-flight response
      setGroups([]);
      setLoading(false);
    }
  }

  function handleKeyDown(e) {
    if (e.key === 'ArrowDown' && items.length) {
      e.preventDefault();
      setOpen(true);
      setActive((i) => (i + 1) % items.length);
    } else if (e.key === 'ArrowUp' && items.length) {
      e.preventDefault();
      setActive((i) => (i <= 0 ? items.length - 1 : i - 1));
    } else if (e.key === 'Escape') {
      setOpen(false);
      setActive(-1);
    }
  }

  function handleSubmit(e) {
    e.preventDefault();
    if (open && active >= 0 && items[active]) {
      go(items[active].to);
      return;
    }
    const term = query.trim();
    setOpen(false);
    onSubmitAll(term);
  }

  const term = query.trim();
  const showPanel = open && term.length >= 2;
  // Flat index of each group's first item, so keyboard highlight spans all groups
  const groupOffsets = [];
  let running = 0;
  for (const g of groups) {
    groupOffsets.push(running);
    running += g.items.length;
  }

  return (
    <div className="global-search" ref={rootRef}>
      <form className={formClassName} role="search" onSubmit={handleSubmit}>
        {icon}
        <input
          id={inputId}
          type="search"
          className={inputClassName}
          placeholder={placeholder}
          autoComplete="off"
          spellCheck="false"
          value={query}
          onChange={handleChange}
          onFocus={() => setOpen(true)}
          onKeyDown={handleKeyDown}
          role="combobox"
          aria-expanded={showPanel}
          aria-controls={listId}
          aria-autocomplete="list"
          aria-activedescendant={active >= 0 ? `${listId}-${active}` : undefined}
        />
        {hint}
      </form>

      {showPanel && (
        <div className="global-search-panel" id={listId} role="listbox" aria-label="Search results">
          {loading && items.length === 0 && <div className="global-search-status">Searching…</div>}
          {!loading && items.length === 0 && <div className="global-search-status">No matches for “{term}”.</div>}
          {groups.map((group, groupIndex) => (
            <div key={group.label} className="global-search-group" role="group" aria-label={group.label}>
              <div className="global-search-group-label">{group.label}</div>
              {group.items.map((item, i) => {
                const itemIndex = groupOffsets[groupIndex] + i;
                return (
                  <div
                    key={`${group.label}-${item.id}`}
                    id={`${listId}-${itemIndex}`}
                    role="option"
                    aria-selected={itemIndex === active}
                    className={`global-search-item${itemIndex === active ? ' active' : ''}`}
                    onMouseEnter={() => setActive(itemIndex)}
                    onMouseDown={(e) => { e.preventDefault(); go(item.to); }}
                  >
                    <span className="global-search-item-title">{item.title}</span>
                    {item.subtitle && <span className="global-search-item-sub">{item.subtitle}</span>}
                  </div>
                );
              })}
            </div>
          ))}
          <button type="button" className="global-search-all" onMouseDown={(e) => { e.preventDefault(); setOpen(false); onSubmitAll(term); }}>
            See all results for “{term}” ↵
          </button>
        </div>
      )}
    </div>
  );
}
