import { useEffect, useMemo, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { FolderSearch, Search, X } from "lucide-react";
import { listInvestigations } from "../services/investigationService";
import { NAV_ITEMS, casePath } from "./Sidebar";

export function CaseSearch() {
  const location = useLocation(),
    navigate = useNavigate();
  const modal = useRef(null),
    input = useRef(null),
    active = useRef(null);
  const [isOpen, setOpen] = useState(false),
    [rows, setRows] = useState([]);
  const [message, setMessage] = useState(""),
    [q, setQ] = useState(""),
    [index, setIndex] = useState(0);
  useEffect(() => {
    function shortcut(e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen(true);
        input.current?.focus();
      }
    }
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, []);
  useEffect(() => {
    if (!isOpen) return;
    let live = true;
    modal.current.showModal();
    input.current.focus();
    setRows([]);
    setIndex(0);
    setQ("");
    setMessage("Loading your cases…");
    listInvestigations()
      .then(({ items }) => {
        if (!live) return;
        setRows(items);
        setMessage("");
        setIndex(0);
      })
      .catch(() => {
        if (live) setMessage("Couldn’t load your cases. Close and reopen to retry.");
      });
    return () => {
      live = false;
    };
  }, [isOpen]);
  const results = useMemo(
    () =>
      [
        ...rows.map((c) => ({
          label: c.case_title,
          detail: c.case_reference + " · " + c.status,
          icon: FolderSearch,
          path: "/review?investigationId=" + c.id,
        })),
        ...NAV_ITEMS.map((t) => ({ ...t, detail: t.groupLabel, path: casePath(t.path, location) })),
      ].filter((t) => (t.label + " " + t.detail).toLowerCase().includes(q.trim().toLowerCase())),
    [rows, q, location],
  );
  useEffect(() => {
    active.current?.scrollIntoView({ block: "nearest" });
  }, [index, results]);
  function go(item) {
    if (!item) return;
    modal.current.close();
    navigate(item.path);
  }
  function keys(e) {
    if (e.key === "Enter") {
      e.preventDefault();
      go(results[index]);
    }
    if (!["ArrowDown", "ArrowUp"].includes(e.key) || !results.length) return;
    e.preventDefault();
    setIndex((i) => (i + (e.key === "ArrowDown" ? 1 : -1) + results.length) % results.length);
  }
  return (
    <>
      <button
        onClick={() => setOpen(true)}
        aria-label="Search cases and tools"
        className="flex h-10 cursor-pointer items-center gap-2 rounded-xl border border-[#393342] bg-[#17151B] px-3 text-sm text-[#c0b9cb] hover:border-violet-400"
      >
        <Search size={16} />
        <span className="hidden md:inline">Search cases and tools</span>
        <kbd className="ml-4 hidden rounded border border-slate-700 px-1.5 text-xs lg:inline">
          Ctrl K
        </kbd>
      </button>
      <dialog
        aria-label="Find a case or tool"
        className="m-auto w-[min(92vw,580px)] rounded-2xl border border-[#3d354e] bg-[#13121e] text-white shadow-xl backdrop:bg-black/70"
        ref={modal}
        onClose={() => {
          setOpen(false);
          setRows([]);
          setQ("");
        }}
      >
        <div className="flex items-center gap-3 border-b border-slate-700 p-4">
          <Search size={19} className="text-violet-300" />
          <input
            ref={input}
            type="search"
            role="combobox"
            aria-expanded={isOpen}
            aria-controls="case-matches"
            aria-activedescendant={results.length ? "match-" + index : undefined}
            aria-label="Case title, reference or tool"
            autoComplete="off"
            value={q}
            placeholder="Case title, reference or tool"
            className="min-w-0 flex-1 bg-transparent outline-none"
            onKeyDown={keys}
            onChange={(e) => {
              setIndex(0);
              setQ(e.target.value);
            }}
          />
          <button
            onClick={() => modal.current.close()}
            className="cursor-pointer"
            aria-label="Close search"
          >
            <X size={18} />
          </button>
        </div>
        {message && (
          <p role="status" className="px-4 pt-3 text-sm text-slate-300">
            {message}
          </p>
        )}
        <div
          role="listbox"
          id="case-matches"
          aria-label="Results"
          className="max-h-[55vh] overflow-y-auto p-2"
        >
          {results.map(({ path, icon: Icon, label, detail }, i) => (
            <button
              key={path}
              role="option"
              id={"match-" + i}
              ref={i === index ? active : null}
              tabIndex={-1}
              aria-selected={i === index}
              onClick={() => go(results[i])}
              className={
                "flex w-full cursor-pointer items-center gap-3 rounded-lg p-3 text-left hover:bg-violet-500/25 " +
                (i === index ? "bg-violet-500/20" : "")
              }
            >
              <Icon size={18} className="shrink-0 text-violet-300" />
              <span className="min-w-0 truncate text-sm">
                {label}
                <small className="block truncate text-slate-400">{detail}</small>
              </span>
            </button>
          ))}
          {!message && !results.length && (
            <p className="p-4 text-sm text-slate-300">No cases or tools match.</p>
          )}
        </div>
        <div className="border-t border-slate-700 px-4 py-3 text-xs text-slate-400">
          ↑ ↓ Choose &nbsp; · &nbsp; Enter to open &nbsp; · &nbsp; Esc to close
        </div>
      </dialog>
    </>
  );
}
