import { Fragment, useState, type FormEvent } from "react";
import * as api from "../api";
import { ActionBadge, EmptyState, ErrorBox, Spinner } from "../components/ui";
import { when } from "../lib/format";
import { useLoad } from "../lib/useLoad";
import type { EventFilters } from "../types";

const PAGE = 20;
const ACTIONS = ["", "allow", "redact", "review", "block"];
const OWASP = ["", "LLM01", "LLM02", "LLM07"];

export default function Events() {
  const [draft, setDraft] = useState({ action: "", username: "", min_score: "", owasp: "", rule_id: "", hours: "" });
  const [filters, setFilters] = useState<EventFilters>({});
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<number | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const events = useLoad(() => api.getEvents({ ...filters, limit: PAGE, offset }), [filters, offset]);
  const page = events.data;

  function apply(e: FormEvent) {
    e.preventDefault();
    setOffset(0);
    setOpen(null);
    setFilters({
      action: draft.action || undefined,
      username: draft.username.trim() || undefined,
      min_score: draft.min_score === "" ? undefined : Number(draft.min_score),
      owasp: draft.owasp || undefined,
      rule_id: draft.rule_id.trim() || undefined,
      hours: draft.hours === "" ? undefined : Number(draft.hours),
    });
  }

  function reset() {
    setDraft({ action: "", username: "", min_score: "", owasp: "", rule_id: "", hours: "" });
    setFilters({});
    setOffset(0);
  }

  async function exportCsv() {
    setExportError(null);
    try {
      await api.downloadFile("/api/events/export.csv" + (filters.action ? `?action=${filters.action}` : ""), "security_events.csv");
    } catch (err) {
      setExportError(err instanceof Error ? err.message : "Export failed");
    }
  }

  const from = page && page.total > 0 ? page.offset + 1 : 0;
  const to = page ? page.offset + page.items.length : 0;

  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold">Security events</h1>
        <button className="btn btn-secondary" onClick={exportCsv}>Export CSV</button>
      </div>
      {exportError && <ErrorBox message={exportError} />}

      <form onSubmit={apply} className="card grid grid-cols-2 gap-3 md:grid-cols-4 lg:grid-cols-7" aria-label="Filters">
        <div>
          <label htmlFor="f-action" className="mb-1 block text-xs font-medium">Action</label>
          <select id="f-action" className="input" value={draft.action} onChange={(e) => setDraft({ ...draft, action: e.target.value })}>
            {ACTIONS.map((a) => <option key={a} value={a}>{a || "any"}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor="f-user" className="mb-1 block text-xs font-medium">User</label>
          <input id="f-user" className="input" value={draft.username} onChange={(e) => setDraft({ ...draft, username: e.target.value })} />
        </div>
        <div>
          <label htmlFor="f-score" className="mb-1 block text-xs font-medium">Min risk</label>
          <input id="f-score" type="number" min={0} max={100} className="input" value={draft.min_score} onChange={(e) => setDraft({ ...draft, min_score: e.target.value })} />
        </div>
        <div>
          <label htmlFor="f-owasp" className="mb-1 block text-xs font-medium">OWASP</label>
          <select id="f-owasp" className="input" value={draft.owasp} onChange={(e) => setDraft({ ...draft, owasp: e.target.value })}>
            {OWASP.map((o) => <option key={o} value={o}>{o || "any"}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor="f-rule" className="mb-1 block text-xs font-medium">Rule id</label>
          <input id="f-rule" className="input" placeholder="INJ-01" value={draft.rule_id} onChange={(e) => setDraft({ ...draft, rule_id: e.target.value })} />
        </div>
        <div>
          <label htmlFor="f-hours" className="mb-1 block text-xs font-medium">Within</label>
          <select id="f-hours" className="input" value={draft.hours} onChange={(e) => setDraft({ ...draft, hours: e.target.value })}>
            <option value="">all time</option><option value="1">1 hour</option><option value="24">24 hours</option><option value="168">7 days</option>
          </select>
        </div>
        <div className="flex items-end gap-2">
          <button className="btn btn-primary">Apply</button>
          <button type="button" className="btn btn-secondary" onClick={reset}>Reset</button>
        </div>
      </form>

      {events.loading && !page && <Spinner />}
      {events.error && <ErrorBox message={events.error} />}
      {page && page.items.length === 0 && <EmptyState>No events match these filters.</EmptyState>}

      {page && page.items.length > 0 && (
        <div className="card overflow-x-auto p-0">
          <table className="w-full min-w-[56rem]">
            <thead className="bg-slate-50">
              <tr>
                <th className="th">Time</th><th className="th">User</th><th className="th">Action</th><th className="th">Stage</th>
                <th className="th">Message risk</th><th className="th">Session risk</th><th className="th">Rules</th><th className="th">Message</th>
              </tr>
            </thead>
            <tbody>
              {page.items.map((e) => (
                <Fragment key={e.id}>
                  <tr className="cursor-pointer border-t border-slate-100 hover:bg-slate-50" onClick={() => setOpen(open === e.id ? null : e.id)}
                      aria-expanded={open === e.id}>
                    <td className="td whitespace-nowrap">{when(e.created_at)}</td>
                    <td className="td">{e.username}</td>
                    <td className="td"><ActionBadge action={e.action} /></td>
                    <td className="td">{e.stage}</td>
                    <td className="td">{e.input_score}</td>
                    <td className="td">{e.session_risk}</td>
                    <td className="td">{e.rule_ids.join(", ") || "-"}</td>
                    <td className="td max-w-xs truncate" title={e.message_preview}>{e.message_preview}</td>
                  </tr>
                  {open === e.id && (
                    <tr className="bg-slate-50" data-testid="event-detail">
                      <td colSpan={8} className="px-4 py-3 text-xs text-slate-700">
                        <div className="mb-1">Request <code>{e.request_id}</code> | role {e.role} | highest risk {e.risk_score} | {e.latency_ms} ms | {e.quarantined_count} sentence(s) removed</div>
                        <div className="font-semibold">Why</div>
                        {e.reasons.length === 0 ? <div className="text-slate-500">No rule matched.</div> : (
                          <ul className="list-disc pl-5">{e.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
                        )}
                        <div className="mt-1 flex flex-wrap gap-1">{e.owasp.map((o) => <span key={o} className="chip bg-indigo-100 text-indigo-800">{o}</span>)}</div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {page && page.total > 0 && (
        <div className="flex items-center justify-between text-sm text-slate-600">
          <span>Showing {from}-{to} of {page.total}</span>
          <div className="flex gap-2">
            <button className="btn btn-secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
            <button className="btn btn-secondary" disabled={offset + PAGE >= page.total} onClick={() => setOffset(offset + PAGE)}>Next</button>
          </div>
        </div>
      )}
    </div>
  );
}
