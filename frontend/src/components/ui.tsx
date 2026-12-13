import type { ReactNode } from "react";
import { ACTION_STYLE } from "../lib/format";
import type { Decision, Source } from "../types";

export function ActionBadge({ action }: { action: string }) {
  return (
    <span className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase ${ACTION_STYLE[action] ?? "bg-slate-100 text-slate-700"}`}>
      {action}
    </span>
  );
}

export function Spinner({ label = "Loading" }: { label?: string }) {
  return (
    <div role="status" className="flex items-center gap-2 text-sm text-slate-500">
      <span className="h-4 w-4 animate-spin rounded-full border-2 border-slate-300 border-t-indigo-600" />
      {label}...
    </div>
  );
}

export function ErrorBox({ message }: { message: string }) {
  return (
    <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800">
      {message}
    </div>
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return <div className="rounded-xl border border-dashed border-slate-300 p-8 text-center text-sm text-slate-500">{children}</div>;
}

export function StatCard({ label, value, hint }: { label: string; value: ReactNode; hint?: string }) {
  return (
    <div className="card">
      <div className="text-xs font-medium uppercase tracking-wide text-slate-500">{label}</div>
      <div className="mt-1 text-2xl font-semibold text-slate-900">{value}</div>
      {hint && <div className="mt-1 text-xs text-slate-500">{hint}</div>}
    </div>
  );
}

export function Meter({ label, value }: { label: string; value: number }) {
  const v = Math.max(0, Math.min(100, value));
  const color = v >= 70 ? "bg-red-500" : v >= 40 ? "bg-orange-400" : v >= 15 ? "bg-amber-300" : "bg-emerald-400";
  return (
    <div className="min-w-[7rem]">
      <div className="flex justify-between text-xs text-slate-600">
        <span>{label}</span>
        <span className="font-semibold">{value}</span>
      </div>
      <div className="mt-1 h-1.5 rounded-full bg-slate-200" role="progressbar" aria-label={label} aria-valuenow={value} aria-valuemin={0} aria-valuemax={100}>
        <div className={`h-1.5 rounded-full ${color}`} style={{ width: `${v}%` }} />
      </div>
    </div>
  );
}

export function DecisionPanel({ decision }: { decision: Decision }) {
  return (
    <div className="mt-2 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-700" data-testid="decision-panel">
      <div className="flex flex-wrap gap-x-4 gap-y-1">
        <span>Decided at: <b>{decision.stage}</b></span>
        <span>Request: <code>{decision.request_id}</code></span>
        <span>Policy: <code>{decision.policy_version}</code></span>
      </div>
      <div className="mt-2 font-semibold">Why</div>
      {decision.reasons.length === 0 ? (
        <div className="text-slate-500">No rule matched.</div>
      ) : (
        <ul className="mt-1 list-disc space-y-0.5 pl-5">
          {decision.reasons.map((r, i) => <li key={i}>{r}</li>)}
        </ul>
      )}
      <div className="mt-2 flex flex-wrap gap-1">
        {decision.rule_ids.map((r) => <span key={r} className="chip">{r}</span>)}
        {decision.owasp.map((o) => <span key={o} className="chip bg-indigo-100 text-indigo-800">{o}</span>)}
      </div>
    </div>
  );
}

export function SourceList({ sources }: { sources: Source[] }) {
  if (sources.length === 0) return <div className="mt-2 text-xs text-slate-500">No documents were retrieved for this role.</div>;
  return (
    <ul className="mt-2 flex flex-wrap gap-1.5" aria-label="Sources">
      {sources.map((s, i) => (
        <li key={`${s.title}-${i}`} className="chip gap-1" title={`${s.department} / ${s.sensitivity} / score ${s.score.toFixed(2)}`}>
          {s.title}
          <span className="rounded bg-slate-200 px-1 text-[10px]">{s.sensitivity}</span>
          {s.trust === "untrusted" && <span className="rounded bg-orange-200 px-1 text-[10px] text-orange-900">untrusted</span>}
        </li>
      ))}
    </ul>
  );
}
