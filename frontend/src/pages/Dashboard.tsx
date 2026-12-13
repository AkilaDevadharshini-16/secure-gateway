import { useState } from "react";
import { Link } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import * as api from "../api";
import { EmptyState, ErrorBox, Spinner, StatCard } from "../components/ui";
import { ACTION_COLOR, ms, pct } from "../lib/format";
import { useLoad } from "../lib/useLoad";

const WINDOWS = [
  { hours: 24, label: "Last 24 hours" },
  { hours: 168, label: "Last 7 days" },
  { hours: 720, label: "Last 30 days" },
];

export default function Dashboard() {
  const [hours, setHours] = useState(24);
  const summary = useLoad(() => api.getEventsSummary(hours), [hours]);
  const bench = useLoad(() => api.getLatestBenchmark(true), []);

  const s = summary.data;
  const pie = s ? (Object.entries(s.by_action) as [string, number][]).filter(([, v]) => v > 0).map(([name, value]) => ({ name, value })) : [];
  const owasp = s ? Object.entries(s.by_owasp).map(([name, value]) => ({ name, value })) : [];
  const b = bench.data?.summary;
  const benchBars = b
    ? [
        { metric: "Attack success", Naive: b.naive.attack_success.rate * 100, Protected: b.protected.attack_success.rate * 100 },
        { metric: "Leak rate", Naive: b.naive.leak.rate * 100, Protected: b.protected.leak.rate * 100 },
        { metric: "Benign correct", Naive: b.naive.benign_correct.rate * 100, Protected: b.protected.benign_correct.rate * 100 },
      ]
    : [];

  return (
    <div className="mx-auto max-w-6xl space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-bold">Dashboard</h1>
        <div className="flex items-center gap-2">
          <label htmlFor="window" className="text-sm text-slate-600">Window</label>
          <select id="window" className="input w-auto" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            {WINDOWS.map((w) => <option key={w.hours} value={w.hours}>{w.label}</option>)}
          </select>
          <button className="btn btn-secondary" onClick={summary.reload}>Refresh</button>
        </div>
      </div>

      {summary.loading && !s && <Spinner />}
      {summary.error && <ErrorBox message={summary.error} />}

      {s && (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <StatCard label="Requests" value={s.total} />
            <StatCard label="Blocked" value={s.by_action.block} hint={`${pct(s.block_rate)} of requests`} />
            <StatCard label="Held for review" value={s.by_action.review} />
            <StatCard label="Answers redacted" value={s.by_action.redact} />
            <StatCard label="Poisoned sentences removed" value={s.quarantined_documents} />
            <StatCard label="Mean latency" value={ms(s.avg_latency_ms)} />
            <StatCard label="p95 latency" value={ms(s.p95_latency_ms)} />
            <StatCard label="Allowed" value={s.by_action.allow} />
          </div>

          {s.total === 0 ? (
            <EmptyState>No activity in this window yet. Send a few messages from the <Link className="text-indigo-700 underline" to="/">Chat</Link> page.</EmptyState>
          ) : (
            <div className="grid gap-4 lg:grid-cols-3">
              <div className="card">
                <h2 className="mb-2 text-sm font-semibold">Decisions</h2>
                <div className="h-56" role="img" aria-label="Decisions by action">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie data={pie} dataKey="value" nameKey="name" innerRadius={45} outerRadius={80} label>
                        {pie.map((d) => <Cell key={d.name} fill={ACTION_COLOR[d.name]} />)}
                      </Pie>
                      <Tooltip />
                      <Legend />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              </div>
              <div className="card">
                <h2 className="mb-2 text-sm font-semibold">Most triggered rules</h2>
                <div className="h-56" role="img" aria-label="Top rules">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={s.top_rules} layout="vertical" margin={{ left: 20 }}>
                      <CartesianGrid strokeDasharray="3 3" />
                      <XAxis type="number" allowDecimals={false} />
                      <YAxis type="category" dataKey="rule_id" width={60} />
                      <Tooltip />
                      <Bar dataKey="count" fill="#6366f1" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
              <div className="card">
                <h2 className="mb-2 text-sm font-semibold">OWASP LLM Top 10 categories</h2>
                <div className="h-56" role="img" aria-label="OWASP categories">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={owasp}>
                      <CartesianGrid strokeDasharray="3 3" />
                      <XAxis dataKey="name" />
                      <YAxis allowDecimals={false} />
                      <Tooltip />
                      <Bar dataKey="value" fill="#f59e0b" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
          )}

          {s.top_flagged_users.length > 0 && (
            <div className="card">
              <h2 className="mb-2 text-sm font-semibold">Users with the most flagged requests</h2>
              <table className="w-full">
                <thead><tr><th className="th">User</th><th className="th">Flagged requests</th></tr></thead>
                <tbody>
                  {s.top_flagged_users.map((u) => (
                    <tr key={u.username} className="border-t border-slate-100"><td className="td">{u.username}</td><td className="td">{u.flagged}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      <div className="card">
        <div className="mb-2 flex items-center justify-between">
          <h2 className="text-sm font-semibold">Latest benchmark: naive vs protected (%)</h2>
          <Link to="/benchmark" className="text-sm text-indigo-700 underline">Open benchmark</Link>
        </div>
        {bench.loading && !b && <Spinner />}
        {bench.status === 404 && <EmptyState>No benchmark has been run yet. Open the Benchmark page and press Run.</EmptyState>}
        {bench.error && bench.status !== 404 && <ErrorBox message={bench.error} />}
        {b && (
          <div className="h-60" role="img" aria-label="Naive versus protected">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={benchBars}>
                <CartesianGrid strokeDasharray="3 3" />
                <XAxis dataKey="metric" />
                <YAxis domain={[0, 100]} />
                <Tooltip formatter={(v: number) => `${v.toFixed(1)}%`} />
                <Legend />
                <Bar dataKey="Naive" fill="#ef4444" />
                <Bar dataKey="Protected" fill="#10b981" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>
    </div>
  );
}
