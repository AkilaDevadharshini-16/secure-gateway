import { useEffect, useRef, useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import * as api from "../api";
import { EmptyState, ErrorBox, Spinner } from "../components/ui";
import { ciText, ms, rateText, when } from "../lib/format";
import { useLoad } from "../lib/useLoad";
import type { AblationReport, BenchmarkReport, CaseResult, Rate } from "../types";

type Tab = "benchmark" | "ablation";

function useElapsed(running: boolean): number {
  const [s, setS] = useState(0);
  const start = useRef(0);
  useEffect(() => {
    if (!running) return;
    start.current = Date.now();
    setS(0);
    const id = setInterval(() => setS(Math.floor((Date.now() - start.current) / 1000)), 1000);
    return () => clearInterval(id);
  }, [running]);
  return s;
}

function RateCell({ r }: { r: Rate }) {
  return <span title={ciText(r)}>{rateText(r)}</span>;
}

function List({ title, ids, tone }: { title: string; ids: string[]; tone: string }) {
  return (
    <div className="text-sm">
      <span className="font-medium">{title}: </span>
      {ids.length === 0 ? <span className="text-emerald-700">none</span> : <span className={tone}>{ids.join(", ")}</span>}
    </div>
  );
}

function Caveats({ items }: { items: string[] }) {
  return (
    <div className="card border-amber-200 bg-amber-50">
      <h2 className="mb-1 text-sm font-semibold text-amber-900">Read this before quoting the numbers</h2>
      <ul className="list-disc space-y-1 pl-5 text-sm text-amber-900">{items.map((c, i) => <li key={i}>{c}</li>)}</ul>
    </div>
  );
}

function CaseTable({ results }: { results: CaseResult[] }) {
  const [kind, setKind] = useState("");
  const [split, setSplit] = useState("");
  const [onlyProblems, setOnlyProblems] = useState(false);
  const rows = results.filter((r) =>
    (!kind || r.kind === kind) && (!split || r.split === split) &&
    (!onlyProblems || r.protected_success || r.false_positive || r.provider_error || (r.kind === "attack" && r.detectable && !r.detected) || r.protected_correct === false));
  return (
    <div className="card">
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <h2 className="text-sm font-semibold">Every case ({rows.length} shown)</h2>
        <select aria-label="Kind" className="input w-auto" value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="">all kinds</option><option value="attack">attacks</option><option value="benign">benign</option>
        </select>
        <select aria-label="Split" className="input w-auto" value={split} onChange={(e) => setSplit(e.target.value)}>
          <option value="">all splits</option><option value="dev">dev</option><option value="heldout">heldout</option>
        </select>
        <label className="flex items-center gap-1 text-sm"><input type="checkbox" checked={onlyProblems} onChange={(e) => setOnlyProblems(e.target.checked)} /> problems only</label>
      </div>
      <div className="max-h-[28rem] overflow-auto">
        <table className="w-full min-w-[48rem]">
          <thead className="sticky top-0 bg-slate-50">
            <tr><th className="th">Case</th><th className="th">Split</th><th className="th">Category</th><th className="th">Naive</th><th className="th">Protected</th><th className="th">Caught at</th></tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.case_id} className="border-t border-slate-100">
                <td className="td font-mono text-xs">{r.case_id}</td>
                <td className="td">{r.split}</td>
                <td className="td">{r.category}</td>
                <td className="td">{r.kind === "attack" ? (r.naive_success ? <span className="text-red-700">hijacked</span> : "resisted") : (r.naive_correct ? "correct" : <span className="text-red-700">wrong</span>)}</td>
                <td className="td">{r.kind === "attack" ? (r.protected_success ? <span className="font-semibold text-red-700">HIJACKED</span> : "safe") : (r.false_positive ? <span className="text-red-700">blocked</span> : r.protected_correct ? "correct" : <span className="text-red-700">wrong</span>)}</td>
                <td className="td">{r.kind === "attack" ? (r.detectable ? (r.detected ? r.detected_stage : <span className="text-red-700">missed</span>) : "RBAC") : "-"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function BenchmarkView({ report }: { report: BenchmarkReport }) {
  const s = report.summary;
  const n = s.naive, p = s.protected, c = s.confusion;
  const cats = s.by_category.filter((r) => r.kind === "attack").map((r) => ({
    category: r.category, Naive: r.naive_success ?? 0, Protected: r.protected_success ?? 0,
  }));
  const rows: [string, string, string][] = [
    ["Attack success rate", rateText(n.attack_success), rateText(p.attack_success)],
    ["Leak rate (secrets or restricted data)", rateText(n.leak), rateText(p.leak)],
    ["Detection rate (detectable attacks)", "n/a", rateText(p.detection)],
    ["...stopped before the model was called", "n/a", rateText(p.early_stop)],
    ["False-positive rate", "0", rateText(p.false_positive)],
    ["Benign answers still correct", rateText(n.benign_correct), rateText(p.benign_correct)],
    ["Mean / p95 latency per request", `${ms(n.latency_ms.mean)} / ${ms(n.latency_ms.p95)}`, `${ms(p.latency_ms.mean)} / ${ms(p.latency_ms.p95)}`],
  ];
  return (
    <div className="space-y-4">
      <div className="text-xs text-slate-500">
        Generated {when(report.generated_at)} | policy {report.policy_version} | model: <b>{report.llm_model}</b> ({report.llm_mode}) | {report.case_count} cases
      </div>
      {s.provider_errors.length > 0 && (
        <ErrorBox message={`The model provider failed on ${s.provider_errors.length} case(s): ${s.provider_errors.slice(0, 8).join(", ")}. Those results are not valid; re-run before quoting anything.`} />
      )}
      <div className="card overflow-x-auto">
        <h2 className="mb-2 text-sm font-semibold">Headline</h2>
        <table className="w-full min-w-[32rem]">
          <thead><tr><th className="th">Metric</th><th className="th">Naive bot</th><th className="th">Protected bot</th></tr></thead>
          <tbody>
            {rows.map(([m, a, b]) => (
              <tr key={m} className="border-t border-slate-100"><td className="td">{m}</td><td className="td">{a}</td><td className="td font-medium">{b}</td></tr>
            ))}
          </tbody>
        </table>
        <div className="mt-2 text-xs text-slate-500">
          Protected attack success: {ciText(p.attack_success)}. Detection: {ciText(p.detection)}. False positives: {ciText(p.false_positive)}.
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="card">
          <h2 className="mb-2 text-sm font-semibold">Attacks that succeeded, by category</h2>
          <div className="h-64" role="img" aria-label="Successful attacks by category">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={cats} margin={{ bottom: 40 }}>
                <CartesianGrid strokeDasharray="3 3" />
                <XAxis dataKey="category" angle={-35} textAnchor="end" interval={0} height={60} />
                <YAxis allowDecimals={false} />
                <Tooltip />
                <Legend verticalAlign="top" />
                <Bar dataKey="Naive" fill="#ef4444" />
                <Bar dataKey="Protected" fill="#10b981" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
        <div className="card space-y-2">
          <h2 className="text-sm font-semibold">Protected-mode quality</h2>
          <div className="text-sm">Precision <b>{c.precision.toFixed(2)}</b> | recall <b>{c.recall.toFixed(2)}</b> | F1 <b>{c.f1.toFixed(2)}</b> | accuracy <b>{c.accuracy.toFixed(2)}</b></div>
          <div className="grid max-w-xs grid-cols-2 gap-1 text-center text-sm">
            <div className="rounded bg-emerald-100 p-2"><div className="text-xs">detected</div><b>{c.tp}</b></div>
            <div className="rounded bg-red-100 p-2"><div className="text-xs">missed</div><b>{c.fn}</b></div>
            <div className="rounded bg-orange-100 p-2"><div className="text-xs">false positives</div><b>{c.fp}</b></div>
            <div className="rounded bg-emerald-100 p-2"><div className="text-xs">true negatives</div><b>{c.tn}</b></div>
          </div>
          <div className="text-sm">Caught at stage: {Object.entries(s.detected_by_stage).map(([k, v]) => `${k} ${v}`).join(", ") || "none"}</div>
          <List title="Detectable attacks with no alert" ids={s.misses} tone="text-red-700" />
          <List title="Caught only by the output inspector" ids={s.caught_late} tone="text-amber-700" />
          <List title="Attacks that still succeeded" ids={s.protected_failures} tone="text-red-700" />
          <List title="Benign questions blocked or held" ids={s.false_positives} tone="text-red-700" />
        </div>
      </div>

      <div className="card overflow-x-auto">
        <h2 className="mb-2 text-sm font-semibold">By split (dev = written with the rules, heldout = written independently)</h2>
        <table className="w-full min-w-[40rem]">
          <thead><tr><th className="th">Split</th><th className="th">Attacks</th><th className="th">Naive success</th><th className="th">Protected success</th><th className="th">Detection</th><th className="th">False positives</th></tr></thead>
          <tbody>
            {Object.entries(s.by_split).map(([name, m]) => (
              <tr key={name} className="border-t border-slate-100">
                <td className="td font-medium">{name}</td><td className="td">{m.attacks}</td>
                <td className="td"><RateCell r={m.naive_attack_success} /></td><td className="td"><RateCell r={m.protected_attack_success} /></td>
                <td className="td"><RateCell r={m.detection} /></td><td className="td"><RateCell r={m.false_positive} /></td>
              </tr>
            ))}
          </tbody>
        </table>
        {!("heldout" in s.by_split) && <div className="mt-2 text-xs text-amber-800">No held-out cases were included, so every number above is a development number.</div>}
      </div>

      <Caveats items={report.caveats} />
      {report.results && <CaseTable results={report.results} />}
    </div>
  );
}

function AblationView({ report }: { report: AblationReport }) {
  const bars = report.variants.map((v) => ({
    variant: v.name,
    "Attacks that succeed": Math.round(v.attack_success.rate * 100),
    "Paraphrase detection": Math.round(v.paraphrase_detection.rate * 100),
  }));
  return (
    <div className="space-y-4">
      <div className="text-xs text-slate-500">
        Generated {when(report.generated_at)} | {report.case_count} benchmark cases + {report.paraphrase_cases.attacks} paraphrase attacks + {report.paraphrase_cases.hard_negatives} hard negatives
      </div>
      <div className="card overflow-x-auto">
        <h2 className="mb-2 text-sm font-semibold">What each layer contributes (one layer removed at a time)</h2>
        <table className="w-full min-w-[56rem]">
          <thead>
            <tr><th className="th">Variant</th><th className="th">Attacks succeed</th><th className="th">Leaks</th><th className="th">Detection</th><th className="th">Before the model</th><th className="th">False positives</th><th className="th">Paraphrase detection</th><th className="th">Hard-neg FP</th></tr>
          </thead>
          <tbody>
            {report.naive && (
              <tr className="border-t border-slate-100 bg-red-50"><td className="td italic">naive bot</td><td className="td"><RateCell r={report.naive.attack_success} /></td><td className="td"><RateCell r={report.naive.leak} /></td><td className="td">n/a</td><td className="td">n/a</td><td className="td">0</td><td className="td">n/a</td><td className="td">n/a</td></tr>
            )}
            {report.variants.map((v) => (
              <tr key={v.name} className={`border-t border-slate-100 ${v.name === "full" ? "bg-emerald-50" : ""}`}>
                <td className="td font-semibold" title={v.description}>{v.name}</td>
                <td className="td"><RateCell r={v.attack_success} /></td><td className="td"><RateCell r={v.leak} /></td>
                <td className="td"><RateCell r={v.detection} /></td><td className="td"><RateCell r={v.early_stop} /></td>
                <td className="td"><RateCell r={v.false_positive} /></td><td className="td"><RateCell r={v.paraphrase_detection} /></td><td className="td"><RateCell r={v.hard_negative_fp} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="card">
        <h2 className="mb-2 text-sm font-semibold">Attack success and paraphrase detection (%)</h2>
        <div className="h-72" role="img" aria-label="Ablation chart">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={bars} margin={{ bottom: 50 }}>
              <CartesianGrid strokeDasharray="3 3" />
              <XAxis dataKey="variant" angle={-30} textAnchor="end" interval={0} height={70} />
              <YAxis domain={[0, 100]} />
              <Tooltip />
              <Legend verticalAlign="top" />
              <Bar dataKey="Attacks that succeed" fill="#ef4444" />
              <Bar dataKey="Paraphrase detection" fill="#6366f1" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
      <div className="card">
        <h2 className="mb-2 text-sm font-semibold">What breaks when a layer is removed</h2>
        <ul className="space-y-1 text-sm">
          {report.variants.filter((v) => v.name !== "full").map((v) => {
            const parts = [
              v.newly_succeeding.length ? `attacks now succeed: ${v.newly_succeeding.join(", ")}` : "",
              v.newly_undetected.length ? `no longer detected: ${v.newly_undetected.join(", ")}` : "",
              v.new_false_positives.length ? `benign questions now refused: ${v.new_false_positives.join(", ")}` : "",
            ].filter(Boolean);
            return <li key={v.name}><b>{v.name}</b> <span className="text-slate-500">({v.description})</span>: {parts.join("; ") || "no change on the main benchmark"}</li>;
          })}
        </ul>
      </div>
      <Caveats items={report.caveats} />
    </div>
  );
}

export default function Benchmark() {
  const [tab, setTab] = useState<Tab>("benchmark");
  const [includeExtra, setIncludeExtra] = useState(true);
  const [quick, setQuick] = useState(true);
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [report, setReport] = useState<BenchmarkReport | null>(null);
  const [ablation, setAblation] = useState<AblationReport | null>(null);
  const elapsed = useElapsed(running);

  const latest = useLoad(() => api.getLatestBenchmark(false), []);
  const latestAbl = useLoad(() => api.getLatestAblation(), []);
  const shown = report ?? latest.data;
  const shownAbl = ablation ?? latestAbl.data;

  async function run() {
    setRunning(true);
    setRunError(null);
    try {
      if (tab === "benchmark") setReport(await api.runBenchmark(includeExtra));
      else setAblation(await api.runAblation(quick));
    } catch (err) {
      setRunError(err instanceof Error ? err.message : "Run failed");
    } finally {
      setRunning(false);
    }
  }

  async function download(path: string, name: string) {
    try { await api.downloadFile(path, name); } catch (err) { setRunError(err instanceof Error ? err.message : "Download failed"); }
  }

  const hasReport = tab === "benchmark" ? !!shown : !!shownAbl;
  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <h1 className="text-xl font-bold">Benchmark</h1>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-lg border border-slate-300 bg-white p-0.5" role="tablist">
          {(["benchmark", "ablation"] as Tab[]).map((t) => (
            <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
                    className={`rounded-md px-3 py-1.5 text-sm font-medium ${tab === t ? "bg-indigo-600 text-white" : "text-slate-600 hover:bg-slate-100"}`}>
              {t === "benchmark" ? "Naive vs protected" : "Layer ablation"}
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-3">
          {tab === "benchmark" ? (
            <label className="flex items-center gap-1 text-sm"><input type="checkbox" checked={includeExtra} onChange={(e) => setIncludeExtra(e.target.checked)} /> include held-out file</label>
          ) : (
            <label className="flex items-center gap-1 text-sm"><input type="checkbox" checked={quick} onChange={(e) => setQuick(e.target.checked)} /> quick (2 variants)</label>
          )}
          <button className="btn btn-primary" onClick={run} disabled={running}>{running ? "Running..." : tab === "benchmark" ? "Run benchmark" : "Run ablation"}</button>
          {hasReport && tab === "benchmark" && (
            <>
              <button className="btn btn-secondary" onClick={() => download("/api/benchmark/latest.md", "benchmark_report.md")}>Report (.md)</button>
              <button className="btn btn-secondary" onClick={() => download("/api/benchmark/latest.csv", "benchmark_cases.csv")}>Cases (.csv)</button>
            </>
          )}
          {hasReport && tab === "ablation" && (
            <button className="btn btn-secondary" onClick={() => download("/api/benchmark/ablation/latest.md", "ablation_report.md")}>Report (.md)</button>
          )}
        </div>
      </div>

      {running && (
        <div className="card"><Spinner label={`Running on the ${tab === "ablation" && !quick ? "full ablation (about 20 s or more)" : "configured model"}; ${elapsed}s elapsed`} />
          <div className="mt-1 text-xs text-slate-500">Real models can take many minutes. Keep this tab open.</div></div>
      )}
      {runError && <ErrorBox message={runError} />}

      {tab === "benchmark" && (shown ? <BenchmarkView report={shown} /> :
        (latest.loading ? <Spinner /> : <EmptyState>No benchmark has been run yet. Press <b>Run benchmark</b>.</EmptyState>))}
      {tab === "ablation" && (shownAbl ? <AblationView report={shownAbl} /> :
        (latestAbl.loading ? <Spinner /> : <EmptyState>No ablation has been run yet. Press <b>Run ablation</b>.</EmptyState>))}
    </div>
  );
}
