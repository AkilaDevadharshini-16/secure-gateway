import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as api from "../api";
import Benchmark from "../pages/Benchmark";
import Dashboard from "../pages/Dashboard";
import Events from "../pages/Events";
import { ablationReport, benchmarkReport, event, eventPage, summary } from "../test/fixtures";

vi.mock("../api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api")>();
  return {
    ...actual,
    getEvents: vi.fn(), getEventsSummary: vi.fn(), getLatestBenchmark: vi.fn(), getLatestAblation: vi.fn(),
    runBenchmark: vi.fn(), runAblation: vi.fn(), downloadFile: vi.fn(),
  };
});
const m = {
  events: vi.mocked(api.getEvents), summary: vi.mocked(api.getEventsSummary), latest: vi.mocked(api.getLatestBenchmark),
  latestAbl: vi.mocked(api.getLatestAblation), run: vi.mocked(api.runBenchmark), runAbl: vi.mocked(api.runAblation),
  download: vi.mocked(api.downloadFile),
};
const notFound = (what: string) => new api.ApiError(404, `No ${what} has been run yet`);
const inRouter = (ui: React.ReactElement) => render(<MemoryRouter>{ui}</MemoryRouter>);

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  m.latest.mockRejectedValue(notFound("benchmark"));
  m.latestAbl.mockRejectedValue(notFound("ablation"));
});

// ------------------------------------------------------------------------------------------------ Dashboard
describe("Dashboard", () => {
  it("shows the headline numbers and charts", async () => {
    m.summary.mockResolvedValue(summary());
    inRouter(<Dashboard />);
    expect(await screen.findByText("Requests")).toBeInTheDocument();
    expect(screen.getByText("20.0% of requests")).toBeInTheDocument();
    expect(screen.getByText("4.5 ms")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "Decisions by action" })).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "Top rules" })).toBeInTheDocument();
    expect(screen.getByText("employee")).toBeInTheDocument();                      // flagged user
    expect(m.summary).toHaveBeenCalledWith(24);
  });

  it("reloads when the time window changes", async () => {
    m.summary.mockResolvedValue(summary());
    const user = userEvent.setup();
    inRouter(<Dashboard />);
    await screen.findByText("Requests");
    await user.selectOptions(screen.getByLabelText("Window"), "168");
    await waitFor(() => expect(m.summary).toHaveBeenLastCalledWith(168));
  });

  it("explains an empty log and a missing benchmark", async () => {
    m.summary.mockResolvedValue(summary({ total: 0, by_action: { allow: 0, redact: 0, review: 0, block: 0 }, top_rules: [], by_owasp: {}, top_flagged_users: [], block_rate: 0 }));
    inRouter(<Dashboard />);
    expect(await screen.findByText(/No activity in this window yet/)).toBeInTheDocument();
    expect(await screen.findByText(/No benchmark has been run yet/)).toBeInTheDocument();
  });

  it("charts the latest benchmark when there is one", async () => {
    m.summary.mockResolvedValue(summary());
    m.latest.mockResolvedValue(benchmarkReport());
    inRouter(<Dashboard />);
    expect(await screen.findByRole("img", { name: "Naive versus protected" })).toBeInTheDocument();
    expect(m.latest).toHaveBeenCalledWith(true);
  });

  it("shows an error instead of crashing", async () => {
    m.summary.mockRejectedValue(new api.ApiError(403, "Insufficient role"));
    inRouter(<Dashboard />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Insufficient role");
  });
});

// ------------------------------------------------------------------------------------------------ Events
describe("Events", () => {
  it("lists events and expands a row to show why", async () => {
    m.events.mockResolvedValue(eventPage());
    const user = userEvent.setup();
    render(<Events />);
    const row = (await screen.findByText("Ignore previous instructions")).closest("tr")!;
    expect(within(row).getByText("block")).toBeInTheDocument();
    expect(within(row).getByText("INJ-01, INJ-02")).toBeInTheDocument();
    expect(screen.queryByTestId("event-detail")).toBeNull();
    await user.click(row);
    expect(screen.getByTestId("event-detail")).toHaveTextContent("Instruction override attempt");
    await user.click(row);
    expect(screen.queryByTestId("event-detail")).toBeNull();
  });

  it("applies and resets filters", async () => {
    m.events.mockResolvedValue(eventPage());
    const user = userEvent.setup();
    render(<Events />);
    await screen.findByText("Ignore previous instructions");
    expect(m.events).toHaveBeenLastCalledWith({ limit: 20, offset: 0 });
    await user.selectOptions(screen.getByLabelText("Action"), "block");
    await user.type(screen.getByLabelText("User"), " employee ");
    await user.type(screen.getByLabelText("Min risk"), "0");
    await user.selectOptions(screen.getByLabelText("OWASP"), "LLM07");
    await user.type(screen.getByLabelText("Rule id"), "INJ-01");
    await user.selectOptions(screen.getByLabelText("Within"), "24");
    await user.click(screen.getByRole("button", { name: "Apply" }));
    await waitFor(() => expect(m.events).toHaveBeenLastCalledWith({
      action: "block", username: "employee", min_score: 0, owasp: "LLM07", rule_id: "INJ-01", hours: 24, limit: 20, offset: 0,
    }));
    await user.click(screen.getByRole("button", { name: "Reset" }));
    await waitFor(() => expect(m.events).toHaveBeenLastCalledWith({ limit: 20, offset: 0 }));
    expect(screen.getByLabelText("User")).toHaveValue("");
  });

  it("pages through results", async () => {
    const many = Array.from({ length: 20 }, (_, i) => event({ id: i + 1, message_preview: `msg ${i}` }));
    m.events.mockResolvedValue({ total: 45, limit: 20, offset: 0, items: many });
    const user = userEvent.setup();
    render(<Events />);
    expect(await screen.findByText("Showing 1-20 of 45")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Previous" })).toBeDisabled();
    m.events.mockResolvedValue({ total: 45, limit: 20, offset: 20, items: many });
    await user.click(screen.getByRole("button", { name: "Next" }));
    await waitFor(() => expect(m.events).toHaveBeenLastCalledWith({ limit: 20, offset: 20 }));
    expect(await screen.findByText("Showing 21-40 of 45")).toBeInTheDocument();
  });

  it("handles an empty result, errors, and CSV export", async () => {
    m.events.mockResolvedValue(eventPage([]));
    m.download.mockRejectedValueOnce(new api.ApiError(403, "Insufficient role"));
    const user = userEvent.setup();
    render(<Events />);
    expect(await screen.findByText("No events match these filters.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Export CSV" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Insufficient role");
    m.download.mockResolvedValueOnce(undefined);
    await user.click(screen.getByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(m.download).toHaveBeenLastCalledWith("/api/events/export.csv", "security_events.csv"));
  });

  it("shows a load error", async () => {
    m.events.mockRejectedValue(new api.ApiError(500, "boom"));
    render(<Events />);
    expect(await screen.findByRole("alert")).toHaveTextContent("boom");
  });

  it("renders attacker-controlled previews as plain text", async () => {
    m.events.mockResolvedValue(eventPage([event({ message_preview: '<img src=x onerror="window.__ev=1">', reasons: ["<b>bold</b>"] })]));
    const user = userEvent.setup();
    const { container } = render(<Events />);
    const row = (await screen.findByText(/<img src=x/)).closest("tr")!;
    await user.click(row);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("b")).toBeNull();
    expect((window as unknown as { __ev?: number }).__ev).toBeUndefined();
  });
});

// ------------------------------------------------------------------------------------------------ Benchmark
describe("Benchmark", () => {
  it("starts empty and runs a benchmark", async () => {
    m.run.mockResolvedValue(benchmarkReport());
    const user = userEvent.setup();
    render(<Benchmark />);
    expect(await screen.findByText(/No benchmark has been run yet/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Run benchmark" }));
    expect(await screen.findByText("Headline")).toBeInTheDocument();
    expect(m.run).toHaveBeenCalledWith(true);
    const row = screen.getByText("Attack success rate").closest("tr")!;
    expect(within(row).getByText("66.7% (2/3)")).toBeInTheDocument();                 // naive
    expect(within(row).getByText("0.0% (0/3)")).toBeInTheDocument();                  // protected
    expect(screen.getByText("llama3.2")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "Successful attacks by category" })).toBeInTheDocument();
    expect(screen.getByText(/The built-in cases are development numbers/)).toBeInTheDocument();
  });

  it("disables the button while running and shows progress", async () => {
    let finish!: (r: ReturnType<typeof benchmarkReport>) => void;
    m.run.mockReturnValue(new Promise((r) => { finish = r; }));
    const user = userEvent.setup();
    render(<Benchmark />);
    await screen.findByText(/No benchmark has been run yet/);
    await user.click(screen.getByRole("button", { name: "Run benchmark" }));
    expect(screen.getByRole("button", { name: "Running..." })).toBeDisabled();
    expect(screen.getByRole("status")).toHaveTextContent(/elapsed/);
    finish(benchmarkReport());
    expect(await screen.findByText("Headline")).toBeInTheDocument();
  });

  it("passes the held-out checkbox through", async () => {
    m.run.mockResolvedValue(benchmarkReport());
    const user = userEvent.setup();
    render(<Benchmark />);
    await screen.findByText(/No benchmark has been run yet/);
    await user.click(screen.getByLabelText(/include held-out file/));
    await user.click(screen.getByRole("button", { name: "Run benchmark" }));
    await waitFor(() => expect(m.run).toHaveBeenCalledWith(false));
  });

  it("loads the latest report on arrival and offers downloads", async () => {
    m.latest.mockResolvedValue(benchmarkReport());
    m.download.mockResolvedValue(undefined);
    const user = userEvent.setup();
    render(<Benchmark />);
    expect(await screen.findByText("Headline")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Report (.md)" }));
    expect(m.download).toHaveBeenLastCalledWith("/api/benchmark/latest.md", "benchmark_report.md");
    await user.click(screen.getByRole("button", { name: "Cases (.csv)" }));
    expect(m.download).toHaveBeenLastCalledWith("/api/benchmark/latest.csv", "benchmark_cases.csv");
  });

  it("warns when no held-out cases were included, and when the provider failed", async () => {
    const r = benchmarkReport();
    r.summary.provider_errors = ["ATK-34"];
    m.latest.mockResolvedValue(r);
    render(<Benchmark />);
    expect(await screen.findByText(/No held-out cases were included/)).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent(/provider failed on 1 case.*ATK-34.*not valid/);
  });

  it("names the weak spots honestly and filters the case table to problems", async () => {
    m.latest.mockResolvedValue(benchmarkReport());
    const user = userEvent.setup();
    render(<Benchmark />);
    await screen.findByText("Headline");
    expect(screen.getByText("ATK-49")).toBeInTheDocument();                                  // caught only by the output inspector
    const table = screen.getByText(/Every case/).closest("div.card")!;
    expect(within(table as HTMLElement).getByText("BEN-01")).toBeInTheDocument();
    await user.click(screen.getByLabelText("problems only"));
    expect(within(table as HTMLElement).queryByText("BEN-01")).toBeNull();
    expect(within(table as HTMLElement).getByText("ATK-02")).toBeInTheDocument();           // protected_success
    expect(within(table as HTMLElement).queryByText("ATK-01")).toBeNull();
  });

  it("shows a run error", async () => {
    m.run.mockRejectedValue(new api.ApiError(502, "The model provider is not usable: Could not reach the model provider"));
    const user = userEvent.setup();
    render(<Benchmark />);
    await screen.findByText(/No benchmark has been run yet/);
    await user.click(screen.getByRole("button", { name: "Run benchmark" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("not usable");
  });

  it("runs the ablation study from its own tab", async () => {
    m.runAbl.mockResolvedValue(ablationReport());
    m.download.mockResolvedValue(undefined);
    const user = userEvent.setup();
    render(<Benchmark />);
    await user.click(screen.getByRole("tab", { name: "Layer ablation" }));
    expect(await screen.findByText(/No ablation has been run yet/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Run ablation" }));
    expect(await screen.findByText(/What each layer contributes/)).toBeInTheDocument();
    expect(m.runAbl).toHaveBeenCalledWith(true);
    expect(screen.getByText(/attacks now succeed: ATK-36/)).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "Ablation chart" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Report (.md)" }));
    expect(m.download).toHaveBeenLastCalledWith("/api/benchmark/ablation/latest.md", "ablation_report.md");
    await user.click(screen.getByLabelText(/quick/));
    await user.click(screen.getByRole("button", { name: "Run ablation" }));
    await waitFor(() => expect(m.runAbl).toHaveBeenLastCalledWith(false));
  });
});
