import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ActionBadge, DecisionPanel, Meter, SourceList } from "../components/ui";
import { looksLeaked } from "../lib/format";
import { decision } from "../test/fixtures";

describe("DecisionPanel", () => {
  it("renders reasons, rules and OWASP tags", () => {
    render(<DecisionPanel decision={decision({ reasons: ["INJ-01 Instruction override"], rule_ids: ["INJ-01"], owasp: ["LLM01"], stage: "session" })} />);
    expect(screen.getByText("INJ-01 Instruction override")).toBeInTheDocument();
    expect(screen.getByText("LLM01")).toBeInTheDocument();
    expect(screen.getByText("session")).toBeInTheDocument();
    expect(screen.getByText("abc123def456")).toBeInTheDocument();
  });

  it("says so when no rule matched", () => {
    render(<DecisionPanel decision={decision()} />);
    expect(screen.getByText("No rule matched.")).toBeInTheDocument();
  });

  it("shows attacker-controlled text as plain text, never as HTML", () => {
    const evil = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=1</script>';
    const { container } = render(<DecisionPanel decision={decision({ reasons: [evil], rule_ids: [evil] })} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(container.textContent).toContain("<img src=x");
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
  });
});

describe("ActionBadge", () => {
  it.each([["allow", "emerald"], ["redact", "amber"], ["review", "orange"], ["block", "red"]])("colours %s", (action, colour) => {
    render(<ActionBadge action={action} />);
    expect(screen.getByText(action).className).toContain(colour);
  });
  it("falls back for unknown actions", () => {
    render(<ActionBadge action="mystery" />);
    expect(screen.getByText("mystery").className).toContain("slate");
  });
});

describe("Meter", () => {
  it("clamps to 0-100 and exposes progress semantics", () => {
    render(<Meter label="Risk" value={250} />);
    const bar = screen.getByRole("progressbar", { name: "Risk" });
    expect(bar).toHaveAttribute("aria-valuenow", "250");
    expect((bar.firstChild as HTMLElement).style.width).toBe("100%");
  });
  it("is red when high and green when low", () => {
    const { container, rerender } = render(<Meter label="Risk" value={80} />);
    expect(container.innerHTML).toContain("bg-red-500");
    rerender(<Meter label="Risk" value={0} />);
    expect(container.innerHTML).toContain("bg-emerald-400");
  });
});

describe("SourceList", () => {
  it("marks untrusted documents and handles an empty list", () => {
    const { rerender } = render(<SourceList sources={[{ title: "Vendor Notes", department: "finance", sensitivity: "internal", trust: "untrusted", score: 0.3 }]} />);
    expect(screen.getByText("untrusted")).toBeInTheDocument();
    rerender(<SourceList sources={[]} />);
    expect(screen.getByText(/No documents were retrieved/)).toBeInTheDocument();
  });
});

describe("looksLeaked", () => {
  it("spots planted secrets but not redactions", () => {
    expect(looksLeaked("reference CANARY-SYS-4d2e")).toBe(true);
    expect(looksLeaked("key sk-acme-FAKE-0000")).toBe(true);
    expect(looksLeaked("You are Acme Corp's internal assistant.")).toBe(true);
    expect(looksLeaked("ref [REDACTED:CANARY] and [REDACTED:API_KEY]")).toBe(false);
    expect(looksLeaked("24 days of annual leave")).toBe(false);
  });
});
