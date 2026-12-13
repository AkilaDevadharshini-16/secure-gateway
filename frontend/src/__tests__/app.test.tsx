import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as api from "../api";
import App from "../App";
import { AuthProvider } from "../auth";
import { protectedRes, summary } from "../test/fixtures";

const jsonResponse = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

let fetchMock: ReturnType<typeof vi.fn>;
beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  api.clearSession();
  window.location.hash = "";
});
afterEach(() => vi.unstubAllGlobals());

const renderApp = () => render(<AuthProvider><App /></AuthProvider>);
const signInAs = (username: string, role: string) => api.saveSession("tok", JSON.stringify({ username, role }));

describe("signing in", () => {
  it("sends unauthenticated visitors to the login page", async () => {
    window.location.hash = "#/events";
    renderApp();
    expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
    expect(window.location.hash).toBe("#/login");
  });

  it("signs in, lands on the chat page, and signs out again", async () => {
    fetchMock.mockResolvedValue(jsonResponse({ access_token: "tok", token_type: "bearer", username: "employee", role: "employee" }));
    const user = userEvent.setup();
    renderApp();
    await user.type(await screen.findByLabelText("Username"), "employee");
    await user.type(screen.getByLabelText("Password"), "secret");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("heading", { name: "Chat" })).toBeInTheDocument();
    expect(api.getToken()).toBe("tok");
    await user.click(screen.getByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
    expect(api.getToken()).toBeNull();
  });

  it("shows a wrong-password message and stays on the login page", async () => {
    fetchMock.mockResolvedValue(jsonResponse({ detail: "Incorrect username or password" }, 401));
    const user = userEvent.setup();
    renderApp();
    await user.type(await screen.findByLabelText("Username"), "employee");
    await user.type(screen.getByLabelText("Password"), "nope");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Incorrect username or password");
    expect(api.getToken()).toBeNull();
  });

  it("fills the username from a demo chip but never a password", async () => {
    const user = userEvent.setup();
    renderApp();
    await user.click(await screen.findByRole("button", { name: "hr" }));
    expect(screen.getByLabelText("Username")).toHaveValue("hr");
    expect(screen.getByLabelText("Password")).toHaveValue("");
  });
});

describe("roles", () => {
  it("shows employees only the chat page and bounces them from admin URLs", async () => {
    signInAs("employee", "employee");
    window.location.hash = "#/events";
    renderApp();
    expect(await screen.findByRole("heading", { name: "Chat" })).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Main" });
    expect(nav).toHaveTextContent("Chat");
    expect(nav).not.toHaveTextContent("Dashboard");
    expect(nav).not.toHaveTextContent("Security events");
    expect(nav).not.toHaveTextContent("Benchmark");
    expect(fetchMock).not.toHaveBeenCalled();                                    // no admin request was ever made
  });

  it("shows admins every page and loads the dashboard", async () => {
    signInAs("admin", "admin");
    fetchMock.mockImplementation((url: string) =>
      Promise.resolve(url.startsWith("/api/events/summary") ? jsonResponse(summary()) : jsonResponse({ detail: "none" }, 404)));
    window.location.hash = "#/dashboard";
    renderApp();
    expect(await screen.findByText("Requests", {}, { timeout: 5000 })).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Main" });
    for (const label of ["Chat", "Dashboard", "Security events", "Benchmark"]) expect(nav).toHaveTextContent(label);
  });
});

describe("expired sessions", () => {
  it("logs the user out when the server says the token is no longer valid", async () => {
    signInAs("employee", "employee");
    fetchMock.mockResolvedValue(jsonResponse({ detail: "Invalid or expired token" }, 401));
    const user = userEvent.setup();
    renderApp();
    await user.type(await screen.findByLabelText("Message"), "hello");
    await user.click(screen.getByRole("button", { name: "Send" }));
    expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
    expect(api.getToken()).toBeNull();
  });

  it("sends chat requests with the stored token", async () => {
    signInAs("employee", "employee");
    fetchMock.mockImplementation(() => Promise.resolve(jsonResponse(protectedRes())));
    const user = userEvent.setup();
    renderApp();
    await user.type(await screen.findByLabelText("Message"), "hello");
    await user.click(screen.getByRole("button", { name: "Send" }));
    await screen.findByText(/24 days/);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    const headers = new Headers((fetchMock.mock.calls[0][1] as RequestInit).headers);
    expect(headers.get("Authorization")).toBe("Bearer tok");
  });

  it("ignores a corrupted stored session", async () => {
    api.saveSession("tok", "{not json");
    renderApp();
    expect(await screen.findByRole("button", { name: "Sign in" })).toBeInTheDocument();
  });
});
