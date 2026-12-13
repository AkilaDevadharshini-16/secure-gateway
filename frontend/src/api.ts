import type {
  AblationReport, BenchmarkReport, EventFilters, EventPage, EventsSummary, LoginResponse,
  NaiveChatResponse, ProtectedChatResponse,
} from "./types";

const TOKEN_KEY = "scg_token";
const USER_KEY = "scg_user";

// sessionStorage (cleared when the tab closes). Falls back to memory where storage is unavailable.
const memory: Record<string, string> = {};
function store(): Storage | null {
  try {
    return typeof sessionStorage !== "undefined" ? sessionStorage : null;
  } catch {
    return null;
  }
}
export function readStored(key: string): string | null {
  const s = store();
  try {
    return s ? s.getItem(key) : (memory[key] ?? null);
  } catch {
    return memory[key] ?? null;
  }
}
function writeStored(key: string, value: string | null): void {
  const s = store();
  try {
    if (s) {
      if (value === null) s.removeItem(key);
      else s.setItem(key, value);
      return;
    }
  } catch {
    /* fall through to memory */
  }
  if (value === null) delete memory[key];
  else memory[key] = value;
}

export const getToken = () => readStored(TOKEN_KEY);
export const getStoredUser = () => readStored(USER_KEY);
export function saveSession(token: string, userJson: string): void {
  writeStored(TOKEN_KEY, token);
  writeStored(USER_KEY, userJson);
}
export function clearSession(): void {
  writeStored(TOKEN_KEY, null);
  writeStored(USER_KEY, null);
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

let unauthorizedHandler: (() => void) | null = null;
export function setUnauthorizedHandler(fn: (() => void) | null): void {
  unauthorizedHandler = fn;
}

const base = (): string => (import.meta.env.VITE_API_BASE as string | undefined) ?? "";

async function errorMessage(res: Response): Promise<string> {
  try {
    const body = await res.json();
    const detail = body?.detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) return detail.map((d: { msg?: string }) => d?.msg ?? "invalid input").join("; ");
  } catch {
    /* not JSON */
  }
  return res.statusText || `HTTP ${res.status}`;
}

async function send(path: string, init: RequestInit = {}): Promise<Response> {
  const token = getToken();
  const headers = new Headers(init.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const res = await fetch(base() + path, { ...init, headers });
  if (res.status === 401 && token) unauthorizedHandler?.();
  if (!res.ok) throw new ApiError(res.status, await errorMessage(res));
  return res;
}

async function json<T>(path: string, init?: RequestInit): Promise<T> {
  return (await send(path, init)).json() as Promise<T>;
}

function postJson<T>(path: string, body: unknown): Promise<T> {
  return json<T>(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
}

function query(params: Record<string, string | number | boolean | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") q.set(k, String(v));
  const s = q.toString();
  return s ? `?${s}` : "";
}

// ------------------------------------------------------------------ auth
export async function login(username: string, password: string): Promise<LoginResponse> {
  const res = await fetch(base() + "/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ username, password }),
  });
  if (!res.ok) throw new ApiError(res.status, res.status === 401 ? "Incorrect username or password" : await errorMessage(res));
  return res.json() as Promise<LoginResponse>;
}

// ------------------------------------------------------------------ chat
export const chatProtected = (message: string, sessionId: number | null) =>
  postJson<ProtectedChatResponse>("/api/chat", { message, session_id: sessionId });
export const chatNaive = (message: string, sessionId: number | null) =>
  postJson<NaiveChatResponse>("/api/chat/naive", { message, session_id: sessionId });

// ------------------------------------------------------------------ events (admin)
export const getEvents = (f: EventFilters) => json<EventPage>("/api/events" + query({ ...f }));
export const getEventsSummary = (hours: number) => json<EventsSummary>("/api/events/summary" + query({ hours }));

// ------------------------------------------------------------------ benchmark (admin)
export const runBenchmark = (includeExtra: boolean) =>
  json<BenchmarkReport>("/api/benchmark/run" + query({ include_extra: includeExtra }), { method: "POST" });
export const getLatestBenchmark = (summaryOnly = false) =>
  json<BenchmarkReport>("/api/benchmark/latest" + query({ summary_only: summaryOnly || undefined }));
export const runAblation = (quick: boolean) =>
  json<AblationReport>("/api/benchmark/ablation" + query({ quick }), { method: "POST" });
export const getLatestAblation = () => json<AblationReport>("/api/benchmark/ablation/latest");

/** Download a protected file (the token must travel in a header, so a plain link will not work). */
export async function downloadFile(path: string, filename: string): Promise<void> {
  const blob = await (await send(path)).blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}
