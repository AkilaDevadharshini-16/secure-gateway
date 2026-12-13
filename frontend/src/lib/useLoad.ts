import { useCallback, useEffect, useRef, useState } from "react";

export interface Loaded<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  status: number | null;       // HTTP status of a failed request, if known
  reload: () => void;
}

/** Run an async loader when `deps` change; ignores answers that arrive after the component moved on. */
export function useLoad<T>(loader: () => Promise<T>, deps: unknown[]): Loaded<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  const latest = useRef(0);

  useEffect(() => {
    const id = ++latest.current;
    setLoading(true);
    loader()
      .then((d) => { if (id === latest.current) { setData(d); setError(null); setStatus(null); } })
      .catch((e: unknown) => {
        if (id !== latest.current) return;
        setData(null);
        setError(e instanceof Error ? e.message : "Request failed");
        setStatus(typeof (e as { status?: number })?.status === "number" ? (e as { status: number }).status : null);
      })
      .finally(() => { if (id === latest.current) setLoading(false); });
    return () => { latest.current++; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading, status, reload };
}
