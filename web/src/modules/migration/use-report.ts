import { useEffect, useRef, useState } from "react";

import { type ApiClient, type Counts, type Item, listFidelity } from "./api";
import { loadFailure } from "./model";

export interface Report {
  readonly jobId: string;
  readonly items: readonly Item[];
  readonly counts?: Counts;
  readonly loading: boolean;
  readonly failure?: ReturnType<typeof loadFailure>;
}

const start = (jobId: string): Report => ({ jobId, items: [], loading: true });

/** Reads every page of one import's report. A retry resumes at the page that failed. */
export function useReport(client: ApiClient, jobId: string) {
  const [state, setState] = useState<Report>(() => start(jobId));
  const [attempt, setAttempt] = useState(0);
  const progress = useRef<{ jobId: string; items: Item[]; counts?: Counts; cursor?: string }>({
    jobId: "",
    items: [],
  });

  useEffect(() => {
    if (jobId === "") return;
    if (progress.current.jobId !== jobId) progress.current = { jobId, items: [] };
    const p = progress.current;
    const c = new AbortController();
    const publish = (rest: Pick<Report, "loading" | "failure">) =>
      setState({ jobId, items: p.items, ...(p.counts ? { counts: p.counts } : {}), ...rest });
    publish({ loading: true });
    void (async () => {
      try {
        for (;;) {
          const page = await listFidelity(client, jobId, p.cursor, c.signal);
          if (c.signal.aborted) return;
          p.items = [...p.items, ...page.items];
          p.counts = page.counts;
          const next = page.page.nextCursor;
          if (!next) break;
          p.cursor = next;
          publish({ loading: true });
        }
        publish({ loading: false });
      } catch (e) {
        if (!c.signal.aborted) publish({ loading: false, failure: loadFailure(e) });
      }
    })();
    return () => c.abort();
  }, [client, jobId, attempt]);

  return {
    report: state.jobId === jobId ? state : start(jobId),
    retry: () => setAttempt((n) => n + 1),
  };
}
