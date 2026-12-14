import { useEffect, useState } from "react";

import { type ApiClient, getDefinition } from "./api";

/**
 * The names of the reports behind some definition IDs, for screens that hold only the ID. An ID is
 * absent while it is being read; one that cannot be read maps to itself, so a row is never blank.
 */
export function useReportNames(
  client: ApiClient,
  ids: readonly string[],
): ReadonlyMap<string, string> {
  const [names, setNames] = useState<ReadonlyMap<string, string>>(new Map());
  const key = [...new Set(ids)].sort().join("\n");
  useEffect(() => {
    if (key === "") return;
    const c = new AbortController();
    for (const id of key.split("\n")) {
      const set = (name: string) => {
        if (!c.signal.aborted) setNames((m) => new Map(m).set(id, name));
      };
      getDefinition(client, id, c.signal).then(
        (d) => set(d.name),
        () => set(id),
      );
    }
    return () => c.abort();
  }, [client, key]);
  return names;
}
