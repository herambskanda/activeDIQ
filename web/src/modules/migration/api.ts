// The migration module's whole contact with the API.
import { type createApiClient, unwrap } from "../../api/client";
import type { components } from "../../api/schema.gen";

export type ApiClient = ReturnType<typeof createApiClient>;
export type Item = components["schemas"]["MigrationFidelityItem"];
export type Counts = components["schemas"]["MigrationClassCounts"];

/** The contract's maxBodyBytes of createMigrationImport. */
export const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
export const PAGE_LIMIT = 200;

export function uploadCsv(client: ApiClient, file: Blob, signal: AbortSignal) {
  return unwrap(
    client.POST("/migration/imports", {
      // The generated type of a binary body is string; the file is sent as its raw bytes.
      body: file as unknown as string,
      bodySerializer: () => file,
      headers: { "Content-Type": "application/octet-stream" },
      signal,
    }),
  );
}

export function listFidelity(
  client: ApiClient,
  jobId: string,
  cursor: string | undefined,
  signal: AbortSignal,
) {
  return unwrap(
    client.GET("/migration/imports/{jobId}/fidelity", {
      params: {
        path: { jobId },
        query: { limit: PAGE_LIMIT, ...(cursor === undefined ? {} : { cursor }) },
      },
      signal,
    }),
  );
}

export async function getPermissions(client: ApiClient, signal: AbortSignal): Promise<string[]> {
  return (await unwrap(client.GET("/auth/session", { signal }))).permissions;
}
