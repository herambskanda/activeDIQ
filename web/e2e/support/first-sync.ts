// Waits for the lab server's first directory sync (M1-F4 S2). The inventory fills by a start-up sync, so after boot
// the search answers 200 with an empty list for a while (search reads the synced inventory, T-1474). This reloads
// /directory/users?q=<sam> and reads the POST /api/v1/directory/search answer the page sent, every 2 s, until it
// lists the user, at most 90 s: the same bound as tools/fitness/host/hostcheck/p6.go (directoryRead). A failed
// search (non-200) stops the wait at once. On success the page returns to /directory/users with no query, so the
// next fill() of the search box sends a new request (the same text would send none).
import type { Page } from "@playwright/test";

export interface SearchBody {
  groups: { type: string; items: { samAccountName?: string }[] }[];
}

export interface FirstSyncOptions {
  intervalMs?: number; // default 2 000
  timeoutMs?: number; // default 90 000
}

export async function waitForFirstSync(
  page: Page,
  sam: string,
  { intervalMs = 2_000, timeoutMs = 90_000 }: FirstSyncOptions = {},
): Promise<SearchBody> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const answered = page.waitForResponse(
      (r) =>
        r.request().method() === "POST" &&
        new URL(r.url()).pathname.endsWith("/api/v1/directory/search") &&
        (r.request().postDataJSON() as { q?: string } | null)?.q === sam,
      { timeout: Math.max(1_000, deadline - Date.now()) },
    );
    await page.goto(`/directory/users?q=${encodeURIComponent(sam)}`);
    const res = await answered;
    const text = await res.text();
    if (res.status() !== 200) {
      throw new Error(
        `the directory search answered ${res.status()} while waiting for the first sync: ${text}`,
      );
    }
    const body = JSON.parse(text) as SearchBody;
    if (body.groups.some((g) => g.items.some((u) => u.samAccountName === sam))) {
      await page.goto("/directory/users");
      return body;
    }
    if (Date.now() + intervalMs > deadline) {
      throw new Error(`the directory search did not list ${sam} within ${timeoutMs} ms: ${text}`);
    }
    await page.waitForTimeout(intervalMs);
  }
}
