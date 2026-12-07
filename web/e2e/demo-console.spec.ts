// The hand-run M1 demo (T-1350): a person boots the REAL lab-built server against dc1 and drives the console by hand.
// Today only Playwright could sign in (there is no passkey registration ceremony yet, T-0573), so this file is the
// sign-in a person can use: it opens a visible Chromium on the build host, makes a throw-away console account with a
// passkey held by a virtual authenticator, types the account name and password into the sign-in screen (nothing is
// printed), and stops at "Use a security key". The person clicks it, types `lab-user-01` and sees the real user.
// The spec then waits until the person closes the window; closing it ends the run.
//
// Runs only when ADIQ_DEMO=1 and ADIQ_BASE_URL are set; the section "M1 live demo" of factory/demos/M1/script.md has the
// commands. Inputs, all environment, none committed (boot-lab-server.sh's env file sets the ADIQ_* and ACTIVEDIQ_* ones):
//   ADIQ_BASE_URL / ADIQ_E2E_SERVER_BIN / ADIQ_E2E_CA / ACTIVEDIQ_*   see webauthn-sign-in.spec.ts
//   ADIQ_E2E_USER_SAM      the user the person will look for (default lab-user-01); only used by the scripted run
//   ADIQ_DEMO_SCRIPTED=1   proof run: the spec does the person's two steps itself (click the key, type the name), records
//                          a video and screenshots into ADIQ_E2E_EVIDENCE_DIR, asserts the real user, and exits
import { randomBytes } from "node:crypto";

import { expect, test } from "@playwright/test";

import { waitForFirstSync } from "./support/first-sync";
import { addPasskey, createLocalAccount, newPasskey } from "./support/lab-server";
import { pinnedSpkiArgs } from "./support/pinned-tls";
import { holdCredential, virtualAuthenticator } from "./support/virtual-authenticator";

const base = process.env["ADIQ_BASE_URL"];
const sam = process.env["ADIQ_E2E_USER_SAM"] ?? "lab-user-01";
const scripted = process.env["ADIQ_DEMO_SCRIPTED"] === "1";
const evidence = process.env["ADIQ_E2E_EVIDENCE_DIR"] ?? "../factory/demos/evidence/T-1350";

test.skip(
  !base || process.env["ADIQ_DEMO"] !== "1",
  "set ADIQ_DEMO=1 and ADIQ_BASE_URL (see factory/demos/M1/script.md)",
);
test.use({
  headless: false, // a person has to see it; the scripted proof runs it under xvfb-run
  viewport: { width: 1280, height: 720 },
  video: scripted ? { mode: "on", size: { width: 1280, height: 720 } } : "off",
  launchOptions: { args: pinnedSpkiArgs(process.env["ADIQ_E2E_CA"]) },
});

test("hand-run demo: sign in with the lab passkey, find the real user", async ({
  page,
  context,
}) => {
  test.setTimeout(scripted ? 150_000 : 0); // sign-in plus the first-sync wait (at most 90 s); a person takes as long as they like
  const key = newPasskey();
  const acct = await createLocalAccount(`demo-${randomBytes(4).toString("hex")}`);
  await addPasskey(acct.id, key, "demo passkey");
  const { cdp, authenticatorId } = await virtualAuthenticator(context, page, {
    isUserVerified: true,
  });
  await holdCredential(cdp, authenticatorId, key, new URL(base ?? "").hostname);

  await page.goto("/directory/users"); // signed out: the console sends us to sign-in
  await page.getByLabel("Account name").fill(acct.username);
  await page.getByLabel("Password").fill(acct.password);
  // Chromium aborts an in-flight request with net::ERR_NETWORK_CHANGED when the host's interfaces change (the boot just
  // started a Docker container on a shared host; see webauthn-sign-in.spec.ts). The console then says "Can't reach the
  // server" and a person would click Continue again; so does this, only while that alert is showing, at most 3 times.
  const useKey = page.getByRole("button", { name: "Use a security key" });
  for (let attempt = 1; attempt <= 3; attempt++) {
    await page.getByRole("button", { name: "Continue" }).click();
    if (
      await useKey.waitFor({ timeout: 5_000 }).then(
        () => true,
        () => false,
      )
    )
      break;
    await expect(page.getByText("Can't reach the server")).toBeVisible(); // any other failure is a real one
  }
  await expect(useKey).toBeVisible();

  if (!scripted) {
    console.log(`\nThe window is open and signed in as ${acct.username}, up to the key step.`);
    console.log(
      `Click "Use a security key", then type ${sam} in the search box. Close the window to stop.\n`,
    );
    await page.waitForEvent("close", { timeout: 0 });
    return;
  }

  // The person's steps, done by the spec: click the key, then type the name.
  await page.screenshot({ path: `${evidence}/1-key-step.png` });
  await useKey.click();
  await expect(page).toHaveURL(/\/directory\/users/);
  const box = page.getByRole("searchbox", { name: "Search users" });
  await expect(box).toBeVisible();
  await page.screenshot({ path: `${evidence}/2-console.png` });
  // The search reads the synced inventory, which the start-up sync fills: wait (at most 90 s) until it lists the user.
  await waitForFirstSync(page, sam);
  const answered = page.waitForResponse(
    (r) =>
      r.request().method() === "POST" &&
      new URL(r.url()).pathname.endsWith("/api/v1/directory/search") &&
      (r.request().postDataJSON() as { q?: string }).q === sam,
  );
  await box.fill(sam);
  const res = await answered;
  expect(res.status()).toBe(200);
  const body = (await res.json()) as {
    groups: { items: { samAccountName?: string; objectGuid?: string }[] }[];
  };
  const hit = body.groups.flatMap((g) => g.items).filter((u) => u.samAccountName === sam);
  expect(hit).toHaveLength(1);
  const row = page.getByRole("row", { name: new RegExp(sam) });
  await expect(row).toBeVisible();
  await page.screenshot({ path: `${evidence}/3-found.png` });
  await page.close(); // flushes the recording
  await page.video()?.saveAs(`${evidence}/demo-run.webm`);
});
