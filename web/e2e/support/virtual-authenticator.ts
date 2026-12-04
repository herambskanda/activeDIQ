// Test code only. A Chromium virtual authenticator (DevTools WebAuthn domain: CTAP2, internal transport, resident
// keys, user verification on) and the call that hands it a credential. Shared by the sign-in suite
// (webauthn-sign-in.spec.ts, T-0855) and the hand-run demo (demo-console.spec.ts, T-1350).
import type { BrowserContext, CDPSession, Page } from "@playwright/test";
import type { KeyObject } from "node:crypto";

import type { Passkey } from "./lab-server";

export async function virtualAuthenticator(
  context: BrowserContext,
  page: Page,
  opts: { isUserVerified: boolean },
): Promise<{ cdp: CDPSession; authenticatorId: string }> {
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: opts.isUserVerified,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, authenticatorId };
}

/** Puts the key's private half into the authenticator, as a registered credential for the relying party `rpId`. */
export async function holdCredential(
  cdp: CDPSession,
  authenticatorId: string,
  key: Passkey,
  rpId: string,
  privateKey: KeyObject = key.privateKey,
): Promise<void> {
  await cdp.send("WebAuthn.addCredential", {
    authenticatorId,
    credential: {
      credentialId: key.credentialId.toString("base64"),
      isResidentCredential: true,
      rpId,
      privateKey: privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
      userHandle: key.userHandle.toString("base64"),
      signCount: 0,
    },
  });
}
