// The one-time connector token (A7, A10). Security rules of this file: the token lives only in the
// state of `TokenBody`, which is unmounted on every way out (button, Escape, scrim, navigation,
// pagehide). It is never put in storage, the URL, a log, a module variable or a cache, and no read
// returns it again. The request is made with `cache: "no-store"`.
import { useEffect, useState } from "react";
import { flushSync } from "react-dom";

import { formatDateTime } from "../../app/i18n";
import { Banner, Button, SideSheet } from "../../ds/components";
import {
  type ApiClient,
  type ConnectorToken,
  type Failure,
  failureOf,
  issueConnectorToken,
} from "./api";
import { t } from "./messages";
import { needsStepUp, StepUpField, useStepUp } from "./step-up";

export function TokenPanel({
  client,
  connectionId,
  onClose,
}: {
  readonly client: ApiClient;
  readonly connectionId: string;
  readonly onClose: () => void;
}) {
  // A page kept in the back/forward cache must not come back still showing the token.
  useEffect(() => {
    // Flushed so the token is out of the DOM before the browser snapshots the page.
    const close = () => flushSync(onClose);
    window.addEventListener("pagehide", close);
    return () => window.removeEventListener("pagehide", close);
  }, [onClose]);
  return (
    <SideSheet
      open
      onClose={onClose}
      title={t("tokenTitle")}
      description={t("tokenDescription")}
      closeLabel={t("close")}
    >
      <TokenBody client={client} connectionId={connectionId} onClose={onClose} />
    </SideSheet>
  );
}

function TokenBody({
  client,
  connectionId,
  onClose,
}: {
  readonly client: ApiClient;
  readonly connectionId: string;
  readonly onClose: () => void;
}) {
  const [issued, setIssued] = useState<ConnectorToken>();
  const [failure, setFailure] = useState<Failure>();
  const [busy, setBusy] = useState(false);
  const stepUp = useStepUp(client);

  async function issue() {
    if (busy) return;
    setBusy(true);
    setFailure(undefined);
    try {
      // A new request ID each time: the server can never show an earlier token again.
      setIssued(
        await stepUp.run(() => issueConnectorToken(client, connectionId, crypto.randomUUID())),
      );
    } catch (err) {
      if (!needsStepUp(err)) setFailure(failureOf(err));
    }
    setBusy(false);
  }

  if (issued !== undefined) return <Issued token={issued} onDone={onClose} />;
  return (
    <form
      className="cn-form"
      onSubmit={(e) => {
        e.preventDefault();
        void issue();
      }}
    >
      <p>{t("tokenExplain")}</p>
      <StepUpField stepUp={stepUp} />
      {failure !== undefined && (
        <Banner tone="crit" title={failure.title}>
          {failure.detail}
        </Banner>
      )}
      <Button type="submit" variant="primary" loading={busy}>
        {t("tokenIssue")}
      </Button>
    </form>
  );
}

function Issued({
  token,
  onDone,
}: {
  readonly token: ConnectorToken;
  readonly onDone: () => void;
}) {
  const [copied, setCopied] = useState<"yes" | "failed">();
  // Absent outside a secure context; the button is then not offered.
  const clipboard: Clipboard | undefined = navigator.clipboard;
  return (
    <div className="cn-form">
      <Banner tone="warn">{t("tokenOnce")}</Banner>
      <code className="cn-token diq-mono">{token.token}</code>
      <p>{t("tokenExpires", { at: formatDateTime(token.expiresAt) })}</p>
      <p className="diq-hint">{t("tokenUse")}</p>
      {copied !== undefined && (
        <p role="status">{copied === "yes" ? t("tokenCopied") : t("tokenCopyFailed")}</p>
      )}
      <div className="cn-actions">
        {clipboard !== undefined && (
          <Button
            autoFocus
            onClick={() => {
              clipboard.writeText(token.token).then(
                () => setCopied("yes"),
                () => setCopied("failed"),
              );
            }}
          >
            {t("tokenCopy")}
          </Button>
        )}
        <Button variant="primary" onClick={onDone}>
          {t("tokenStored")}
        </Button>
      </div>
    </div>
  );
}
