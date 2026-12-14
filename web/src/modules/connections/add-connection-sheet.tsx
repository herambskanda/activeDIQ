import { type FormEvent, useRef, useState } from "react";

import { navigate } from "../../app/location";
import { Banner, Button, RadioCardGroup, SideSheet, TextInput } from "../../ds/components";
import { type ApiClient, createConnection, type Failure, failureOf, type Transport } from "./api";
import { t } from "./messages";
import { directoryPath } from "./paths";
import { needsStepUp, StepUpField, useStepUp } from "./step-up";

export function AddConnectionSheet({
  client,
  onClose,
}: {
  readonly client: ApiClient;
  readonly onClose: () => void;
}) {
  return (
    <SideSheet
      open
      onClose={onClose}
      title={t("add")}
      description={t("addDescription")}
      closeLabel={t("close")}
    >
      <AddForm client={client} />
    </SideSheet>
  );
}

function AddForm({ client }: { readonly client: ApiClient }) {
  const [name, setName] = useState("");
  const [transport, setTransport] = useState<Transport>("ldaps");
  const [missing, setMissing] = useState(false);
  const [failure, setFailure] = useState<Failure>();
  const [busy, setBusy] = useState(false);
  const stepUp = useStepUp(client);
  // One request ID per body: sending the same thing again answers the draft already created.
  const sent = useRef<{ body: string; key: string }>(undefined);

  const fieldError = (pointer: string) =>
    failure?.errors.find((e) => e.pointer === pointer)?.detail;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    const displayName = name.trim();
    setMissing(displayName === "");
    if (displayName === "") return;
    const body = JSON.stringify([displayName, transport]);
    if (sent.current?.body !== body) sent.current = { body, key: crypto.randomUUID() };
    const key = sent.current.key;
    setBusy(true);
    setFailure(undefined);
    try {
      const created = await stepUp.run(() =>
        createConnection(client, { kind: "ad_forest", displayName, transport }, key),
      );
      navigate(directoryPath(created.id));
    } catch (err) {
      if (!needsStepUp(err)) setFailure(failureOf(err));
      setBusy(false);
    }
  }

  return (
    <form className="cn-form" onSubmit={(e) => void submit(e)} noValidate>
      <TextInput
        label={t("nameLabel")}
        required
        maxLength={200}
        value={name}
        error={missing ? t("nameMissing") : fieldError("/displayName")}
        onChange={(e) => setName(e.target.value)}
      />
      <RadioCardGroup
        label={t("factTransport")}
        value={transport}
        onChange={(v) => v !== null && setTransport(v as Transport)}
        error={fieldError("/transport")}
        options={[
          { value: "ldaps", label: t("ldaps"), description: t("ldapsHint") },
          { value: "starttls", label: t("starttls"), description: t("starttlsHint") },
        ]}
      />
      <p className="diq-hint">{t("keytabNote")}</p>
      <StepUpField stepUp={stepUp} />
      {failure !== undefined && (
        <Banner tone="crit" title={failure.title}>
          {failure.detail}
        </Banner>
      )}
      <Button type="submit" variant="primary" loading={busy}>
        {t("createDraft")}
      </Button>
    </form>
  );
}
