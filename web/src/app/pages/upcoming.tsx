import { PageHeader, UnderDevelopment } from "../../ds/components";
import { t } from "../messages";

export interface UpcomingPageProps {
  readonly title: string;
  readonly subtitle: string;
  /** The section the page belongs to, shown first in the breadcrumb. */
  readonly section?: string;
}

/** A planned page: its title, what it will do, and the mark that it is not built. */
export function UpcomingPage({ title, subtitle, section }: UpcomingPageProps) {
  return (
    <div className="diq-page">
      <PageHeader
        title={title}
        subtitle={subtitle}
        {...(section
          ? {
              breadcrumb: {
                label: t("breadcrumb"),
                items: [{ label: section }, { label: title }],
              },
            }
          : {})}
      />
      <UnderDevelopment label={t("underDevelopment")}>
        <p>{t("notBuilt")}</p>
      </UnderDevelopment>
    </div>
  );
}
