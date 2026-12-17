import { useContext } from "react";

import "./home.css";
import { Card, Icon, Link, PageHeader, UnderDevelopment } from "../../ds/components";
import { ConsoleContext } from "../console-context";
import { t } from "../messages";

/** The console's start page: links to the pages that work, and the place for "Needs you". */
export function HomePage() {
  const { nav } = useContext(ConsoleContext);
  const links = nav.filter((n) => !n.underDevelopment && n.route !== "/");
  return (
    <div className="diq-page">
      <PageHeader title={t("overview")} subtitle={t("overviewSub")} />
      <div className="diq-home">
        <Card title={t("needsYou")}>
          <UnderDevelopment label={t("underDevelopment")}>
            <p>{t("needsYouBody")}</p>
          </UnderDevelopment>
        </Card>
        {links.length > 0 && (
          <Card title={t("goTo")} flush>
            <ul className="diq-home__links">
              {links.map((n) => (
                <li key={n.id}>
                  <Link to={n.route} className="diq-home__link">
                    {n.icon && <Icon name={n.icon} size={18} />}
                    <span>{n.label}</span>
                    <Icon name="chevronRight" size={14} />
                  </Link>
                </li>
              ))}
            </ul>
          </Card>
        )}
      </div>
    </div>
  );
}
