import { Link } from "./link";

export interface BreadcrumbItem {
  readonly label: string;
  /** A console path. The last item is the current page and has none. */
  readonly to?: string;
}

/** The trail to the current page. Items before the last are links; the last carries aria-current="page". */
export function Breadcrumb({
  label,
  items,
}: {
  readonly label: string;
  readonly items: readonly BreadcrumbItem[];
}) {
  return (
    <nav aria-label={label} className="diq-breadcrumb">
      <ol className="diq-breadcrumb__list">
        {items.map((item, i) => {
          const last = i === items.length - 1;
          return (
            <li key={`${i}:${item.label}`} className="diq-breadcrumb__item">
              {last || item.to === undefined ? (
                <span {...(last ? { "aria-current": "page" as const } : {})}>{item.label}</span>
              ) : (
                <Link to={item.to}>{item.label}</Link>
              )}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
