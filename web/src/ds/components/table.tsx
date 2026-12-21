import { useId, type ReactNode } from "react";

export interface Column<Row> {
  readonly key: string;
  readonly header: string;
  /** The first column's cells render as row headers (th scope=row). */
  readonly rowHeader?: boolean;
  readonly mono?: boolean;
  /** Long prose (reasons, details): wrap instead of truncating. Use sparingly; truncation is the default. */
  readonly wrap?: boolean;
  readonly cell: (row: Row) => ReactNode;
  /** Plain text for the cell's title when the content is truncated. */
  readonly title?: (row: Row) => string;
  /** A second line under the cell (the logon name under a display name, the OU under a name): smaller, secondary colour, still truncated. */
  readonly sub?: (row: Row) => ReactNode;
}

export interface TableProps<Row> {
  /** Accessible name; visually hidden. */
  readonly caption: string;
  readonly columns: readonly Column<Row>[];
  readonly rows: readonly Row[];
  readonly rowKey: (row: Row) => string;
}

/**
 * A read-only data table: sticky header, density from --diq-row, truncation with the full text in a title.
 * The wrapper scrolls, so it is a focusable region named by the caption (keyboard users can scroll it).
 */
export function Table<Row>({ caption, columns, rows, rowKey }: TableProps<Row>) {
  const captionId = useId();
  return (
    <div className="diq-table-wrap" role="region" tabIndex={0} aria-labelledby={captionId}>
      <table className="diq-table">
        <caption id={captionId} className="diq-sr-only">
          {caption}
        </caption>
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.key} scope="col">
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={rowKey(r)}>
              {columns.map((c) => {
                const props = {
                  className:
                    [
                      c.mono ? "diq-mono" : "",
                      c.wrap ? "diq-table__wrap" : "",
                      c.sub ? "diq-table__two" : "",
                    ]
                      .filter(Boolean)
                      .join(" ") || undefined,
                  title: c.title?.(r),
                };
                return c.rowHeader ? (
                  <th key={c.key} scope="row" {...props}>
                    {c.cell(r)}
                    {c.sub && <span className="diq-table__sub">{c.sub(r)}</span>}
                  </th>
                ) : (
                  <td key={c.key} {...props}>
                    {c.cell(r)}
                    {c.sub && <span className="diq-table__sub">{c.sub(r)}</span>}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
