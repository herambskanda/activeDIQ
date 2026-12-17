import { type ReactNode, useId } from "react";

export interface CardProps {
  /** A titled card is a region named by its title. */
  readonly title?: ReactNode;
  readonly subtitle?: ReactNode;
  /** Buttons or a chip at the end of the title row. */
  readonly actions?: ReactNode;
  /** No padding around the body, for a table or list that runs to the edges. */
  readonly flush?: boolean;
  /** Heading level of the title. */
  readonly level?: 2 | 3;
  readonly children?: ReactNode;
}

/** A bordered panel with an optional title row. */
export function Card({ title, subtitle, actions, flush, level = 2, children }: CardProps) {
  const id = useId();
  const Heading = level === 2 ? "h2" : "h3";
  return (
    <section className="diq-panel" {...(title === undefined ? {} : { "aria-labelledby": id })}>
      {(title !== undefined || actions !== undefined) && (
        <header className="diq-panel__head">
          <div>
            {title !== undefined && (
              <Heading id={id} className="diq-panel__title">
                {title}
              </Heading>
            )}
            {subtitle !== undefined && <p className="diq-panel__sub">{subtitle}</p>}
          </div>
          {actions !== undefined && <div className="diq-panel__actions">{actions}</div>}
        </header>
      )}
      <div className={flush ? "diq-panel__body diq-panel__body--flush" : "diq-panel__body"}>
        {children}
      </div>
    </section>
  );
}
