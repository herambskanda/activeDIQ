import type { ReactNode } from "react";

import { Icon } from "./icon";

export interface UnderDevelopmentProps {
  /** The marker's text ("Under development"), from the caller's message catalogue. */
  readonly label: string;
  /** What the page or panel will do. No sample data and no controls. */
  readonly children?: ReactNode;
}

/** The panel that stands where a page, or part of one, is planned but not built. */
export function UnderDevelopment({ label, children }: UnderDevelopmentProps) {
  return (
    <div className="diq-underdev">
      <p className="diq-underdev__label">
        <Icon name="info" size={14} />
        {label}
      </p>
      {children}
    </div>
  );
}
