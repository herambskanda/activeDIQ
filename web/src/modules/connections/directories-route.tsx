import { useLocation } from "../../app/location";
import { ConnectionDetail } from "./connection-detail";
import { DIRECTORIES_PATH } from "./paths";

/** `/settings/directories/{id}`. Keyed by id, so nothing held for one directory reaches another. */
export function DirectoryRoute() {
  const { pathname } = useLocation();
  const raw = pathname.slice(DIRECTORIES_PATH.length + 1);
  // A malformed escape is an unknown directory, not a crash.
  let id = raw;
  try {
    id = decodeURIComponent(raw);
  } catch {
    // keep the raw text; the API answers "not found"
  }
  return <ConnectionDetail key={id} id={id} />;
}
