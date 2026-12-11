import { useLocation } from "../../app/location";
import { ConnectionDetail } from "./connection-detail";
import { DIRECTORIES_PATH } from "./connections-page";

/** `/settings/directories/{id}`. Keyed by id, so nothing held for one directory reaches another. */
export function DirectoryRoute() {
  const { pathname } = useLocation();
  const id = decodeURIComponent(pathname.slice(DIRECTORIES_PATH.length + 1));
  return <ConnectionDetail key={id} id={id} />;
}
