/**
 * The text a directory object is linked and titled by. displayName is optional in a directory, so an
 * object without one shows its account name, then its name, then its DN: never an empty link.
 */
export function objectName(o: {
  displayName: string;
  samAccountName?: string | null | undefined;
  name?: string | null | undefined;
  distinguishedName?: string | null | undefined;
}): string {
  return o.displayName || o.samAccountName || o.name || o.distinguishedName || "";
}
