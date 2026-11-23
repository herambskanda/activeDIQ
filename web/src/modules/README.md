# `src/modules`: screen modules

One directory per web module (`objects`, `helpdesk`, …), each registering its routes, palette
entries (`r.palette({ id, label, keywords, route })`) and search-result renderers
(`r.searchResults(type, renderer)`) through the `Registrar` in `src/app/modules.ts` (EP-15).
`collectContributions` returns them; start-up throws on a duplicate palette ID or result type and on
a palette entry whose route no module registered. ESLint (rule 8, `eslint/module-boundary.js`) resolves
every import against the importing file, so it bars `src/app` and `src/ds` from importing a module
and bars one module from importing another at any folder depth. Only `src/app/modules.gen.ts` names a
module (edited by hand until `tools/gen/modules` exists).

| Module      | Routes                        | Palette                                   | Reads                                                                                                                                                                 |
| ----------- | ----------------------------- | ----------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `directory` | `/directory/users`, `/search` | `directory.search-users` ("Search users") | `searchDirectory` (`POST /directory/search`) for both routes (T-1473 repointed `/directory/users` from `searchDirectoryUsers`; the old operation stays until T-1127b) |
| `reports`   | `/reports`, `/reports/*`      | none (its own `/` search)                 | `listReportDefinitions`, `getReportDefinition`, `createReportRun`, `getReportRun`, `cancelReportRun`, `retryReportRun`, `listReportRunRows`, `getReportRunRowDetail`  |

Routes end in `/*` for a prefix match (`matchRoute` in `src/app/modules.ts`: an exact path wins, then
the longest prefix). Screens move between routes with `navigate()` and read the URL with
`useLocation()` from `src/app/location.ts` (pushState plus a synthetic `popstate`, so back and
forward work); every report view (preset, period, columns, filters, sort, hidden-account choice) is in
the URL: `/reports/<id>?preset=&days=&cols=&f=col:op:value&svc=1&sort=&order=&row=`. `row` is the open
row of a change-history report (dataset `inventory.object_changes`: USR-06, GRP-05, CMP-03, CTC-02,
OU-02): it opens the docked `RowDetailPane` (`row-detail.tsx`) and is not part of the run key.
