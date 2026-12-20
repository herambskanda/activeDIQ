# `src/modules`: screen modules

One directory per web module (`objects`, `helpdesk`, …), each registering its routes, palette
entries (`r.palette({ id, label, keywords, route })`) and search-result renderers
(`r.searchResults(type, renderer)`) through the `Registrar` in `src/app/modules.ts` (EP-15).
`collectContributions` returns them; start-up throws on a duplicate palette ID or result type and on
a palette entry whose route no module registered. ESLint (rule 8, `eslint/module-boundary.js`) resolves
every import against the importing file, so it bars `src/app` and `src/ds` from importing a module
and bars one module from importing another at any folder depth. Only `src/app/modules.gen.ts` names a
module (edited by hand until `tools/gen/modules` exists).

| Module        | Routes                                                   | Palette                                        | Reads                                                                                                                                                                                                                  |
| ------------- | -------------------------------------------------------- | ---------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `directory`   | `/directory/users`, `/search`                            | `directory.search-users` ("Search users")      | `searchDirectory` (`POST /directory/search`) for both routes (the old `searchDirectoryUsers` is deleted, T-1474)                                                                                                       |
| `reports`     | `/reports`, `/reports/*`                                 | none (its own `/` search)                      | `listReportDefinitions`, `getReportDefinition`, `createReportRun`, `getReportRun`, `cancelReportRun`, `retryReportRun`, `listReportRunRows`, `getReportRunRowDetail`                                                   |
| `connections` | `/settings/directories`, `/settings/directories/*`       | `connections.list` ("Directory connections")   | `listConnectionHealth`, `listConnections`, `getConnection`, `createConnection`, `verifyConnection`, `activateConnection`, `issueConnectorToken`                                                                        |
| `settings`    | `/settings/mail`                                         | `settings.mail` ("Mail settings")              | `getNotifySettings`, `updateNotifySettings`, `setNotifyCredentials`, `getSessionInfo`, `reverifyStepUp`                                                                                                                |
| `workflow`    | `/requests`, `/requests/*` (not yet in `modules.gen.ts`) | `workflow.requests` ("Approvals and requests") | none yet: a local `WorkflowApi` seam (`modules/workflow/types.ts`) answers "unavailable" until the generated client from `api/openapi/modules/workflow.yaml` is wired in; `NavEntry.badge` carries the Needs-you count |
| `migration`   | `/migration` (`?job=&show=`)                             | none                                           | `createMigrationImport`, `listMigrationFidelity`, `/auth/session`                                                                                                                                                      |

Routes end in `/*` for a prefix match (`matchRoute` in `src/app/modules.ts`: an exact path wins, then
the longest prefix). Screens move between routes with `navigate()` and read the URL with
`useLocation()` from `src/app/location.ts` (pushState plus a synthetic `popstate`, so back and
forward work); every report view (preset, period, columns, filters, sort, hidden-account choice) is in
the URL: `/reports/<id>?preset=&days=&cols=&f=col:op:value&svc=1&sort=&order=&row=`. `row` is the open
row of a change-history report (dataset `inventory.object_changes`: USR-06, GRP-05, CMP-03, CTC-02,
OU-02): it opens the docked `RowDetailPane` (`row-detail.tsx`) and is not part of the run key. The pane is
switched off by `ROW_DETAIL_ENABLED` in `reports/model.ts` until T-2551 ships the row-detail read: while off,
the first column is plain text and `?row=` is ignored and dropped on the next navigation.

## Text and localisation (ADM-007)

A module carries no user-visible literal. Its text lives in `messages.ts`
(`defineCatalogue("<id>", { key: "English text with {placeholders}" })`; `export const t = translator(catalogue)`),
and screens call `t("key", { values })`. Plurals, numbers and dates are ICU in the message
(`{n, plural, one {# user} other {# users}}`, `{n, number}`, `{d, date}`) or come from
`formatNumber` / `formatDateTime` in `src/app/i18n`; never `toLocaleString("en")`. Messages that
wrap a React element are split around it (see `staleSourceBefore` / `staleSourceAfter`). Lists and
tables that need labels build them in a function called at render, not in a module constant, so they
follow the locale. `npm run lint` fails (`i18n/no-literal-text`) on a JSX string, a string in a
child expression, a user-visible attribute (`label`, `title`, `placeholder`, `aria-label`, `*Label`,
`*Title`, …) or a `title`/`detail`/`label`/`header`/`placeholder`/`caption`/`message` property.
Only `en` ships. See `src/app/i18n/README.md`.
