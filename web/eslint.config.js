import js from "@eslint/js";
import tseslint from "typescript-eslint";
import safePrimitives from "./eslint/safe-primitives.js";
import moduleBoundary from "./eslint/module-boundary.js";
import i18nLiterals from "./eslint/i18n-literals.js";

// Tier W implements no security primitive (blueprint §6): React escapes by default and the console
// never sets raw HTML.
const rawHtmlSyntax = [
  {
    selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
    message: "dangerouslySetInnerHTML is banned: render server-built values as text.",
  },
  {
    selector: "AssignmentExpression[left.property.name=/^(innerHTML|outerHTML)$/]",
    message: "Assigning innerHTML/outerHTML is banned: render server-built values as text.",
  },
];

// ADR-0004 rule 12: the console reaches the API through the generated client only. Outside
// src/api/, source may not call fetch, XMLHttpRequest or EventSource, import an HTTP library, or
// contain a string that starts with /api/. A feature that needs data gets an operation in the
// contract first (blueprint §6: no private endpoints).
const networkGlobals = ["fetch", "XMLHttpRequest", "EventSource"];
const httpLibraries = [
  "axios",
  "ky",
  "got",
  "superagent",
  "node-fetch",
  "cross-fetch",
  "isomorphic-fetch",
  "whatwg-fetch",
  "ofetch",
  "undici",
  "openapi-fetch",
];
const apiClientMessage =
  "Call the API through the generated client in src/api/ (ADR-0004 rule 12).";
const httpLibraryPattern = `^(${httpLibraries.join("|")})(/.*)?$`;
// esquery regexes cannot hold an unescaped slash, so the dynamic-import selectors match the bare name.
const httpLibraryName = `^(${httpLibraries.join("|")})$`;
const apiClientSyntax = [
  {
    selector: `MemberExpression[object.name=/^(window|globalThis|self)$/][property.name=/^(${networkGlobals.join("|")})$/]`,
    message: apiClientMessage,
  },
  {
    selector: "Literal[value=/^\\/api(\\/|$)/]",
    message: "No string starting with /api/: " + apiClientMessage,
  },
  {
    selector: "TemplateLiteral > TemplateElement:first-child[value.cooked=/^\\/api(\\/|$)/]",
    message: "No template starting with /api/: " + apiClientMessage,
  },
  {
    selector: `ImportExpression > Literal[value=/${httpLibraryName}/]`,
    message: "No HTTP library: " + apiClientMessage,
  },
  {
    selector: `CallExpression[callee.name='require'] > Literal[value=/${httpLibraryName}/]`,
    message: "No HTTP library: " + apiClientMessage,
  },
];

export default tseslint.config(
  // proof/ holds deliberate violations that `make ci-proof` lints with --no-ignore. The generated
  // schema is openapi-typescript's output, not ours to lint.
  { ignores: ["dist/**", "node_modules/**", "proof/**", "src/api/schema.gen.d.ts"] },
  js.configs.recommended,
  ...tseslint.configs.strict,
  {
    files: ["src/**/*.{ts,tsx}", "proof/**/*.ts"],
    rules: {
      "no-console": "error",
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "@typescript-eslint/no-explicit-any": "error",
      "@typescript-eslint/consistent-type-imports": "error",
    },
  },
  {
    files: ["src/**/*.{ts,tsx}", "proof/**/*.ts"],
    rules: {
      "no-restricted-syntax": ["error", ...rawHtmlSyntax],
    },
  },
  {
    // Rule 12. This block restates the raw-HTML selectors because a later no-restricted-syntax
    // setting replaces an earlier one rather than adding to it.
    files: ["src/**/*.{ts,tsx}", "proof/**/*.ts"],
    ignores: ["src/api/**"],
    rules: {
      "no-restricted-globals": [
        "error",
        ...networkGlobals.map((name) => ({ name, message: apiClientMessage })),
      ],
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            { regex: httpLibraryPattern, message: "No HTTP library: " + apiClientMessage },
          ],
        },
      ],
      "no-restricted-syntax": ["error", ...rawHtmlSyntax, ...apiClientSyntax],
    },
  },
  {
    // Blueprint §2 rule 8 (ADR-0003): the shell and the design system never import a web module, and
    // one web module never imports another. The rule resolves each import against the importing file
    // (eslint/module-boundary.js), so nested folders and ../../modules/<other> spellings are caught.
    // The generated module list is the one place that names a module. The HTTP-library pattern is
    // restated because a later no-restricted-imports setting replaces an earlier one.
    files: ["src/app/**/*.{ts,tsx}", "src/ds/**/*.{ts,tsx}", "src/modules/**/*.{ts,tsx}"],
    ignores: ["src/api/**"],
    plugins: { "module-boundary": moduleBoundary },
    rules: {
      "module-boundary/module-boundary": "error",
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            { regex: httpLibraryPattern, message: "No HTTP library: " + apiClientMessage },
          ],
        },
      ],
    },
  },
  {
    // ADM-007: module code carries no user-visible literal; text comes from the module's catalogue.
    // Tests and stories state expected text on purpose.
    files: ["src/modules/**/*.{ts,tsx}"],
    ignores: ["**/*.test.{ts,tsx}", "**/*.stories.{ts,tsx}", "**/messages.ts"],
    plugins: { i18n: i18nLiterals },
    rules: { "i18n/no-literal-text": "error" },
  },
  {
    // The generated module list names every module by design.
    files: ["src/app/modules.gen.ts"],
    rules: { "module-boundary/module-boundary": "off" },
  },
  {
    // Build-time Node scripts (the API type generator).
    files: ["scripts/**/*.mjs"],
    languageOptions: { globals: { process: "readonly", console: "readonly" } },
  },
  {
    // FF-SP3 for tier W (safe-primitives §2.1, §6.2, §12.3, §12.5): the console builds no filter, DN,
    // PowerShell, SQL or export text, and sets no raw HTML sink. Messages start with "FF-SP3".
    // Test files may carry hostile strings on purpose.
    files: ["src/**/*.{ts,tsx}", "proof/**/*.ts"],
    ignores: ["**/*.test.{ts,tsx}"],
    plugins: { "safe-primitives": safePrimitives },
    rules: {
      "safe-primitives/no-hand-built-security-string": "error",
      "safe-primitives/no-quote-doubling": "error",
      "safe-primitives/no-dn-string-ops": "error",
      "safe-primitives/no-export-media-types": "error",
      "safe-primitives/no-unsafe-dom-sinks": "error",
      "safe-primitives/safe-url-attributes": "error",
      "safe-primitives/web-odata": "error",
      "no-script-url": "error",
    },
  },
);
