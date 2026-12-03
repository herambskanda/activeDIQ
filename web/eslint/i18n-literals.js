// ADM-007: new module code puts no user-visible literal in the source. Text comes from the module's
// catalogue (src/app/i18n), so a second language needs a catalogue and no code change.
//
// Flagged, when the string contains a letter:
//   - JSX text:               <p>Retry</p>
//   - a literal in a JSX child expression, including ternary and && branches: {ok ? "Yes" : "No"}
//   - a string value for a user-visible JSX attribute: label, title, placeholder, alt, caption,
//     aria-label, aria-description, aria-placeholder, aria-roledescription, aria-valuetext, and any
//     attribute whose name ends in Label or Title
//   - a string value for a user-visible object key: title, detail, label, header, placeholder,
//     caption, message (failure panels, column headers, option lists)
// Not flagged: class names, ids, URLs and enum codes passed to other attributes and keys.

const ATTRIBUTES = new Set([
  "label",
  "title",
  "placeholder",
  "alt",
  "caption",
  "aria-label",
  "aria-description",
  "aria-placeholder",
  "aria-roledescription",
  "aria-valuetext",
]);
const ATTRIBUTE_SUFFIX = /(Label|Title)$/;
const KEYS = new Set(["title", "detail", "label", "header", "placeholder", "caption", "message"]);
const HAS_LETTER = /\p{L}/u;

/** The string literals an expression can render directly: through ternaries, || ?? && and parentheses. */
function literalsOf(node) {
  if (!node) return [];
  switch (node.type) {
    case "Literal":
      return typeof node.value === "string" && HAS_LETTER.test(node.value) ? [node] : [];
    case "TemplateLiteral":
      return node.quasis.some((q) => HAS_LETTER.test(q.value.cooked ?? "")) ? [node] : [];
    case "ConditionalExpression":
      return [...literalsOf(node.consequent), ...literalsOf(node.alternate)];
    case "LogicalExpression":
      return [...literalsOf(node.left), ...literalsOf(node.right)];
    default:
      return [];
  }
}

export default {
  rules: {
    "no-literal-text": {
      meta: {
        type: "problem",
        schema: [],
        messages: {
          literal:
            "ADM-007: user-visible text belongs in the module's message catalogue (src/app/i18n), not in the source. Add a message and call t().",
        },
      },
      create(context) {
        const report = (node) => context.report({ node, messageId: "literal" });
        return {
          JSXText(node) {
            if (HAS_LETTER.test(node.value)) report(node);
          },
          JSXExpressionContainer(node) {
            if (node.parent.type === "JSXAttribute") return; // handled with the attribute's name
            for (const l of literalsOf(node.expression)) report(l);
          },
          JSXAttribute(node) {
            const name = node.name.type === "JSXIdentifier" ? node.name.name : "";
            if (!ATTRIBUTES.has(name) && !ATTRIBUTE_SUFFIX.test(name)) return;
            const v = node.value;
            if (!v) return;
            if (v.type === "Literal") {
              if (HAS_LETTER.test(String(v.value))) report(v);
            } else if (v.type === "JSXExpressionContainer") {
              for (const l of literalsOf(v.expression)) report(l);
            }
          },
          Property(node) {
            if (node.parent.type !== "ObjectExpression" || node.computed) return;
            const key = node.key.type === "Identifier" ? node.key.name : node.key.value;
            if (!KEYS.has(key)) return;
            for (const l of literalsOf(node.value)) report(l);
          },
        };
      },
    },
  },
};
