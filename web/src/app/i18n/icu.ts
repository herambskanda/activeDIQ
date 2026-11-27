// A small ICU MessageFormat subset, formatted through the platform Intl (no i18n dependency).
//
//   {name}                       the value as text
//   {n, number}                  Intl.NumberFormat
//   {d, date}  {d, time}  {d, datetime}   Intl.DateTimeFormat (medium date, short time)
//   {n, plural, =0 {…} one {…} other {…}}  Intl.PluralRules; `#` is the number, formatted
//   {x, select, a {…} other {…}}
//
// An apostrophe is literal unless it is followed by `{` or `}`, which opens a quoted span that ends
// at the next apostrophe; `''` is one apostrophe (the ICU rule that keeps English contractions plain).

export type Value = string | number | Date;
export type Values = Readonly<Record<string, Value>>;

export type Node =
  | { readonly kind: "text"; readonly text: string }
  | { readonly kind: "arg"; readonly name: string }
  | {
      readonly kind: "format";
      readonly name: string;
      readonly style: "number" | "date" | "time" | "datetime";
    }
  | {
      readonly kind: "plural" | "select";
      readonly name: string;
      readonly branches: ReadonlyMap<string, readonly Node[]>;
    }
  | { readonly kind: "hash" };

export class MessageSyntaxError extends Error {}

class Parser {
  private i = 0;
  constructor(private readonly s: string) {}

  parse(): Node[] {
    const out = this.nodes(false, false);
    if (this.i < this.s.length) throw this.fail("unbalanced }");
    return out;
  }

  private fail(why: string): MessageSyntaxError {
    return new MessageSyntaxError(`${why} at ${this.i} in "${this.s}"`);
  }

  private nodes(inBranch: boolean, inPlural: boolean): Node[] {
    const out: Node[] = [];
    let text = "";
    const flush = () => {
      if (text !== "") out.push({ kind: "text", text });
      text = "";
    };
    while (this.i < this.s.length) {
      const c = this.s.charAt(this.i);
      if (c === "}") {
        if (inBranch) break;
        throw this.fail("unbalanced }");
      }
      if (c === "{") {
        flush();
        out.push(this.argument());
      } else if (c === "#" && inPlural) {
        flush();
        out.push({ kind: "hash" });
        this.i++;
      } else if (c === "'") {
        const next = this.s.charAt(this.i + 1);
        if (next === "'") {
          text += "'";
          this.i += 2;
        } else if (next === "{" || next === "}") {
          const end = this.s.indexOf("'", this.i + 1);
          const stop = end === -1 ? this.s.length : end;
          text += this.s.slice(this.i + 1, stop);
          this.i = end === -1 ? stop : stop + 1;
        } else {
          text += c;
          this.i++;
        }
      } else {
        text += c;
        this.i++;
      }
    }
    flush();
    return out;
  }

  private ws() {
    while (/\s/.test(this.s.charAt(this.i))) this.i++;
  }

  private word(): string {
    const m = /^[\p{L}\p{N}_=.-]+/u.exec(this.s.slice(this.i));
    if (!m) throw this.fail("expected a name");
    this.i += m[0].length;
    return m[0];
  }

  private argument(): Node {
    this.i++; // {
    this.ws();
    const name = this.word();
    this.ws();
    if (this.s.charAt(this.i) === "}") {
      this.i++;
      return { kind: "arg", name };
    }
    if (this.s.charAt(this.i) !== ",") throw this.fail("expected , or }");
    this.i++;
    this.ws();
    const type = this.word();
    this.ws();
    if (type === "number" || type === "date" || type === "time" || type === "datetime") {
      if (this.s.charAt(this.i) !== "}") throw this.fail(`${type} takes no style`);
      this.i++;
      return { kind: "format", name, style: type };
    }
    if (type !== "plural" && type !== "select") throw this.fail(`unknown type ${type}`);
    if (this.s.charAt(this.i) !== ",") throw this.fail("expected ,");
    this.i++;
    const branches = new Map<string, readonly Node[]>();
    for (;;) {
      this.ws();
      if (this.s.charAt(this.i) === "}") break;
      const key = this.word();
      this.ws();
      if (this.s.charAt(this.i) !== "{") throw this.fail("expected {");
      this.i++;
      branches.set(key, this.nodes(true, type === "plural"));
      if (this.s.charAt(this.i) !== "}") throw this.fail("unclosed branch");
      this.i++;
    }
    this.i++; // }
    if (!branches.has("other")) throw this.fail(`${type} needs an "other" branch`);
    return { kind: type, name, branches };
  }
}

const cache = new Map<string, readonly Node[]>();

export function parseMessage(source: string): readonly Node[] {
  let parsed = cache.get(source);
  if (parsed === undefined) {
    parsed = new Parser(source).parse();
    cache.set(source, parsed);
  }
  return parsed;
}

function need(values: Values, name: string): Value {
  const v = values[name];
  if (v === undefined) throw new Error(`message needs a value for {${name}}`);
  return v;
}

const numberOf = (v: Value, name: string): number => {
  if (typeof v !== "number") throw new Error(`{${name}} must be a number`);
  return v;
};
const dateOf = (v: Value, name: string): Date => {
  const d = v instanceof Date ? v : new Date(v);
  if (Number.isNaN(d.getTime())) throw new Error(`{${name}} must be a date`);
  return d;
};

const DATE_OPTIONS = {
  date: { dateStyle: "medium" },
  time: { timeStyle: "short" },
  datetime: { dateStyle: "medium", timeStyle: "short" },
} as const satisfies Record<string, Intl.DateTimeFormatOptions>;

function render(nodes: readonly Node[], locale: string, values: Values, hash?: string): string {
  let out = "";
  for (const n of nodes) {
    switch (n.kind) {
      case "text":
        out += n.text;
        break;
      case "hash":
        out += hash ?? "#";
        break;
      case "arg": {
        const v = need(values, n.name);
        out += v instanceof Date ? new Intl.DateTimeFormat(locale).format(v) : String(v);
        break;
      }
      case "format": {
        const v = need(values, n.name);
        out +=
          n.style === "number"
            ? new Intl.NumberFormat(locale).format(numberOf(v, n.name))
            : new Intl.DateTimeFormat(locale, DATE_OPTIONS[n.style]).format(dateOf(v, n.name));
        break;
      }
      case "select": {
        const key = String(need(values, n.name));
        out += render(n.branches.get(key) ?? n.branches.get("other") ?? [], locale, values, hash);
        break;
      }
      case "plural": {
        const num = numberOf(need(values, n.name), n.name);
        const category = new Intl.PluralRules(locale).select(num);
        const branch =
          n.branches.get(`=${num}`) ?? n.branches.get(category) ?? n.branches.get("other");
        out += render(branch ?? [], locale, values, new Intl.NumberFormat(locale).format(num));
        break;
      }
    }
  }
  return out;
}

/** Formats a message with the locale's Intl rules. Throws a plain Error on a missing or mistyped value. */
export function formatMessage(source: string, locale: string, values: Values = {}): string {
  return render(parseMessage(source), locale, values);
}

const APOSTROPHE = "\u0027";

/** Escapes literal text for re-parsing: an apostrophe becomes two (ICU quoting, not a shell or query escape) and braces are quoted. */
function quoteText(text: string): string {
  return text
    .split(APOSTROPHE)
    .join(APOSTROPHE + APOSTROPHE)
    .replace(/[{}]/g, `${APOSTROPHE}$&${APOSTROPHE}`);
}

/** Rewrites only the literal text of a message, leaving placeholders and plural syntax intact. */
export function mapText(source: string, fn: (text: string) => string): string {
  const walk = (nodes: readonly Node[]): string =>
    nodes
      .map((n): string => {
        switch (n.kind) {
          case "text":
            return quoteText(fn(n.text));
          case "hash":
            return "#";
          case "arg":
            return `{${n.name}}`;
          case "format":
            return `{${n.name}, ${n.style}}`;
          default:
            return `{${n.name}, ${n.kind}, ${[...n.branches]
              .map(([k, b]) => `${k} {${walk(b)}}`)
              .join(" ")}}`;
        }
      })
      .join("");
  return walk(parseMessage(source));
}
