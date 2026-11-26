import { describe, it } from "vitest";
import { RuleTester } from "eslint";
import plugin from "./i18n-literals.js";

RuleTester.describe = describe;
RuleTester.it = it;
RuleTester.itOnly = it.only;

const tester = new RuleTester({
  languageOptions: {
    ecmaVersion: "latest",
    sourceType: "module",
    parserOptions: { ecmaFeatures: { jsx: true } },
  },
});

const bad = (code, n = 1) => ({
  code,
  errors: Array.from({ length: n }, () => ({ messageId: "literal" })),
});

tester.run("no-literal-text", plugin.rules["no-literal-text"], {
  valid: [
    { code: "const a = <p>{t('retry')}</p>;" },
    { code: "const a = <p> </p>;" },
    { code: "const a = <p>{1}</p>;" },
    { code: "const a = <p>—</p>;" }, // no letter: a dash is not text to translate
    { code: "const a = <div className='rp-lib__row' id='x' />;" },
    { code: "const a = <Link to='/reports' />;" },
    { code: "const a = <Button label={t('retry')} />;" },
    { code: "const a = <p>{ok ? t('yes') : t('no')}</p>;" },
    { code: "const a = { id: 'organizational_units', label: t('cat') };" },
    { code: "const a = { kind: 'denied' };" },
    { code: "const a = { [label]: 'Yes' };" },
  ],
  invalid: [
    bad("const a = <p>Retry</p>;"),
    bad("const a = <p>Trace ID <b>{id}</b></p>;"),
    bad("const a = <p>{'Retry'}</p>;"),
    bad("const a = <p>{ok ? 'Yes' : 'No'}</p>;", 2),
    bad("const a = <p>{ok && 'Copied.'}</p>;"),
    bad("const a = <p>{`Showing ${n} rows`}</p>;"),
    bad("const a = <Input label='Search users' />;"),
    bad("const a = <Input placeholder={'Name'} />;"),
    bad("const a = <Input aria-label='Close' />;"),
    bad("const a = <Panel moreLabel='Show more' />;"),
    bad("const a = { title: 'The search failed' };"),
    bad("const a = { header: 'Status', label: `Last ${d} days` };", 2),
    bad("const a = { detail: ok ? 'a' : 'b' };", 2),
  ],
});
