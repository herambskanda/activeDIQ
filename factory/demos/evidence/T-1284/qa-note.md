# T-1284 QA on a29003f32
Own run (not the engineer's): vitest 839/839, tsc clean, built console in real Chromium via vite preview, API fixtures routed.
AC1 PASS: key-by-key at 280ms/key (> 250ms debounce, so every prefix is sent) for labels 'recovery: ' (ASCII, '-'), 'bl pw ' (full-width, '-'), 'कुंजी: ' (Devanagari, '-'), 'Key#7 = ' (ASCII, double space), 'pw:' (ASCII, '.'). Max 6 digits in any sent query; refusal notice shown each time. Screenshot ac1-label-refused.png.
AC2 PASS: 'host 10', 'user1234567', 'host10', '*)(cn=*', '<script>x</script>' all sent to /directory/search. Screenshot ac2-negatives-sent.png.
Existing e2e command-palette.spec 5/5 (open/Esc, grouped results, bare refusal, label refusal, 403 state). Palette has no changed controls.
Not verified: live backend/lab (console E2E runs against routed fixtures; server side unchanged). T-1288 (stray letter inside password) is known residual, already filed.
