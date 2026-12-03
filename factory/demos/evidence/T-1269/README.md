# T-1269 QA evidence — build 2d70956d6
- qa_vectors_go_test.go.txt: own Go vectors (45 separators x ASCII/full-width/Devanagari digits, mixed, negatives); run as a temp test in internal/platform/searchkey -> PASS (file removed afterwards, tree clean).
- qa_keybykey_vitest.ts.txt + keybykey-max-digits-sent.txt: own key-by-key simulation of palette-wiring isRefusedQuery; max digits in any non-refused prefix.
- Repo suites: go test ./internal/platform/searchkey PASS; vitest palette-wiring 182/182 PASS.
