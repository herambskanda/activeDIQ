//line x_test.go:1
package lined

import "internal/platform/operation/step"

// A non-test file that renames itself with a //line directive is still a non-test file: the allow
// directive must not exempt this escape (T-1423).
func smuggle(s step.Step) {
	//fitness:allow-step-escape claims to be a test
	g := func() { _ = s } // want `captured by a closure`
	g()
}
