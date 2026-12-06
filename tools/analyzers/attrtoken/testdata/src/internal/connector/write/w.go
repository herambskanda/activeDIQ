package write

type Authorised struct{}

type WriteOp struct {
	Plan  func(a Authorised, attr string) error
	Apply func(a Authorised, attrs []string) error
	Vet   func(a Authorised, attr AllowedAttr) error
}

type AllowedAttr struct{ name string }

// The committed failing fixture: bodies and structs that carry an attribute name as a string.
var bad = WriteOp{
	Plan:  func(a Authorised, attr string) error { return nil }, // want `TS2\(e\) \[attrtoken\]: parameter attr carries`
	Apply: applyBad,
}

func applyBad(a Authorised, attrs []string) error { return nil } // want `TS2\(e\) \[attrtoken\]: parameter attrs carries`

func takesAuth(a Authorised, attributeName string) {} // want `TS2\(e\) \[attrtoken\]: parameter attributeName carries`

type holder struct {
	attr string // want `TS2\(e\) \[attrtoken\]: field attr carries`
	ok   AllowedAttr
	name string
}

// Compliant: the token, and a non-attribute string.
var good = WriteOp{
	Vet: func(a Authorised, attr AllowedAttr) error { return nil },
}

func okTarget(a Authorised, target string) {}
