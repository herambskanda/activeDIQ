package main

import (
	"fmt"

	"github.com/bufbuild/protocompile/linker"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// lintSecretValue applies P9 (connector-contract.md §8.10.5) to every operation-contract package
// that declares a message named SecretValue:
//
//	P9  SecretValue is referenced by exactly one field in the package, ApplyRequest.secret_input;
//	    its only field is `bytes material`; no RPC input other than ApplyRequest (so never
//	    PlanRequest) reaches it; no RPC output reaches it.
//
// Reach is transitive, so wrapping it in an intermediate message does not hide it. P7's name list
// keeps failing every other field named password, unicode_pwd, credential or secret.
func lintSecretValue(files linker.Files) []Violation {
	var vs []Violation
	for _, f := range files {
		if isFleet(f.Package()) || isAgent(f.Package()) {
			continue
		}
		sv := f.Messages().ByName("SecretValue")
		if sv == nil {
			continue
		}
		pkg := f.Package()
		full := sv.FullName()
		isSV := func(fd protoreflect.FieldDescriptor) bool {
			return fd.Message() != nil && fd.Message().FullName() == full
		}

		// Shape: one bytes field named material.
		flds := sv.Fields()
		if flds.Len() != 1 || flds.Get(0).Name() != "material" || flds.Get(0).Kind() != protoreflect.BytesKind ||
			flds.Get(0).IsList() || flds.Get(0).IsMap() {
			vs = append(vs, Violation{"P9", string(full), "SecretValue must have exactly one field, `bytes material`"})
		}

		// Every referencing field in the package, at any nesting depth.
		var refs []string
		for _, pf := range files {
			if pf.Package() != pkg {
				continue
			}
			var msgs []protoreflect.MessageDescriptor
			collectMessages(pf.Messages(), &msgs)
			for _, m := range msgs {
				for i := 0; i < m.Fields().Len(); i++ {
					if fd := m.Fields().Get(i); isSV(fd) {
						refs = append(refs, string(fd.FullName()))
						if fd.FullName() != protoreflect.FullName(string(pkg)+".ApplyRequest.secret_input") {
							vs = append(vs, Violation{"P9", string(fd.FullName()), "SecretValue may be referenced only by ApplyRequest.secret_input"})
						}
					}
				}
			}
		}
		if len(refs) != 1 {
			vs = append(vs, Violation{"P9", string(full), fmt.Sprintf("SecretValue must be referenced by exactly one field (ApplyRequest.secret_input); found %d", len(refs))})
		}

		// Reach from RPC inputs (all but ApplyRequest) and outputs.
		for _, sf := range files {
			if sf.Package() != pkg {
				continue
			}
			for i := 0; i < sf.Services().Len(); i++ {
				svc := sf.Services().Get(i)
				for j := 0; j < svc.Methods().Len(); j++ {
					m := svc.Methods().Get(j)
					if m.Input().Name() != "ApplyRequest" {
						reachP9(&vs, m.Input(), "request", isSV)
					}
					reachP9(&vs, m.Output(), "response", isSV)
				}
			}
		}
	}
	return vs
}

func reachP9(vs *[]Violation, root protoreflect.MessageDescriptor, what string, isSV func(protoreflect.FieldDescriptor) bool) {
	walk(root, string(root.FullName()), map[protoreflect.FullName]bool{}, func(path string, fd protoreflect.FieldDescriptor) {
		if isSV(fd) {
			*vs = append(*vs, Violation{"P9", path, what + " " + string(root.FullName()) + " reaches SecretValue; only ApplyRequest.secret_input may"})
		}
	})
}
