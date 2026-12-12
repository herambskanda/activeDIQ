package keys

// NewWrappedDEK generates a fresh DEK (version 1) and returns it with its bytes sealed under dek in the
// given context. It exists so a module that keeps a per-object key never handles the raw key bytes
// (FF-KEY-2: DEKFromBytes stays inside this package).
func NewWrappedDEK(dek DEK, ctx Context) (DEK, []byte, error) {
	n, err := NewDEK(1)
	if err != nil {
		return DEK{}, nil, err
	}
	var wrapped []byte
	n.key.Expose(func(b []byte) { wrapped, err = Seal(dek, ctx, b) })
	if err != nil {
		n.Destroy()
		return DEK{}, nil, err
	}
	return n, wrapped, nil
}

// OpenWrappedDEK opens a DEK that NewWrappedDEK sealed.
func OpenWrappedDEK(dek DEK, ctx Context, wrapped []byte) (DEK, error) {
	raw, err := Open(dek, ctx, wrapped)
	if err != nil {
		return DEK{}, err
	}
	return DEKFromBytes(1, raw)
}
