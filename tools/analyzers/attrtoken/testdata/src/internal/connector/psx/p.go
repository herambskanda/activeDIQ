package psx

type SetUser struct {
	Identity  string
	Attribute string // want `TS2\(e\) \[attrtoken\]: field Attribute carries`
	attrs     []string
}

func Replace(identity, attrName string) {} // want `TS2\(e\) \[attrtoken\]: parameter attrName carries`

func replaceInternal(attrName string) {}
