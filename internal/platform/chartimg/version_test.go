package chartimg

import "runtime"

func runtimeVersion() string { return runtime.Version() + " " + runtime.GOARCH }
