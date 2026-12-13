package operation_test

import (
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/opalert"
)

func init() { operation.RowAlerter = opalert.Writer{} }
