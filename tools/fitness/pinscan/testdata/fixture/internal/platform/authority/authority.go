package authority

import "context"

type Pins map[string]string

type FactsQuery struct{}

type Reader interface {
	Facts(context.Context, Pins, FactsQuery) (bool, error)
}
