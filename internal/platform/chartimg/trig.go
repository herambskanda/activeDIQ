package chartimg

// Angles are in turns of 1<<16 units, measured clockwise from twelve o'clock. Values are Q30.
const (
	turn     = 1 << 16
	quarter  = turn / 4
	q30One   = 1 << 30
	halfPiQ  = 1686629713 // pi/2 in Q30
	sinTerms = 6
)

func mulQ(a, b int64) int64 { return (a * b) >> 30 }

var quarterSin = func() [quarter + 1]int64 {
	var t [quarter + 1]int64
	for u := int64(0); u <= quarter; u++ {
		x := u * halfPiQ / quarter
		x2 := mulQ(x, x)
		term, sum := x, x
		for k := int64(1); k < sinTerms; k++ {
			term = -mulQ(term, x2) / ((2 * k) * (2*k + 1))
			sum += term
		}
		t[u] = sum
	}
	return t
}()

// sinQ30 is sin(2*pi*u/turn) in Q30, from integer arithmetic only.
func sinQ30(u int64) int64 {
	u = ((u % turn) + turn) % turn
	switch {
	case u <= quarter:
		return quarterSin[u]
	case u <= 2*quarter:
		return quarterSin[2*quarter-u]
	case u <= 3*quarter:
		return -quarterSin[u-2*quarter]
	default:
		return -quarterSin[turn-u]
	}
}

func cosQ30(u int64) int64 { return sinQ30(u + quarter) }

// isqrt is floor(sqrt(n)) for n >= 0.
func isqrt(n int64) int64 {
	if n <= 0 {
		return 0
	}
	x := n
	y := (x + 1) / 2
	for y < x {
		x = y
		y = (x + n/x) / 2
	}
	return x
}
