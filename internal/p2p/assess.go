package p2p

import (
	"fmt"
	"math"
)

type Assessment[T fmt.Stringer] struct {
	Value       T
	Probability float64
	Basis       string
}

func measured[T fmt.Stringer](v T) Assessment[T] {
	return Assessment[T]{Value: v, Probability: 1}
}

func estimated[T fmt.Stringer](v T, p float64, basis string) Assessment[T] {
	return Assessment[T]{Value: v, Probability: p, Basis: basis}
}

func (a Assessment[T]) Certain() bool { return a.Probability >= 1 }

func (a Assessment[T]) String() string {
	if a.Certain() {
		return fmt.Sprintf("%s (measured)", a.Value)
	}
	return fmt.Sprintf("%s (~%s likely - %s)", a.Value, Percent(a.Probability), a.Basis)
}

func Percent(p float64) string {
	switch {
	case p >= 1:
		return "100%"
	case p >= 0.999:
		return "99.9%"
	case p >= 0.99:
		return "99%"
	default:
		return fmt.Sprintf("%.0f%%", p*100)
	}
}

const (
	priorIndependentNoAddressEvidence = 0.85
	priorIndependentNoPortEvidence    = 0.85
	priorIndependentNoEvidence        = 0.7
	priorPortDependentNoPortEvidence  = 0.6
	priorFilterAddressDependent       = 0.8
	priorFilterPortDependentNoProbes  = 0.55
	probeLoss                         = 0.1
	maxBlockedProbability             = 0.9999
)

func blocked(k int) float64 {
	if k <= 0 {
		return 0
	}
	return min(1-math.Pow(probeLoss, float64(k)), maxBlockedProbability)
}
