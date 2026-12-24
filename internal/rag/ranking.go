package rag

import "math"

const SnippetRunes = 600

// A retrieval score is a ranking aid, not a probability of correctness.
// Listing recent articles has no query against which to score them.
func SearchScore(vector, lexical, rank float64) float64 {
	if vector <= 0 && lexical <= 0 {
		return 0
	}
	score := 0.65*vector + 0.35*math.Min(1, rank*30.5+math.Min(0.5, lexical))
	return math.Min(0.999, math.Max(0.01, score))
}
