package canary

import "testing"

func TestCanary(t *testing.T) {
	items := []int{2, 3, 5}
	total := 0
	for _, item := range items {
		total += item
	}
	if total != 10 {
		t.Fatalf("unexpected sum: %d", total)
	}
}
