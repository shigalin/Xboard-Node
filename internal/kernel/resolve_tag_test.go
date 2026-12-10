package kernel

import "testing"

func TestResolveOutboundTag(t *testing.T) {
	tags := []string{"direct", "Hop", "pwarp", "PWarp", "block", " nat "}
	for _, tc := range []struct{ name, want string }{
		{"direct", "direct"},   // exact
		{"Direct", "direct"},   // one tag equal without case
		{"hop", "Hop"},         // the outbound's own spelling
		{"pwarp", "pwarp"},     // exact wins over a second spelling
		{"PWARP", "PWARP"},     // two spellings: left for the kernel to refuse
		{"missing", "missing"}, // no match: left for the kernel to refuse
		{" hop ", "Hop"},       // spaces around the reference
		{"block ", "block"},
		{"NAT", " nat "}, // spaces around the tag
	} {
		if got := ResolveOutboundTag(tags, tc.name); got != tc.want {
			t.Errorf("ResolveOutboundTag(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
}
