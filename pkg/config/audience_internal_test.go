package config

import "testing"

func TestAnEntryThatSaysSomethingThatIsNotAnOriginAttestsNothingInsteadOfFallingBack(t *testing.T) {
	// The validator refuses all of these, so they are only values that were stored before it did: what they must not do is leave the
	// mount to the address that its engine uses, which is what a person who wrote one meant to replace.
	got := audiences([]string{
		"bad=https://api.example.com/path", "good=https://api.example.com:6443", "good=https://other.example.com", "no-equals-sign", "../sys=https://x.example.com", "=https://x.example.com",
	})
	if origin, said := got["bad"]; !said || origin.Value != "" {
		t.Errorf("an entry with an address that is not an origin: %+v %v", origin, said)
	}
	if got["good"].Value != "https://api.example.com:6443" {
		t.Errorf("the first entry of a mount counts: %+v", got["good"])
	}
	if len(got) != 2 {
		t.Errorf("entries that name no mount are left out: %v", got)
	}
}
