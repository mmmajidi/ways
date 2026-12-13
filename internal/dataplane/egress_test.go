package dataplane

import (
	"strings"
	"testing"
)

// A standard node has no egress setting, so its ruleset is exactly what it
// was before this feature: no tunnel masquerade. This is the regression guard
// for future standard nodes.
func TestStandardNodeRulesetHasNoEgress(t *testing.T) {
	got := render(bridgeRuleset())
	if strings.Contains(got, `oifname "wg`) {
		t.Errorf("a standard node renders a tunnel rule:\n%s", got)
	}
}

// With egress set, Devices' traffic is masqueraded on the tunnel, so replies
// come back over it.
func TestEgressMasqueradesDevicesOnTheTunnel(t *testing.T) {
	r := bridgeRuleset()
	r.Egress = Egress{Iface: "wg1", Subnet: "10.77.0.0/16"}
	got := render(r)
	want := `oifname "wg1" ip saddr 10.77.0.0/16 counter masquerade`
	if !strings.Contains(got, want) {
		t.Errorf("ruleset lacks %q:\n%s", want, got)
	}
}

// Egress is validated: a subnet without an interface, or an interface without
// a subnet, is refused rather than routing the wrong traffic.
func TestEgressValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		e    Egress
		ok   bool
	}{
		{"off", Egress{}, true},
		{"on", Egress{Iface: "wg1", Subnet: "10.77.0.0/16"}, true},
		{"subnet without iface", Egress{Subnet: "10.77.0.0/16"}, false},
		{"iface without subnet", Egress{Iface: "wg1"}, false},
	} {
		if err := tc.e.validate(); (err == nil) != tc.ok {
			t.Errorf("%s: validate = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

// The egress rule sits in the data plane's own priority band, after the local
// and drop rules, and selects table 200 for the subnet.
func TestEgressRuleIsInOurBandAndSelectsItsTable(t *testing.T) {
	e := Egress{Iface: "wg1", Subnet: "10.77.0.0/16"}
	if prioEgress < prioRules || prioEgress > prioMax {
		t.Fatalf("egress priority %d is outside %d..%d that syncRules manages", prioEgress, prioRules, prioMax)
	}
	if prioEgress <= prioRules {
		t.Error("the egress rule must come after the local and drop rules at prioRules")
	}
	if got, want := e.ruleSpec(), "2001 from 10.77.0.0/16 lookup 200"; got != want {
		t.Errorf("ruleSpec = %q, want %q", got, want)
	}
	if got := strings.Join(e.routeArgs(), " "); got != "route replace default dev wg1 table 200" {
		t.Errorf("routeArgs = %q", got)
	}
}

// syncRules keeps the egress rule: parseOurRules reads it back in the same
// form it is wanted in, so it is never deleted and re-added on every pass.
func TestOurRulesReadsSourceRulesButNotTheKernels(t *testing.T) {
	const sample = `[
	  {"priority":0,"src":"all","table":"local"},
	  {"priority":2000,"fwmark":"0x40000","table":"main"},
	  {"priority":2001,"src":"10.77.0.0","srclen":16,"table":"200"},
	  {"priority":32766,"src":"all","table":"main"}
	]`
	have, err := parseOurRules([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if !have["2001 from 10.77.0.0/16 lookup 200"] {
		t.Errorf("the egress rule was not recognised: %v", have)
	}
	if !have["2000 fwmark 0x40000 lookup main"] {
		t.Errorf("the local rule was not recognised: %v", have)
	}
	for k := range have {
		if strings.Contains(k, "all") {
			t.Errorf("a kernel rule counted as ours: %q", k)
		}
	}
	if len(have) != 2 {
		t.Errorf("have %d of ours, want 2: %v", len(have), have)
	}
}
