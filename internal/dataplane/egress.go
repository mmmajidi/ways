package dataplane

import "fmt"

// Egress through a tunnel (the Exit behind a router). A host whose internet
// leaves through a WireGuard tunnel to a router sets an egress interface and
// a Device subnet. Only Device traffic is sent through the tunnel: the Agent's
// own connections stay on the main table. With no interface set, nothing here
// applies, and a standard Node behaves as before.
const (
	// egressTable is the routing table Device traffic uses through the tunnel.
	egressTable = 200
	// prioEgress sits after the local and drop rules (prioRules), inside the
	// data plane's own priority range, so syncRules keeps it.
	prioEgress = prioRules + 1
)

// Egress describes a tunnel the Devices leave through. The zero value is off.
type Egress struct {
	// Iface is the tunnel interface, such as wg1.
	Iface string
	// Subnet is the Devices' source range, such as 10.77.0.0/16.
	Subnet string
}

// Enabled reports whether Device traffic leaves through a tunnel.
func (e Egress) Enabled() bool { return e.Iface != "" }

// validate rejects a setting that would route the wrong traffic. Subnet must
// be set with Iface, and nothing else may be half set.
func (e Egress) validate() error {
	if !e.Enabled() {
		if e.Subnet != "" {
			return fmt.Errorf("egress subnet %q set without an egress interface", e.Subnet)
		}
		return nil
	}
	if e.Subnet == "" {
		return fmt.Errorf("egress interface %s set without a subnet", e.Iface)
	}
	return nil
}

// routeArgs is the table route that sends Device traffic out the tunnel.
func (e Egress) routeArgs() []string {
	return []string{"route", "replace", "default", "dev", e.Iface, "table", fmt.Sprint(egressTable)}
}

// ruleSpec is the ip rule that selects the egress table for the subnet, in
// the form syncRules compares against ip -j rule output.
func (e Egress) ruleSpec() string {
	return fmt.Sprintf("%d from %s lookup %d", prioEgress, e.Subnet, egressTable)
}

// masqueradeRule is the NAT rule that rewrites Device addresses to the
// tunnel's address, so replies come back over the tunnel.
func (e Egress) masqueradeRule() string {
	return fmt.Sprintf("oifname %q ip saddr %s counter masquerade", e.Iface, e.Subnet)
}
