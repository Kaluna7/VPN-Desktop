package agent

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// SystemChecker inspects the real host: interface state, IP forwarding, the
// nftables table, the DNS service and load average.
type SystemChecker struct{}

func (SystemChecker) InterfaceUp(_ context.Context, iface string) bool {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return false
	}
	return ifi.Flags&net.FlagUp != 0
}

func (SystemChecker) IPForwarding() bool {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(raw)) == "1"
}

func (SystemChecker) FirewallLoaded(ctx context.Context, table string) bool {
	parts := strings.Fields(table)
	if len(parts) != 2 {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	// Fixed argv, no shell: table comes from local config only.
	return exec.CommandContext(ctx, "nft", "list", "table", parts[0], parts[1]).Run() == nil
}

func (SystemChecker) ServiceActive(ctx context.Context, name string) bool {
	if name == "" {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "is-active", name).Output()
	return err == nil && strings.TrimSpace(string(out)) == "active"
}

func (SystemChecker) CPUPercent() int {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	load, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	cores := runtime.NumCPU()
	if cores < 1 {
		cores = 1
	}
	pct := int(load / float64(cores) * 100)
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return pct
}

var _ Checker = SystemChecker{}

func describeErr(err error) string { return fmt.Sprintf("%v", err) }
