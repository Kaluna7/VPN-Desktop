//go:build darwin

package wgdmg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aegisvpn/helper/internal/relay"
	"github.com/aegisvpn/helper/internal/wireguard"
)

const (
	// nameDir is where wireguard-go publishes the utun name it picked and its
	// UAPI socket; wg-quick uses the same directory.
	nameDir      = "/var/run/wireguard"
	startTimeout = 8 * time.Second
	pollEvery    = 100 * time.Millisecond
	stopTimeout  = 4 * time.Second
	// netCallTimeout bounds each networksetup call on its own: one service that
	// hangs (a bridge, another VPN) must not use up the time of the others and
	// leave Wi-Fi pointing at a resolver that is gone.
	netCallTimeout = 8 * time.Second
	flushTimeout   = 3 * time.Second
)

// Manager runs client tunnels with wireguard-go, one process per tunnel. The
// commands follow wg-quick's darwin implementation so the routing, DNS and
// address handling match what WireGuard users already expect.
type Manager struct {
	Dir    string // tunnel configs and per tunnel state
	BinDir string // where wireguard-go lives
	Runner wireguard.Runner

	mu    sync.Mutex
	procs map[string]*os.Process
	// relays holds the HTTPS relay of each tunnel that uses one.
	relays map[string]*relay.Client
	// statusLogged is when each tunnel's counters were last written to the log.
	statusLogged map[string]time.Time
}

// statusLogEvery spaces out the periodic counter lines in the helper log, so
// a working tunnel shows "received" growing without flooding the file.
const statusLogEvery = 30 * time.Second

func NewManager(dir, binDir string, r wireguard.Runner) *Manager {
	return &Manager{Dir: dir, BinDir: binDir, Runner: r, procs: map[string]*os.Process{}, relays: map[string]*relay.Client{}, statusLogged: map[string]time.Time{}}
}

type tunnelState struct {
	PID    int      `json:"pid"`
	Iface  string   `json:"iface"`
	Routes []string `json:"routes,omitempty"`
	// Endpoint is the resolved gateway address whose host route must be
	// removed again on teardown; it survives the utun interface going away.
	Endpoint string            `json:"endpoint,omitempty"`
	DNS      map[string]string `json:"dns,omitempty"`
	Search   map[string]string `json:"search,omitempty"`
}

func (m *Manager) statePath(name string) string { return filepath.Join(m.Dir, name+".json") }

// originalDNS keeps the DNS the machine had before any tunnel touched it. It
// is written once, before the first change, and removed only after it has
// been put back, so a crash or a failed restore never makes a tunnel resolver
// look like the user's own setting.
type originalDNS struct {
	DNS    map[string]string `json:"dns"`
	Search map[string]string `json:"search"`
}

func (m *Manager) originalPath() string { return filepath.Join(m.Dir, "dns-original.json") }

func (m *Manager) readOriginal() (originalDNS, bool) {
	raw, err := os.ReadFile(m.originalPath())
	if err != nil {
		return originalDNS{}, false
	}
	var o originalDNS
	if json.Unmarshal(raw, &o) != nil || o.DNS == nil {
		return originalDNS{}, false
	}
	if o.Search == nil {
		o.Search = map[string]string{}
	}
	return o, true
}

// Iface returns the utun interface a tunnel is currently running on.
func (m *Manager) Iface(name string) string {
	raw, err := os.ReadFile(m.statePath(name))
	if err != nil {
		return ""
	}
	var st tunnelState
	if json.Unmarshal(raw, &st) != nil {
		return ""
	}
	return st.Iface
}

// Install starts a tunnel: wireguard-go, the config over the wg UAPI socket,
// then address, MTU, routes and DNS.
func (m *Manager) Install(ctx context.Context, name, cfgText string) error {
	return m.install(ctx, name, cfgText, nil)
}

// InstallRelay starts the same tunnel with its packets carried over HTTPS.
func (m *Manager) InstallRelay(ctx context.Context, name, cfgText string, target relay.Target) error {
	return m.install(ctx, name, cfgText, &target)
}

func (m *Manager) install(ctx context.Context, name, cfgText string, target *relay.Target) error {
	if err := wireguard.ValidateName(name); err != nil {
		return err
	}
	if err := wireguard.ValidateConfig(cfgText); err != nil {
		return err
	}
	cfg, err := ParseConfig(cfgText)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return fmt.Errorf("create tunnel directory: %w", err)
	}
	// Install is idempotent: replacing a tunnel tears the old one down first.
	if err := m.Remove(ctx, name); err != nil {
		return err
	}
	confPath := filepath.Join(m.Dir, name+".conf")
	if err := os.WriteFile(confPath, []byte(cfgText), 0o600); err != nil {
		return fmt.Errorf("write tunnel config: %w", err)
	}
	// outside is the address that must stay reachable outside the tunnel.
	outside, _, err := net.SplitHostPort(cfg.Peer.Endpoint)
	if err != nil {
		return fmt.Errorf("endpoint %q: %w", cfg.Peer.Endpoint, err)
	}
	if target != nil {
		client, err := relay.Open(ctx, *target)
		if err != nil {
			_ = os.Remove(confPath)
			return err
		}
		m.mu.Lock()
		m.relays[name] = client
		m.mu.Unlock()
		cfg.Peer.Endpoint, outside = client.Endpoint, target.IP
		log.Printf("tunnel %s: using the HTTPS relay at %s", name, target.IP)
	}
	mode := "direct"
	if target != nil {
		mode = "relay via " + target.IP
	}
	log.Printf("tunnel %s: starting (%s) with %s", name, mode, cfg.Summary())
	st, err := m.start(ctx, name, cfg, outside)
	if err != nil {
		log.Printf("tunnel %s: start failed, nothing left running: %v", name, err)
		m.closeRelay(name)
		_ = os.Remove(confPath)
		return err
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := os.WriteFile(m.statePath(name), raw, 0o600); err != nil {
		return fmt.Errorf("save tunnel state: %w", err)
	}
	log.Printf("tunnel %s: up on %s (pid %d), routes %s", name, st.Iface, st.PID, strings.Join(st.Routes, ","))
	return nil
}

func (m *Manager) start(ctx context.Context, name string, cfg Config, outside string) (tunnelState, error) {
	if err := os.MkdirAll(nameDir, 0o755); err != nil {
		return tunnelState{}, fmt.Errorf("create %s: %w", nameDir, err)
	}
	bin := filepath.Join(m.BinDir, "wireguard-go")
	if _, err := os.Stat(bin); err != nil {
		return tunnelState{}, fmt.Errorf("wireguard-go is not installed at %s", bin)
	}
	nameFile := filepath.Join(nameDir, name+".name")
	_ = os.Remove(nameFile)

	cmd := exec.Command(bin, "utun")
	cmd.Env = append(os.Environ(), "WG_TUN_NAME_FILE="+nameFile, "WG_PROCESS_FOREGROUND=1")
	devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return tunnelState{}, fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	defer devnull.Close()
	cmd.Stdout, cmd.Stderr = devnull, devnull
	if err := cmd.Start(); err != nil {
		return tunnelState{}, fmt.Errorf("start wireguard-go: %w", err)
	}
	// Reap the child so it never lingers as a zombie while the daemon runs.
	go func() { _ = cmd.Wait() }()

	fail := func(err error) (tunnelState, error) {
		_ = cmd.Process.Kill()
		_ = os.Remove(nameFile)
		return tunnelState{}, err
	}

	iface, err := waitForIface(nameFile)
	if err != nil {
		return fail(err)
	}
	sock := filepath.Join(nameDir, iface+".sock")
	if err := waitForSocket(sock); err != nil {
		return fail(err)
	}
	if err := m.applyConfig(sock, cfg); err != nil {
		return fail(err)
	}
	st := tunnelState{PID: cmd.Process.Pid, Iface: iface}
	if err := m.configure(ctx, iface, cfg, outside, &st); err != nil {
		// DNS or the endpoint route may already be changed: put them back, or
		// a failed connect would leave the machine without name resolution.
		m.restoreNetwork(st)
		return fail(err)
	}
	m.mu.Lock()
	m.procs[name] = cmd.Process
	m.mu.Unlock()
	return st, nil
}

func waitForIface(nameFile string) (string, error) {
	deadline := time.Now().Add(startTimeout)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(nameFile)
		if err == nil {
			if name := strings.TrimSpace(string(raw)); name != "" {
				return name, nil
			}
		}
		time.Sleep(pollEvery)
	}
	return "", errors.New("wireguard-go did not create an interface")
}

func waitForSocket(sock string) error {
	deadline := time.Now().Add(startTimeout)
	for time.Now().Before(deadline) {
		if conn, err := net.DialTimeout("unix", sock, time.Second); err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(pollEvery)
	}
	return fmt.Errorf("wireguard-go socket %s never appeared", sock)
}

// applyConfig pushes the tunnel config to wireguard-go over wg's UAPI socket,
// which is the same interface the wg(8) tool uses.
func (m *Manager) applyConfig(sock string, cfg Config) error {
	request, err := SetRequest(cfg)
	if err != nil {
		return err
	}
	reply, err := uapi(sock, request)
	if err != nil {
		return fmt.Errorf("configure interface: %w", err)
	}
	if !strings.Contains(reply, "errno=0") {
		return fmt.Errorf("wireguard-go refused the configuration: %s", strings.TrimSpace(reply))
	}
	return nil
}

func (m *Manager) configure(ctx context.Context, iface string, cfg Config, outside string, st *tunnelState) error {
	// The address comes from the selected config's Address line. A server such
	// as Proton drops every packet whose source is not exactly that address, so
	// it is read back instead of trusting ifconfig's exit code.
	addr := cfg.HostAddress()
	if err := m.run(ctx, "ifconfig", iface, "inet", cfg.Address, addr, "alias"); err != nil {
		return err
	}
	if out, err := m.Runner.Run(ctx, "ifconfig", iface); err != nil || !IfaceHasAddress(out, addr) {
		return fmt.Errorf("the tunnel interface %s did not take the address %s from the config", iface, addr)
	}
	log.Printf("tunnel %s: interface address %s set", iface, cfg.Address)
	if cfg.MTU > 0 {
		if err := m.run(ctx, "ifconfig", iface, "mtu", strconv.Itoa(cfg.MTU)); err != nil {
			return err
		}
	}
	if err := m.run(ctx, "ifconfig", iface, "up"); err != nil {
		return err
	}
	// The endpoint route goes in before the tunnel routes, so no encrypted
	// packet is ever sent back into the tunnel it belongs to.
	if err := m.pinEndpoint(ctx, iface, outside, st); err != nil {
		return err
	}
	routes, err := RoutesFor(cfg.Peer.AllowedIPs)
	if err != nil {
		return err
	}
	for _, r := range routes {
		family := "inet"
		if strings.Contains(r, ":") {
			family = "inet6"
		}
		if err := m.run(ctx, "route", "-q", "-n", "add", "-"+family, r, "-interface", iface); err != nil {
			return err
		}
		st.Routes = append(st.Routes, r)
	}
	if err := m.verifyRoutes(ctx, iface, st.Routes, st.Endpoint); err != nil {
		return err
	}
	if len(cfg.DNS) > 0 {
		if err := m.setDNS(ctx, cfg.DNS, st); err != nil {
			return err
		}
		log.Printf("tunnel %s: DNS set to %s", iface, strings.Join(cfg.DNS, ","))
	}
	return nil
}

// verifyRoutes reads back where internet traffic now goes. route(8) on macOS
// can report success when the kernel kept an older route, for example one a
// leftover tunnel or another VPN still holds: traffic then never reaches this
// tunnel, or leaves it with the wrong source address.
func (m *Manager) verifyRoutes(ctx context.Context, iface string, routes []string, endpoint string) error {
	for _, probe := range ProbeAddrs(routes, endpoint) {
		out, err := m.Runner.Run(ctx, "route", "-n", "get", "-inet", probe)
		if err != nil {
			return fmt.Errorf("read the route to %s: %w", probe, err)
		}
		got := ParseRoute(out)
		if got.Interface != iface {
			return fmt.Errorf("traffic to %s would use %q instead of the tunnel %s: another VPN or a leftover tunnel holds the route", probe, got.Interface, iface)
		}
		log.Printf("tunnel %s: route to %s goes through %s", iface, probe, got.Interface)
	}
	return nil
}

// pinEndpoint keeps the gateway endpoint on the route it has now, outside the
// tunnel. The result is read back: route(8) on macOS reports success even when
// the kernel refused the change.
func (m *Manager) pinEndpoint(ctx context.Context, iface, endpoint string, st *tunnelState) error {
	host, err := resolveHost(endpoint)
	if err != nil {
		return err
	}
	family := "-inet"
	if strings.Contains(host, ":") {
		family = "-inet6"
	}
	lookup := func() Route {
		out, err := m.Runner.Run(ctx, "route", "-n", "get", family, host)
		if err != nil {
			return Route{}
		}
		return ParseRoute(out)
	}
	if strings.HasPrefix(lookup().Interface, "lo") {
		// This machine itself: never routed anywhere else.
		return nil
	}
	// A host route left over from another network would win over the new one.
	_, _ = m.Runner.Run(ctx, "route", "-q", "-n", "delete", family, host)
	via := lookup()
	if via.Interface == "" {
		return fmt.Errorf("no network route to the VPN server %s", host)
	}
	target := []string{"-interface", via.Interface}
	if via.Gateway != "" {
		target = []string{"-gateway", via.Gateway}
	}
	if err := m.run(ctx, "route", append([]string{"-q", "-n", "add", family, host}, target...)...); err != nil {
		return err
	}
	st.Endpoint = host
	if got := lookup(); got.Interface != via.Interface {
		return fmt.Errorf("the route to the VPN server %s uses %q instead of %q", host, got.Interface, via.Interface)
	}
	log.Printf("tunnel %s: server %s stays on %s via %q", iface, host, via.Interface, via.Gateway)
	return nil
}

// setDNS points every enabled network service at the tunnel resolver and
// remembers the previous values, exactly like wg-quick does, so Remove can put
// the machine back the way it was.
func (m *Manager) setDNS(ctx context.Context, servers []string, st *tunnelState) error {
	services, err := m.services()
	if err != nil {
		return err
	}
	if st.DNS == nil {
		st.DNS = map[string]string{}
	}
	if st.Search == nil {
		st.Search = map[string]string{}
	}
	orig, haveOrig := m.readOriginal()
	if !haveOrig {
		orig = originalDNS{DNS: map[string]string{}, Search: map[string]string{}}
	}
	for _, service := range services {
		if saved, ok := orig.DNS[service]; ok {
			st.DNS[service] = saved
		} else if before := m.dnsValue("-getdnsservers", service); before != "" {
			st.DNS[service] = SavedDNS(before, servers)
			orig.DNS[service] = st.DNS[service]
		}
		if saved, ok := orig.Search[service]; ok {
			st.Search[service] = saved
		} else if search := m.dnsValue("-getsearchdomains", service); search != "" {
			st.Search[service] = search
			orig.Search[service] = search
		}
	}
	// Recorded before anything changes, so it survives a crash below.
	if raw, err := json.Marshal(orig); err == nil {
		if err := os.WriteFile(m.originalPath(), raw, 0o600); err != nil {
			return fmt.Errorf("save the DNS to restore: %w", err)
		}
	}
	for _, service := range services {
		if err := ctx.Err(); err != nil {
			return err
		}
		args := append([]string{"-setdnsservers", service}, servers...)
		if _, err := m.netsetup(args...); err != nil {
			return err
		}
		if _, err := m.netsetup("-setsearchdomains", service, "Empty"); err != nil {
			return err
		}
	}
	return nil
}

// netsetup runs one networksetup call with its own deadline.
func (m *Manager) netsetup(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), netCallTimeout)
	defer cancel()
	return m.Runner.Run(ctx, "networksetup", args...)
}

func (m *Manager) dnsValue(args ...string) string {
	out, err := m.netsetup(args...)
	if err != nil {
		return ""
	}
	// networksetup prints a sentence with spaces when nothing is configured.
	if strings.Contains(out, " ") {
		return "Empty"
	}
	return strings.TrimSpace(out)
}

// services lists the enabled network services backed by a hardware device
// (Wi-Fi, Ethernet, ...). Services of other VPN apps have no device; their DNS
// is not ours to change, and networksetup can hang on them. The plain list is
// used only when the service order cannot be read.
func (m *Manager) services() ([]string, error) {
	if out, err := m.netsetup("-listnetworkserviceorder"); err == nil {
		if services := HardwareServices(ParseServiceOrder(out)); len(services) > 0 {
			return services, nil
		}
	}
	out, err := m.netsetup("-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	var services []string
	for i, line := range strings.Split(out, "\n") {
		if i == 0 {
			continue
		}
		service := strings.TrimSpace(line)
		if service == "" || strings.HasPrefix(service, "*") {
			continue
		}
		services = append(services, service)
	}
	if len(services) == 0 {
		return nil, errors.New("no enabled network service found for DNS")
	}
	return services, nil
}

func (m *Manager) run(ctx context.Context, exe string, args ...string) error {
	_, err := m.Runner.Run(ctx, exe, args...)
	return err
}

// Remove tears the tunnel down: the process, then DNS back to what it was.
func (m *Manager) Remove(ctx context.Context, name string) error {
	if err := wireguard.ValidateName(name); err != nil {
		return err
	}
	defer m.closeRelay(name)
	st, ok := m.readState(name)
	if !ok {
		_ = os.Remove(filepath.Join(nameDir, name+".name"))
		// A tunnel that died before its state was saved can still have
		// changed DNS; the saved original puts it back.
		if orig, have := m.readOriginal(); have {
			m.restoreDNS(orig.DNS, orig.Search)
			log.Printf("tunnel %s: DNS put back from the saved original", name)
		}
		return nil
	}
	// Sent but nothing received points at the network, nothing sent at routing.
	if status, err := m.Status(ctx, name); err == nil && len(status.Peers) > 0 {
		p := status.Peers[0]
		log.Printf("tunnel %s closing: handshake %d, received %d bytes, sent %d bytes", st.Iface, p.LatestHandshake, p.RxBytes, p.TxBytes)
	}
	if st.PID > 0 {
		if err := stopProcess(st.PID); err != nil {
			return err
		}
	}
	m.restoreNetwork(st)
	_ = os.Remove(filepath.Join(nameDir, name+".name"))
	_ = os.Remove(filepath.Join(nameDir, st.Iface+".sock"))
	_ = os.Remove(m.statePath(name))
	_ = os.Remove(filepath.Join(m.Dir, name+".conf"))
	m.mu.Lock()
	delete(m.procs, name)
	delete(m.statusLogged, name)
	m.mu.Unlock()
	log.Printf("tunnel %s on %s: closed, routes and DNS put back", name, st.Iface)
	return nil
}

// restoreNetwork undoes what outlives the utun interface: the host route to the
// gateway endpoint and the DNS settings. It has its own deadline, because a
// cancelled request must not stop the machine from being put back.
func (m *Manager) restoreNetwork(st tunnelState) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if st.Endpoint != "" {
		family := "inet"
		if strings.Contains(st.Endpoint, ":") {
			family = "inet6"
		}
		if err := m.run(ctx, "route", "-q", "-n", "delete", "-"+family, st.Endpoint); err != nil {
			log.Printf("remove endpoint route: %v", err)
		}
	}
	m.restoreDNS(st.DNS, st.Search)
}

// restoreDNS puts DNS back and forgets the saved original only when every
// service took its old value; otherwise the next start or teardown tries again.
// Each call has its own deadline and Wi-Fi/Ethernet go first, so one service
// that hangs cannot leave the machine without name resolution.
func (m *Manager) restoreDNS(dns, search map[string]string) {
	if orig, ok := m.readOriginal(); ok {
		dns, search = orig.DNS, orig.Search
	}
	if len(dns) == 0 && len(search) == 0 {
		return
	}
	seen := map[string]bool{}
	var names []string
	for _, set := range []map[string]string{dns, search} {
		for service := range set {
			if !seen[service] {
				seen[service] = true
				names = append(names, service)
			}
		}
	}
	ok := true
	for _, service := range RestoreOrder(names) {
		if value, have := dns[service]; have {
			if _, err := m.netsetup(RestoreArgs("-setdnsservers", service, value)...); err != nil {
				log.Printf("restore DNS of %q: %v", service, err)
				ok = false
			}
		}
		if value, have := search[service]; have {
			if _, err := m.netsetup(RestoreArgs("-setsearchdomains", service, value)...); err != nil {
				log.Printf("restore search domains of %q: %v", service, err)
				ok = false
			}
		}
	}
	if ok {
		_ = os.Remove(m.originalPath())
	}
	m.flushDNSCache()
}

// flushDNSCache drops answers cached while the tunnel resolver was in use, so
// names resolve through the restored DNS at once.
func (m *Manager) flushDNSCache() {
	for _, cmd := range [][]string{{"dscacheutil", "-flushcache"}, {"killall", "-HUP", "mDNSResponder"}} {
		ctx, cancel := context.WithTimeout(context.Background(), flushTimeout)
		if _, err := m.Runner.Run(ctx, cmd[0], cmd[1:]...); err != nil {
			log.Printf("flush DNS cache (%s): %v", cmd[0], err)
		}
		cancel()
	}
}

func (m *Manager) closeRelay(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if client := m.relays[name]; client != nil {
		client.Close()
		delete(m.relays, name)
	}
}

func (m *Manager) readState(name string) (tunnelState, bool) {
	raw, err := os.ReadFile(m.statePath(name))
	if err != nil {
		return tunnelState{}, false
	}
	var st tunnelState
	if json.Unmarshal(raw, &st) != nil {
		return tunnelState{}, false
	}
	return st, true
}

// Status reports the tunnel as the desktop expects: absent when the process is
// gone, otherwise the counters and handshake from the UAPI socket.
func (m *Manager) Status(ctx context.Context, name string) (wireguard.Status, error) {
	if err := wireguard.ValidateName(name); err != nil {
		return wireguard.Status{}, err
	}
	st, ok := m.readState(name)
	if !ok || st.PID <= 0 || !alive(st.PID) {
		return wireguard.Status{Present: false, Name: name, Peers: nil}, nil
	}
	m.mu.Lock()
	client := m.relays[name]
	m.mu.Unlock()
	if client != nil && client.Closed() {
		// Nothing can pass any more: the app reconnects with a fresh relay.
		log.Printf("tunnel %s: relay closed, reporting tunnel down", name)
		return wireguard.Status{Present: false, Name: name, Peers: nil}, nil
	}
	reply, err := uapi(filepath.Join(nameDir, st.Iface+".sock"), "get=1\n\n")
	if err != nil {
		// The daemon is alive but its socket was slow or answered in part.
		// Reporting that as "gone" made the app tear down a working tunnel;
		// an error makes it ask again instead.
		log.Printf("tunnel %s: status read failed, will retry: %v", name, err)
		return wireguard.Status{}, err
	}
	parsed, err := ParseUAPI(name, reply)
	if err != nil {
		return wireguard.Status{}, err
	}
	m.logCounters(name, st.Iface, parsed)
	return parsed, nil
}

// resolveHost turns the endpoint host into an address: "route -n" needs a
// literal, and the endpoint may be given as a name.
func resolveHost(host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return host, nil
	}
	addrs, err := net.LookupHost(host)
	if err != nil {
		return "", fmt.Errorf("endpoint host %q cannot be resolved: %w", host, err)
	}
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil && ip.To4() != nil {
			return a, nil
		}
	}
	return addrs[0], nil
}

// alive reports whether the tunnel process still runs. After a reboot the saved
// pid may belong to another program, which root must never signal.
func alive(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	out, err := exec.Command("/bin/ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
	return err == nil && strings.Contains(string(out), "wireguard-go")
}

// stopProcess ends the wireguard-go process and waits for it to be gone; the
// routes and the address disappear with the interface.
func stopProcess(pid int) error {
	if !alive(pid) {
		return nil
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("stop tunnel process %d: %w", pid, err)
	}
	deadline := time.Now().Add(stopTimeout)
	for time.Now().Before(deadline) {
		if !alive(pid) {
			return nil
		}
		time.Sleep(pollEvery)
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("kill tunnel process %d: %w", pid, err)
	}
	return nil
}

// errIncomplete is a reply that stopped before its end: the socket is there,
// but this one answer cannot be trusted.
var errIncomplete = errors.New("incomplete reply from wireguard-go")

// uapi talks to wireguard-go's userspace configuration socket. A reply counts
// only when it is complete: it ends with a blank line after its errno.
func uapi(sock, request string) (string, error) {
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return "", err
	}
	if _, err := conn.Write([]byte(request)); err != nil {
		return "", err
	}
	const maxReply = 256 * 1024
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			sb.Write(buf[:n])
			if sb.Len() > maxReply {
				return "", errors.New("uapi reply too large")
			}
			if strings.HasSuffix(sb.String(), "\n\n") {
				break
			}
		}
		if err != nil {
			if strings.HasSuffix(sb.String(), "\n\n") {
				break
			}
			return "", fmt.Errorf("%w: %v", errIncomplete, err)
		}
	}
	if !strings.Contains(sb.String(), "errno=") {
		return "", errIncomplete
	}
	return sb.String(), nil
}

// logCounters writes the peer counters now and then. "received" growing is
// what proves data comes back, not just the 92 byte handshake answer.
func (m *Manager) logCounters(name, iface string, status wireguard.Status) {
	if len(status.Peers) == 0 {
		return
	}
	m.mu.Lock()
	due := time.Since(m.statusLogged[name]) >= statusLogEvery
	if due {
		m.statusLogged[name] = time.Now()
	}
	m.mu.Unlock()
	if !due {
		return
	}
	p := status.Peers[0]
	ago := "never"
	if p.LatestHandshake > 0 {
		ago = time.Since(time.Unix(p.LatestHandshake, 0)).Round(time.Second).String() + " ago"
	}
	log.Printf("tunnel %s on %s: handshake %s, received %d bytes, sent %d bytes", name, iface, ago, p.RxBytes, p.TxBytes)
}
