//go:build linux

package watch

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/mdlayher/wifi"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/lanpus/lastgasp/internal/event"
)

// DefaultWatcher returns the Linux netlink watcher. It is purely passive: it
// subscribes to kernel notifications, it never changes host state.
func DefaultWatcher() Watcher {
	return WatcherFunc(watchLinux)
}

// watchLinux subscribes to link, address, route and neighbour notifications,
// and polls Wi-Fi station info every 30 seconds (wireless attributes have no
// dependable netlink multicast on every driver). It returns when ctx ends or
// when every subscription failed.
func watchLinux(ctx context.Context, emit func(event.Event)) error {
	done := make(chan struct{})
	var closeOnce sync.Once
	stop := func() { closeOnce.Do(func() { close(done) }) }
	defer stop()
	go func() {
		<-ctx.Done()
		stop()
	}()

	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	started := 0
	fail := func(what string, err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = fmt.Errorf("%s: %w", what, err)
		}
		mu.Unlock()
	}

	linkCh := make(chan netlink.LinkUpdate, 64)
	if err := netlink.LinkSubscribe(linkCh, done); err != nil {
		fail("link subscribe", err)
	} else {
		started++
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				case u, ok := <-linkCh:
					if !ok {
						return
					}
					emit(linkUpdateEvent(u))
				}
			}
		}()
	}

	addrCh := make(chan netlink.AddrUpdate, 64)
	if err := netlink.AddrSubscribe(addrCh, done); err != nil {
		fail("address subscribe", err)
	} else {
		started++
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				case u, ok := <-addrCh:
					if !ok {
						return
					}
					emit(addrUpdateEvent(u))
				}
			}
		}()
	}

	routeCh := make(chan netlink.RouteUpdate, 64)
	if err := netlink.RouteSubscribe(routeCh, done); err != nil {
		fail("route subscribe", err)
	} else {
		started++
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				case u, ok := <-routeCh:
					if !ok {
						return
					}
					if ev, keep := routeUpdateEvent(u); keep {
						emit(ev)
					}
				}
			}
		}()
	}

	neighCh := make(chan netlink.NeighUpdate, 64)
	if err := netlink.NeighSubscribe(neighCh, done); err != nil {
		fail("neighbour subscribe", err)
	} else {
		started++
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				case u, ok := <-neighCh:
					if !ok {
						return
					}
					if ev, keep := neighUpdateEvent(u); keep {
						emit(ev)
					}
				}
			}
		}()
	}

	if started == 0 {
		return firstErr
	}

	// Wi-Fi polling is best-effort: a machine with no wireless interface (or
	// no nl80211) simply produces no Wi-Fi events.
	wg.Add(1)
	go func() {
		defer wg.Done()
		pollWiFi(ctx, time.Now, emit)
	}()

	<-done
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if ctx.Err() != nil {
		return nil
	}
	if firstErr != nil {
		return firstErr
	}
	return context.Canceled
}

// --- netlink translation (pure, unit-tested) ---------------------------------

func linkUpdateEvent(u netlink.LinkUpdate) event.Event {
	attrs := u.Link.Attrs()
	up := attrs.Flags&net.FlagUp != 0
	carrier := linkCarrier(attrs, up)
	kind := event.KindLinkUp
	if !up || !carrier {
		kind = event.KindLinkDown
	}
	data := map[string]any{"up": up, "carrier": carrier}
	if attrs.MTU > 0 {
		data["mtu"] = attrs.MTU
	}
	if len(attrs.HardwareAddr) > 0 {
		data["mac"] = attrs.HardwareAddr.String()
	}
	return eventAt(attrs.Name, event.LayerLink, kind, data)
}

// linkCarrier reports whether the link is carrying traffic. LinkUpdate
// messages do not always carry operstate, so unknown with the up flag set is
// treated as up rather than inventing a carrier loss.
func linkCarrier(attrs *netlink.LinkAttrs, up bool) bool {
	if !up {
		return false
	}
	switch attrs.OperState {
	case netlink.OperNotPresent, netlink.OperDown, netlink.OperLowerLayerDown,
		netlink.OperDormant, netlink.OperTesting:
		return false
	}
	return true
}

func addrUpdateEvent(u netlink.AddrUpdate) event.Event {
	iface := ifaceByIndex(u.LinkIndex)
	data := map[string]any{"addr": u.LinkAddress.String(), "added": u.NewAddr}
	return eventAt(iface, event.LayerAddress, event.KindAddressChange, data)
}

// routeUpdateEvent keeps default IPv4 routes with a gateway: those are the ones
// that move the machine between networks. Interface routes are noise here.
func routeUpdateEvent(u netlink.RouteUpdate) (event.Event, bool) {
	r := u.Route
	if r.Family != 0 && r.Family != unix.AF_INET {
		return event.Event{}, false
	}
	if r.Dst != nil {
		ones, _ := r.Dst.Mask.Size()
		if ones != 0 {
			return event.Event{}, false
		}
	}
	if r.Gw == nil || r.Gw.IsUnspecified() {
		return event.Event{}, false
	}
	kind := event.KindRouteAdded
	if u.Type == unix.RTM_DELROUTE {
		kind = event.KindRouteGone
	}
	iface := ""
	if r.LinkIndex > 0 {
		iface = ifaceByIndex(r.LinkIndex)
	}
	data := map[string]any{
		"dst":    "default",
		"gw":     r.Gw.String(),
		"metric": r.Priority,
	}
	return eventAt(iface, event.LayerGateway, kind, data), true
}

// neighUpdateEvent reports IPv4 neighbour changes, including deletions.
func neighUpdateEvent(u netlink.NeighUpdate) (event.Event, bool) {
	n := u.Neigh
	if n.IP == nil {
		return event.Event{}, false
	}
	v4 := n.IP.To4()
	if v4 == nil {
		return event.Event{}, false
	}
	ip, ok := netip.AddrFromSlice(v4)
	if !ok {
		return event.Event{}, false
	}
	deleted := u.Type == unix.RTM_DELNEIGH
	state := neighState(n.State)
	if deleted {
		state = "deleted"
	}
	mac := ""
	if len(n.HardwareAddr) > 0 {
		mac = n.HardwareAddr.String()
	}
	data := map[string]any{"ip": ip.String(), "mac": mac, "neigh": state, "deleted": deleted}
	iface := ""
	if n.LinkIndex > 0 {
		iface = ifaceByIndex(n.LinkIndex)
	}
	return eventAt(iface, event.LayerGateway, event.KindNeighChange, data), true
}

func ifaceByIndex(index int) string {
	if index <= 0 {
		return ""
	}
	link, err := netlink.LinkByIndex(index)
	if err != nil {
		return ""
	}
	return link.Attrs().Name
}

// --- Wi-Fi polling ------------------------------------------------------------

type wifiState struct {
	iface  string
	ssid   string
	bssid  string
	signal int
}

// pollWiFi emits wifi.change when the association or the signal bucket moves.
// Sampling starts immediately (so the first status has the SSID), then every
// 30 seconds; normal dBm jitter is rounded to 5 dBm steps.
func pollWiFi(ctx context.Context, now func() time.Time, emit func(event.Event)) {
	client, err := wifi.New()
	if err != nil {
		return
	}
	defer client.Close()

	last := map[string]wifiState{}
	sample := func() {
		ifaces, err := client.Interfaces()
		if err != nil {
			return
		}
		for _, ifi := range ifaces {
			if ifi.Name == "" || ifi.Type != wifi.InterfaceTypeStation {
				continue
			}
			var ssid, bssid string
			if bss, err := client.BSS(ifi); err == nil && bss != nil {
				ssid = bss.SSID
				if len(bss.BSSID) > 0 {
					bssid = bss.BSSID.String()
				}
			}
			signal := 0
			haveSignal := false
			if stats, err := client.StationInfo(ifi); err == nil && len(stats) > 0 {
				signal = stats[0].Signal
				haveSignal = true
			}
			key := wifiState{iface: ifi.Name, ssid: ssid, bssid: bssid, signal: (signal / 5) * 5}
			if prev, ok := last[ifi.Name]; ok && prev == key {
				continue
			}
			last[ifi.Name] = key
			data := map[string]any{"ssid": ssid, "bssid": bssid, "signal_dbm": signal}
			if !haveSignal {
				data["signal_dbm"] = nil
			}
			emit(event.New(now().UTC(), ifi.Name, event.LayerLink, event.KindWifiChange, data))
		}
	}

	sample()
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sample()
		}
	}
}
