package daemon

import (
	"context"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/watch"
)

// monitorLoop periodically snapshots host state and emits a state event only
// when something the ladder cares about changed on the active interface.
// Netlink events arrive faster; polling is the safety net that also refreshes
// neighbour state after probes have driven ARP.
func (d *Daemon) monitorLoop(ctx context.Context) {
	t := time.NewTicker(d.opts.MonitorInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.monitorOnce(ctx)
		}
	}
}

func (d *Daemon) monitorOnce(ctx context.Context) {
	snap, err := d.opts.Snapshotter.Snapshot(ctx)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		d.mu.Lock()
		d.snapshotErr = err.Error()
		d.mu.Unlock()
		return
	}
	if snap.At.IsZero() {
		snap.At = d.now()
	}

	ifc := snap.Active(d.opts.Iface)
	active := ""
	if ifc != nil {
		active = ifc.Name
	}

	d.mu.Lock()
	prev, hadPrev := d.snap, d.haveSnap
	ssid := d.ssids[active]
	d.snap = snap
	d.haveSnap = true
	d.activeIface = active
	d.activeSSID = ssid
	d.snapshotErr = ""
	d.mu.Unlock()

	// A forced snapshot re-emits the whole state even when nothing changed:
	// after a suspend or a clock step the recorder must look again instead of
	// trusting what it remembers.
	force := d.forceSnapshot.Swap(false)
	if force {
		hadPrev = false
	}

	for _, ev := range diffSnapshots(prev, hadPrev, snap, d.opts.Iface, d.now()) {
		d.emit(ev)
	}

	if active == "" {
		return
	}
	gwStr := ""
	if gw := snap.Gateway(); gw.IsValid() {
		gwStr = gw.String()
	}
	key := active + "|" + snap.GatewayMAC + "|" + gwStr + "|" + ssid
	d.mu.RLock()
	changed := key != d.lastNetworkKey
	d.mu.RUnlock()
	if !changed {
		return
	}
	id, err := d.st.ObserveNetwork(ctx, d.now(), active, gwStr, snap.GatewayMAC, ssid)
	if err != nil {
		return
	}
	d.mu.Lock()
	d.lastNetworkKey = key
	d.networkIdentity = id
	d.mu.Unlock()
}

// Interface policy: the default-route interface is the active one (unless
// explicitly overridden) and is the interface whose link, address and gateway
// state is tracked as a state timeline. Other interfaces are recorded
// passively through the netlink watcher.
//
// diffSnapshots compares the active interface in two snapshots. With hadPrev
// false (first snapshot) it emits the full baseline state. Event shapes match
// what doctor.Evaluate reads, so stored timelines replay identically.
func diffSnapshots(prev watch.Snapshot, hadPrev bool, cur watch.Snapshot, override string, at time.Time) []event.Event {
	curIfc := cur.Active(override)
	var prevIfc *watch.Iface
	if hadPrev {
		prevIfc = prev.Active(override)
	}
	curName, prevName := "", ""
	if curIfc != nil {
		curName = curIfc.Name
	}
	if prevIfc != nil {
		prevName = prevIfc.Name
	}
	sameIface := hadPrev && prevIfc != nil && curIfc != nil && prevName == curName

	emit := func(layer event.Layer, kind string, data map[string]any) event.Event {
		return event.New(at, curName, layer, kind, data)
	}
	var out []event.Event

	// --- link.state ---------------------------------------------------------
	curUp, curCarrier := false, false
	if curIfc != nil {
		curUp, curCarrier = curIfc.Up, curIfc.Carrier
	}
	prevUp, prevCarrier := false, false
	if hadPrev && prevIfc != nil {
		prevUp, prevCarrier = prevIfc.Up, prevIfc.Carrier
	}
	linkChanged := !hadPrev || curName != prevName ||
		(prevIfc == nil) != (curIfc == nil) || curUp != prevUp || curCarrier != prevCarrier
	if linkChanged {
		out = append(out, emit(event.LayerLink, event.KindLinkState, map[string]any{
			"up": curUp, "carrier": curCarrier,
		}))
	}
	if curIfc == nil {
		return out
	}

	// --- address.state ------------------------------------------------------
	usable, linkLocal := watch.ClassifyAddrs(*curIfc)
	var prevUsable, prevLinkLocal []string
	if sameIface {
		prevUsable, prevLinkLocal = watch.ClassifyAddrs(*prevIfc)
	}
	if !sameIface || !sameStrings(prevUsable, usable) || !sameStrings(prevLinkLocal, linkLocal) {
		out = append(out, emit(event.LayerAddress, event.KindAddressState, map[string]any{
			"usable": usable, "link_local": linkLocal,
		}))
	}

	// --- gateway.state ------------------------------------------------------
	if gw := cur.Gateway(); gw.IsValid() {
		gwIP := gw.String()
		prevGW, prevMAC, prevNeigh := "", "", ""
		if sameIface {
			if pg := prev.Gateway(); pg.IsValid() {
				prevGW, prevMAC, prevNeigh = pg.String(), prev.GatewayMAC, prev.GatewayNeigh
			}
		}
		if !sameIface || gwIP != prevGW || cur.GatewayMAC != prevMAC || cur.GatewayNeigh != prevNeigh {
			out = append(out, emit(event.LayerGateway, event.KindGatewayState, map[string]any{
				"ip":       gwIP,
				"mac":      cur.GatewayMAC,
				"neigh":    cur.GatewayNeigh,
				"resolved": gatewayResolved(cur.GatewayMAC, cur.GatewayNeigh),
			}))
		}
	}
	return out
}

// gatewayResolved mirrors the doctor's neighbour verdict: a neighbour entry
// that is failed or incomplete means ARP did not resolve, a resolved family
// state (or any known MAC) means it did, and an empty table means unknown —
// which for the timeline is reported as not resolved.
func gatewayResolved(mac, neigh string) bool {
	switch neigh {
	case watch.NeighFailed, watch.NeighIncomplete:
		return false
	case watch.NeighReachable, watch.NeighStale, watch.NeighDelay,
		watch.NeighProbe, watch.NeighPermanent:
		return true
	}
	return mac != ""
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
