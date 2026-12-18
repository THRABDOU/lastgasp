package daemon

import (
	"context"
	"fmt"
	"sync"

	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/probe"
	"github.com/lanpus/lastgasp/internal/watch"
)

// Each layer has one scheduler job. A cycle runs that layer's probes with at
// most MaxParallel in flight, puts every result on the bus, and reports
// whether the layer looked healthy so the scheduler can back off on failures.

func (d *Daemon) snapshot() watch.Snapshot {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.snap
}

func (d *Daemon) activeIfaceName() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.activeIface
}

func (d *Daemon) countProbe(layer event.Layer, ok bool) {
	now := d.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	c := d.probeStats[layer]
	if c == nil {
		c = &probeCounter{}
		d.probeStats[layer] = c
	}
	c.Probes++
	c.LastAt = now
	c.LastOK = ok
	if ok {
		c.OK++
	} else {
		c.Failed++
	}
}

// nextCycle returns the id of the next probe round. Every result of one
// round carries the same id, so the detector can judge a whole round as one
// observation of the layer instead of counting packets.
func (d *Daemon) nextCycle() string {
	return fmt.Sprintf("c%d", d.cycleSeq.Add(1))
}

// probeGateway sends one ICMP echo to the default gateway, when a pinger is
// available and a gateway exists. With no pinger or no gateway it does
// nothing and reports healthy: an untested layer is not a failure.
func (d *Daemon) probeGateway(ctx context.Context) bool {
	if d.opts.NoICMP || d.opts.Pinger == nil {
		return true
	}
	gw := d.snapshot().Gateway()
	if !gw.IsValid() {
		return true
	}
	res := probe.ICMP(ctx, d.opts.Pinger, event.LayerGateway, event.RoleGateway, gw, d.opts.Timeout)
	if ctx.Err() != nil {
		return true
	}
	ev := res.Event(d.now(), d.activeIfaceName())
	ev.Cycle = d.nextCycle()
	d.emit(ev)
	d.countProbe(res.Layer, res.OK)
	return res.OK
}

func (d *Daemon) probeInternet(ctx context.Context) bool {
	tasks := make([]func(context.Context) probe.Result, 0, len(d.opts.InternetTargets))
	for _, target := range d.opts.InternetTargets {
		target := target
		tasks = append(tasks, func(ctx context.Context) probe.Result {
			return d.opts.TCPProbe(ctx, event.LayerInternet, event.RoleInternet, target, d.opts.Timeout)
		})
	}
	return d.runProbes(ctx, tasks)
}

func (d *Daemon) probeApp(ctx context.Context) bool {
	tasks := make([]func(context.Context) probe.Result, 0, len(d.opts.AppTargets))
	for _, target := range d.opts.AppTargets {
		target := target
		tasks = append(tasks, func(ctx context.Context) probe.Result {
			return d.opts.TCPProbe(ctx, event.LayerApp, event.RoleApp, target, d.opts.Timeout)
		})
	}
	return d.runProbes(ctx, tasks)
}

func (d *Daemon) probeDNS(ctx context.Context) bool {
	dns := d.snapshot().DNS
	if len(dns) == 0 {
		return true
	}
	name := d.opts.DNSName
	var tasks []func(context.Context) probe.Result
	if cfg, ok := probe.ParseAddr(dns[0]); ok {
		tasks = append(tasks, func(ctx context.Context) probe.Result {
			return d.opts.DNSProbe(ctx, event.RoleDNSConfigured, cfg, name, d.opts.Timeout)
		})
	}
	if pub, ok := probe.ParseAddr(d.opts.PublicResolver); ok {
		tasks = append(tasks, func(ctx context.Context) probe.Result {
			return d.opts.DNSProbe(ctx, event.RoleDNSPublic, pub, name, d.opts.Timeout)
		})
	}
	return d.runProbes(ctx, tasks)
}

// runProbes executes one layer cycle. At most MaxParallel probes are in flight
// at once. Results are emitted as events and counted; the cycle is healthy
// only when every probe that ran succeeded (or nothing ran).
func (d *Daemon) runProbes(ctx context.Context, tasks []func(context.Context) probe.Result) bool {
	if len(tasks) == 0 {
		return true
	}
	ifc := d.activeIfaceName()
	cycle := d.nextCycle()
	sem := make(chan struct{}, d.opts.MaxParallel)
	results := make(chan probe.Result, len(tasks))

	var wg sync.WaitGroup
	for _, task := range tasks {
		task := task
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			results <- task(ctx)
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	healthy := true
	ran := 0
	for res := range results {
		if ctx.Err() != nil {
			continue // shutting down: an interrupted probe proves nothing
		}
		ran++
		ev := res.Event(d.now(), ifc)
		ev.Cycle = cycle
		d.emit(ev)
		d.countProbe(res.Layer, res.OK)
		if !res.OK {
			healthy = false
		}
	}
	if ran == 0 {
		return true
	}
	return healthy
}
