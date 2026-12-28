package daemon

import (
	"context"
	"encoding/json"
	"time"

	"github.com/lanpus/lastgasp/internal/detect"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/store"
)

// detectConsumer feeds the event stream to the detector and persists what it
// finds. The detector is pure: it never touches the database, so the verdict
// it produces is the same one a replay from the stored events produces.
func (d *Daemon) detectConsumer(sub *event.Subscription) {
	for ev := range sub.C() {
		d.applyDetectStep(d.detector.Handle(ev))
	}
}

// applyDetectStep writes the incidents that changed and applies the
// detector's requests to the rest of the daemon.
func (d *Daemon) applyDetectStep(step detect.Step) {
	for _, inc := range step.Incidents {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := d.st.UpsertIncident(ctx, inc); err != nil {
			d.mu.Lock()
			d.detectErrors++
			d.detectLastErr = err.Error()
			d.mu.Unlock()
		}
		cancel()
		if d.capture != nil {
			d.scheduleCapture(inc)
		}
	}
	if step.Speedup > 0 {
		d.sched.SetSpeedup(step.Speedup)
	}
	if step.ForceSnapshot {
		// The recorder must look again: after a suspend or a clock step the
		// state it knows may be stale.
		d.forceSnapshot.Store(true)
	}
}

// recordRestartGap marks the hole between two daemon runs. The recorder was
// not watching, so anything that was open when the previous run stopped is
// closed as unknown, never as recovered.
func (d *Daemon) recordRestartGap(ctx context.Context, at time.Time) {
	d.st.Append(event.New(at, "", event.LayerSystem, event.KindCoverageGap, map[string]any{
		"reason": "daemon restarted",
	}))
	if _, err := d.st.Flush(ctx); err != nil {
		d.mu.Lock()
		d.detectErrors++
		d.detectLastErr = err.Error()
		d.mu.Unlock()
		return
	}
	d.closeStaleIncidents(ctx, at)
}

// closeStaleIncidents closes incidents left open by a previous run. The
// verdict is read back from the stored evidence, which now contains the
// restart gap, so the verdict is unknown with a coverage gap.
func (d *Daemon) closeStaleIncidents(ctx context.Context, at time.Time) {
	open, err := d.st.OpenIncidents(ctx)
	if err != nil {
		return
	}
	for _, inc := range open {
		inc.Phase = store.IncidentUnknown
		inc.CloseReason = "daemon restart"
		inc.CoverageGap = true
		inc.EndedAt = at
		inc.ClosedAt = at
		inc.WindowTo = at
		inc.UpdatedAt = at
		if events, err := d.st.IncidentEvidence(ctx, inc); err == nil {
			inc.Verdict = detect.VerdictJSON(detect.VerdictFor(inc, events))
		}
		if err := d.st.UpsertIncident(ctx, inc); err != nil {
			d.mu.Lock()
			d.detectErrors++
			d.detectLastErr = err.Error()
			d.mu.Unlock()
			continue
		}
		// A restart can close an incident whose lead-up is still on disk.
		// Preserve the existing verdict and never replace previously saved evidence.
		if d.capture != nil && d.capture.disk != nil {
			_, exists, err := d.st.EvidenceByIncidentAndKind(ctx, inc.ID, store.EvidenceCapture)
			if err != nil {
				d.capture.fail(err)
			} else if !exists {
				d.captureIncident(ctx, inc)
			}
		}
	}
}

// Incidents returns the stored incidents, newest first.
func (d *Daemon) Incidents(ctx context.Context, limit int) ([]store.Incident, error) {
	return d.st.Incidents(ctx, limit)
}

// IncidentByID returns one stored incident.
func (d *Daemon) IncidentByID(ctx context.Context, id string) (store.Incident, bool, error) {
	return d.st.IncidentByID(ctx, id)
}

// ReplayIncident recomputes an incident's verdict from the stored events
// alone. The result must equal the verdict the daemon stored: that is the
// replay parity the build plan asks for.
func (d *Daemon) ReplayIncident(ctx context.Context, id string) (store.Incident, json.RawMessage, error) {
	inc, ok, err := d.st.IncidentByID(ctx, id)
	if err != nil {
		return store.Incident{}, nil, err
	}
	if !ok {
		return store.Incident{}, nil, store.ErrNoIncident
	}
	events, err := d.st.IncidentEvidence(ctx, inc)
	if err != nil {
		return inc, nil, err
	}
	return inc, detect.VerdictJSON(detect.VerdictFor(inc, events)), nil
}
