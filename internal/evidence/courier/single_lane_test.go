// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package courier

import "context"

// deliverHead offers the head of the lane holding the whole queue's oldest
// artifact. It is a convenience for a queue with one lane.
func (w *DeliveryWorker) deliverHead(ctx context.Context) (bool, error) {
	head, ok := w.queue.Peek()
	if !ok {
		return false, nil
	}
	_, delivered, err := w.lane(artifactLane(head)).deliverHead(ctx)
	return delivered, err
}

// recordFailure records err against the lane holding the oldest artifact as
// the run loop records a failure that backs off: scheduling the back-off
// records it. It is a convenience for a queue with one lane.
func (w *DeliveryWorker) recordFailure(err error) {
	head, ok := w.queue.Peek()
	if !ok {
		return
	}
	l := w.lane(artifactLane(head))
	l.scheduleBackoff(l.attempted.ID, err)
}

func artifactLane(queued QueuedArtifact) LaneKey {
	return LaneKey{Device: recordDevice(queued.Payload), Lane: LaneOf(queued.Type)}
}
