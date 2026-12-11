package syntra

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type notificationDeliveryTransport struct {
	Transport
	suspended atomic.Bool
	calls     int // only the receive pump calls the gate
	waiting   chan struct{}
	resume    chan struct{}
	finished  chan struct{}
}

func (t *notificationDeliveryTransport) WithNotificationDelivery(admit func()) {
	t.calls++
	if t.calls == 2 {
		close(t.waiting)
		<-t.resume
		defer close(t.finished)
	}
	if !t.suspended.Load() {
		admit()
	}
}

func TestBufferedNotificationNotDeliveredAfterSuspend(t *testing.T) {
	gate := &notificationDeliveryTransport{waiting: make(chan struct{}), resume: make(chan struct{}), finished: make(chan struct{})}
	c, peer, ctx := alignmentClient(t, ClientConfig{}, func(base Transport) Transport {
		gate.Transport = base
		return gate
	})
	var resume sync.Once
	defer resume.Do(func() { close(gate.resume) })
	for _, payload := range []string{"before suspend", "buffered"} {
		raw := mustMarshal(NewNotificationFrame(1, &Notification{Payload: []byte(payload)}))
		if err := peer.Send(ctx, raw); err != nil {
			t.Fatal(err)
		}
	}
	awaitSignal(t, gate.waiting, "buffered frame to reach delivery gate")
	gate.suspended.Store(true)
	resume.Do(func() { close(gate.resume) })
	awaitSignal(t, gate.finished, "delivery decision")
	select {
	case got := <-c.Notifications():
		if string(got.GetPayload()) != "before suspend" {
			t.Fatalf("wrong notification after suspend: %v", got)
		}
	default:
		t.Fatal("notification admitted before suspend was lost")
	}
	select {
	case got := <-c.Notifications():
		t.Fatalf("notification crossed the suspend fence: %v", got)
	default:
	}
	if count, bytes := c.LossTotals(); count != 0 || bytes != 0 {
		t.Fatalf("suspend was counted as overflow: %d, %d", count, bytes)
	}
}

type notificationWaitContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *notificationWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestNextNotificationDistinguishesEmptyLossAndClose(t *testing.T) {
	c, err := OpenClient(ClientConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	c.notifyCh <- &Notification{}
	if event, err := c.NextNotification(ctx); err != nil || event.Notification == nil || len(event.Notification.GetPayload()) != 0 {
		t.Fatalf("empty notification = %+v, %v", event, err)
	}
	wait := &notificationWaitContext{Context: ctx, waiting: make(chan struct{})}
	done := make(chan struct{})
	var event NotificationEvent
	var receiveErr error
	go func() {
		defer close(done)
		event, receiveErr = c.NextNotification(wait)
	}()
	select {
	case <-wait.waiting:
	case <-ctx.Done():
		t.Fatal("notification wait was not reached")
	}
	c.recordPublicLoss(19)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("loss update did not wake the receiver")
	}
	if receiveErr != nil || event.Notification != nil || event.DroppedCount != 1 || event.DroppedBytes != 19 {
		t.Fatalf("loss event = %+v, %v", event, receiveErr)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if event, err := c.NextNotification(ctx); err != nil || event.Notification != nil || event.DroppedCount != 1 || event.DroppedBytes != 19 {
		t.Fatalf("closed notification stream = %+v, %v", event, err)
	}
}

func TestLossSnapshotPublishesOneCoherentGenerationPerDrop(t *testing.T) {
	c, err := OpenClient(ClientConfig{NotifyBuffer: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.core.helloFrame(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.core.activate(mustMarshal(NewReadyFrame(1, &ServerReady{ConnectionId: "test"}))); err != nil {
		t.Fatal(err)
	}
	notify := func(payload string) []byte {
		return mustMarshal(NewNotificationFrame(1, &Notification{Payload: []byte(payload)}))
	}
	// Leave the prefix in the core queue to force a core-level drop.
	if _, n, fatal := c.core.onFrame(notify("core prefix")); n != 1 || fatal != nil {
		t.Fatalf("core prefix = %d, %v", n, fatal)
	}
	_, _, first := c.lossSnapshot()
	if err := c.ingest(notify("123")); err != nil {
		t.Fatal(err)
	}
	awaitSignal(t, first, "core drop")
	count, size, second := c.lossSnapshot()
	if count != 1 || size != 3 {
		t.Fatalf("core drop = (%d,%d), want (1,3)", count, size)
	}
	_, _ = c.core.pollNotification()
	if err := c.ingest(notify("public prefix")); err != nil {
		t.Fatal(err)
	}
	if err := c.ingest(notify("456789")); err != nil {
		t.Fatal(err)
	}
	awaitSignal(t, second, "public drop")
	count, size, latest := c.lossSnapshot()
	if count != 2 || size != 9 || c.DroppedNotifications() != 1 || c.DroppedBytes() != 6 {
		t.Fatalf("combined loss = (%d,%d); public loss = (%d,%d)", count, size, c.DroppedNotifications(), c.DroppedBytes())
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-latest:
		t.Fatal("unchanged core snapshot broadcast another update")
	default:
	}
	if count, size := c.LossTotals(); count != 2 || size != 9 {
		t.Fatalf("closed loss = (%d,%d), want (2,9)", count, size)
	}
}
