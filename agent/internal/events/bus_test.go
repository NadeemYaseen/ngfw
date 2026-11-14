package events

import "testing"

func TestPublishSubscribe(t *testing.T) {
	b := New()
	s := b.Subscribe(2)
	defer s.Close()
	b.Publish("a", 1)
	b.Publish("b", 2)
	b.Publish("c", 3) // dropped: buffer full
	if !s.Lagged() {
		t.Fatal("lag not detected")
	}
	ev := <-s.C()
	if ev.Type != "a" || ev.Data != 1 || ev.Time.IsZero() {
		t.Fatalf("event = %+v", ev)
	}
	if (<-s.C()).Type != "b" {
		t.Fatal("order")
	}
	if b.Subscribers() != 1 {
		t.Fatal("count")
	}
	s.Close()
	s.Close()
	if b.Subscribers() != 0 {
		t.Fatal("close")
	}
	b.Publish("after-close", nil) // must not panic or block
}
