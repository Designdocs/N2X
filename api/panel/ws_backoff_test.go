package panel

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func assertWait(t *testing.T, label string, got, ceiling time.Duration) {
	t.Helper()
	if got < ceiling/2 || got > ceiling {
		t.Fatalf("%s: wait %s outside [%s, %s]", label, got, ceiling/2, ceiling)
	}
}

func TestWSBackoffGrowsToCapWhilePanelIsDown(t *testing.T) {
	var b wsBackoff
	for i, ceiling := range []time.Duration{3, 6, 12, 24, 48, 60, 60} {
		assertWait(t, "attempt "+string(rune('1'+i)), b.next(time.Time{}, time.Now()), ceiling*time.Second)
	}
}

func TestWSBackoffRestartsOnlyAfterAStableSession(t *testing.T) {
	now := time.Now()
	b := wsBackoff{ceiling: wsMaxReconnectBackoff}
	// Dropped right after auth: still an unhealthy panel, keep waiting.
	assertWait(t, "short session", b.next(now.Add(-time.Second), now), wsMaxReconnectBackoff)
	// A node that had been online for a day must not wait a minute.
	assertWait(t, "stable session", b.next(now.Add(-24*time.Hour), now), wsMinReconnectBackoff)
	assertWait(t, "next failure", b.next(time.Time{}, now), 2*wsMinReconnectBackoff)
}

func TestWSBackoffSpreadsNodesApart(t *testing.T) {
	seen := map[time.Duration]bool{}
	for range 62 {
		b := wsBackoff{ceiling: wsMaxReconnectBackoff}
		seen[b.next(time.Time{}, time.Now()).Truncate(time.Second)] = true
	}
	if len(seen) < 10 {
		t.Fatalf("62 nodes landed in only %d distinct seconds", len(seen))
	}
}

func TestWSSessionRecordsAuthTimePerSession(t *testing.T) {
	auth := true
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		if auth {
			_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"event":"auth.success","data":{"node_id":1}}`))
		}
	}))
	defer srv.Close()

	d, err := newWSDriver(wsDriverConfig{URL: "ws" + strings.TrimPrefix(srv.URL, "http"), NodeID: 1, Token: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.runSession(); err == nil || d.authedAt.IsZero() {
		t.Fatalf("authenticated session: err=%v authedAt=%v", err, d.authedAt)
	}
	auth = false
	if err := d.runSession(); err == nil || !d.authedAt.IsZero() {
		t.Fatalf("a session without auth must not inherit the previous auth time: err=%v authedAt=%v", err, d.authedAt)
	}
}
