package ldapserver

import (
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ldap "github.com/vjeantet/goldap/message"
)

// rawSearchRequest returns a SearchRequest for base "dc=test" with filter
// (objectClass=*) and the given message id (1 to 32767).
func rawSearchRequest(messageID int) []byte {
	request := []byte{
		0x04, 0x07, 'd', 'c', '=', 't', 'e', 's', 't', // baseObject
		0x0a, 0x01, 0x02, // scope wholeSubtree
		0x0a, 0x01, 0x00, // derefAliases never
		0x02, 0x01, 0x00, // sizeLimit
		0x02, 0x01, 0x00, // timeLimit
		0x01, 0x01, 0x00, // typesOnly
		0x87, 0x0b, 'o', 'b', 'j', 'e', 'c', 't', 'C', 'l', 'a', 's', 's', // present
		0x30, 0x00, // attributes
	}
	search := append([]byte{0x63, byte(len(request))}, request...) // APPLICATION 3 SearchRequest
	id := []byte{0x02, 0x02, byte(messageID >> 8), byte(messageID)}
	packet := append(id, search...)
	return append([]byte{0x30, byte(len(packet))}, packet...)
}

func TestClientLimitsConcurrentRequests(t *testing.T) {
	const limit = 4
	const requests = 1000

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	var started, finished atomic.Int64
	value := ldap.AttributeValue(strings.Repeat("x", 256<<10))
	routes := NewRouteMux()
	routes.Search(func(w ResponseWriter, m *Message) {
		started.Add(1)
		defer finished.Add(1)
		e := NewSearchResultEntry("cn=test")
		e.AddAttribute("description", value)
		w.Write(e)
		w.Write(NewSearchResultDoneResponse(LDAPResultSuccess))
	})

	server := NewServer()
	server.MaxConcurrentRequests = limit
	_ = server.Handle(routes)
	server.Listener = ln
	served := make(chan struct{})
	go func() {
		_ = server.serve()
		close(served)
	}()

	// The client sends its requests and never reads a response, so the
	// server's writes block once the socket buffers are full.
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	var stream []byte
	for i := 1; i <= requests; i++ {
		stream = append(stream, rawSearchRequest(i)...)
	}
	if _, err := conn.Write(stream); err != nil {
		t.Fatalf("write: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for started.Load() < limit && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)

	running := started.Load() - finished.Load()
	t.Logf("%d of %d requests started, %d running", started.Load(), requests, running)
	if started.Load() < limit {
		t.Fatalf("expected at least %d requests to start, got %d", limit, started.Load())
	}
	if running > limit {
		t.Fatalf("expected at most %d requests running at once, got %d", limit, running)
	}

	// Closing the client lets the blocked writes fail, so the server can stop.
	_ = conn.Close()
	time.Sleep(200 * time.Millisecond)
	server.Stop()
	<-served
}

func TestClientLimitHoldsAgainstAbandons(t *testing.T) {
	const limit = 4
	const abandons = 2000

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	// The search's response is larger than the socket buffers, so with a
	// client that does not read it stays in flight while the abandons for it
	// arrive. The Abandon route answers, so each abandon also waits to write.
	value := ldap.AttributeValue(strings.Repeat("x", 8<<20))
	routes := NewRouteMux()
	routes.Search(func(w ResponseWriter, m *Message) {
		e := NewSearchResultEntry("cn=test")
		e.AddAttribute("description", value)
		w.Write(e)
		w.Write(NewSearchResultDoneResponse(LDAPResultSuccess))
	})
	routes.Abandon(func(w ResponseWriter, m *Message) {
		if target, ok := m.Client.GetMessageByID(int(m.GetAbandonRequest())); ok {
			target.Abandon()
		}
		w.Write(NewResponse(LDAPResultSuccess))
	})

	server := NewServer()
	server.MaxConcurrentRequests = limit
	_ = server.Handle(routes)
	server.Listener = ln
	served := make(chan struct{})
	go func() {
		_ = server.serve()
		close(served)
	}()

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if _, err := conn.Write(rawSearchRequest(1)); err != nil {
		t.Fatalf("write: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	before := runtime.NumGoroutine()

	// Eight-byte AbandonRequests for message 1, each with its own id.
	var stream []byte
	for i := 0; i < abandons; i++ {
		stream = append(stream, 0x30, 0x06, 0x02, 0x01, byte(2+i%100), 0x50, 0x01, 0x01)
	}
	if _, err := conn.Write(stream); err != nil {
		t.Fatalf("write: %v", err)
	}
	time.Sleep(time.Second)

	added := runtime.NumGoroutine() - before
	t.Logf("%d AbandonRequests sent, %d goroutines added (%d before)", abandons, added, before)
	if added > limit {
		t.Fatalf("expected at most %d goroutines added by abandons, got %d", limit, added)
	}

	_ = conn.Close()
	time.Sleep(200 * time.Millisecond)
	server.Stop()
	<-served
}
