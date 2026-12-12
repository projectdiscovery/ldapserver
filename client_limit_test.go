package ldapserver

import (
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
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

// serveLimitTest starts server on a local listener and returns a raw client
// connection to it. Cleanup closes the connection, then stops the server.
func serveLimitTest(t *testing.T, server *Server) net.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server.Listener = ln
	served := make(chan struct{})
	go func() {
		_ = server.serve()
		close(served)
	}()
	t.Cleanup(func() {
		server.Stop()
		<-served
	})

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// A client that fills every slot with requests that end only when abandoned
// (like persistent searches), sends one more and disconnects must not keep
// its connection: once ReadTimeout passes without a free slot the connection
// is closed, which abandons the requests and releases their goroutines.
func TestClientLimitWaitEndsAtReadTimeout(t *testing.T) {
	const limit = 2

	var started, ended atomic.Int64
	routes := NewRouteMux()
	routes.Search(func(w ResponseWriter, m *Message) {
		started.Add(1)
		defer ended.Add(1)
		<-m.Done
	})

	closed := make(chan struct{})
	server := NewServer()
	server.MaxConcurrentRequests = limit
	server.ReadTimeout = 300 * time.Millisecond
	server.OnClientClose = func(net.Conn, any) { close(closed) }
	_ = server.Handle(routes)
	before := runtime.NumGoroutine()
	conn := serveLimitTest(t, server)

	var stream []byte
	for i := 1; i <= limit+1; i++ {
		stream = append(stream, rawSearchRequest(i)...)
	}
	if _, err := conn.Write(stream); err != nil {
		t.Fatalf("write: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for started.Load() < limit && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if started.Load() != limit {
		t.Fatalf("expected %d requests to start, got %d", limit, started.Load())
	}
	_ = conn.Close()

	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatalf("connection still open 5s after the client left (ReadTimeout %v); %d of %d requests ended",
			server.ReadTimeout, ended.Load(), limit)
	}
	if ended.Load() != limit {
		t.Fatalf("expected the %d running requests to be abandoned, %d ended", limit, ended.Load())
	}

	// The server's accept loop is the only goroutine left beyond the test's.
	deadline = time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before+1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+1 {
		t.Fatalf("expected at most %d goroutines after the connection closed, got %d", before+1, n)
	}
}

// An AbandonRequest must reach the request that holds the only slot: with a
// limit of 1, search 1 runs until it is abandoned, and search 3 can only start
// once the Abandon(1) read before it has freed that slot.
func TestClientAbandonReachesRequestHoldingTheSlot(t *testing.T) {
	started := make(chan struct{})
	routes := NewRouteMux()
	routes.Search(func(w ResponseWriter, m *Message) {
		if m.MessageID().Int() == 1 {
			close(started)
			<-m.Done
		}
		w.Write(NewSearchResultDoneResponse(LDAPResultSuccess))
	})

	server := NewServer()
	server.MaxConcurrentRequests = 1
	_ = server.Handle(routes)
	conn := serveLimitTest(t, server)

	if _, err := conn.Write(rawSearchRequest(1)); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Abandon(1) is only sent once search 1 runs, so it has a target.
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("search 1 did not start")
	}
	abandon := []byte{0x30, 0x06, 0x02, 0x01, 0x02, 0x50, 0x01, 0x01} // id 2, Abandon(1)
	if _, err := conn.Write(append(abandon, rawSearchRequest(3)...)); err != nil {
		t.Fatalf("write: %v", err)
	}

	done := map[int64]bool{}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for len(done) < 2 {
		packet, err := ber.ReadPacket(conn)
		if err != nil {
			t.Fatalf("expected SearchResultDone for searches 1 and 3, got %v before: %v", done, err)
		}
		if len(packet.Children) >= 2 && packet.Children[1].ClassType == ber.ClassApplication &&
			packet.Children[1].Tag == ber.Tag(ldap.TagSearchResultDone) {
			done[packet.Children[0].Value.(int64)] = true
		}
	}
	if !done[1] || !done[3] {
		t.Fatalf("expected SearchResultDone for searches 1 and 3, got %v", done)
	}
}
