package ldapserver

import (
	"bufio"
	"fmt"
	"net"
	"sync"
	"time"

	ldap "github.com/vjeantet/goldap/message"
)

type client struct {
	Numero        int
	srv           *Server
	rwc           net.Conn
	br            *bufio.Reader
	bw            *bufio.Writer
	chanOut       chan *ldap.LDAPMessage
	wg            sync.WaitGroup
	closing       chan bool
	shutdownDone  chan struct{}
	requestList   map[int]*Message
	mutex         sync.Mutex
	writeDone     chan bool
	rawData       []byte
	data          any
	handler       Handler
	hasOwnHandler bool
}

func (c *client) GetConn() net.Conn {
	return c.rwc
}

func (c *client) GetRaw() []byte {
	return c.rawData
}

// GetData returns the custom data associated with this client connection.
func (c *client) GetData() any {
	return c.data
}

// SetData associates arbitrary custom data with this client connection.
// This can be used by handlers to store per-connection state such as
// authentication results or session information.
func (c *client) SetData(data any) {
	c.data = data
}

func (c *client) SetConn(conn net.Conn) {
	c.rwc = conn
	c.br = bufio.NewReader(c.rwc)
	c.bw = bufio.NewWriter(c.rwc)
}

func (c *client) GetMessageByID(messageID int) (*Message, bool) {
	c.mutex.Lock()
	requestToAbandon, ok := c.requestList[messageID]
	c.mutex.Unlock()
	if ok {
		return requestToAbandon, true
	}
	return nil, false
}

func (c *client) Addr() net.Addr {
	return c.rwc.RemoteAddr()
}

func (c *client) ReadPacket() (*messagePacket, error) {
	mP, err := readMessagePacket(c.br, c.srv.maxMessageSize())
	c.rawData = make([]byte, len(mP.bytes))
	copy(c.rawData, mP.bytes)
	return mP, err
}

func (c *client) callOnClose() {
	if c == nil || c.srv == nil || c.srv.OnClientClose == nil {
		return
	}

	defer func() {
		if r := recover(); r != nil {
			log(c.Addr().String(), "panic in OnClientClose for client [%d]: %v", c.Numero, r)
		}
	}()

	c.srv.OnClientClose(c.rwc, c.data)
}

func (c *client) serve() {
	defer c.close()

	c.closing = make(chan bool)
	c.shutdownDone = make(chan struct{})

	// Create the ldap response queue to be writted to client (buffered to 20)
	// buffered to 20 means that If client is slow to handler responses, Server
	// Handlers will stop to send more respones
	c.chanOut = make(chan *ldap.LDAPMessage)
	c.writeDone = make(chan bool)
	// for each message in c.chanOut send it to client
	go func() {
		for msg := range c.chanOut {
			c.writeMessage(msg)
		}
		close(c.writeDone)
	}()

	// Listen for server signal to shutdown
	go func() {
		defer close(c.shutdownDone)
		for {
			select {
			case <-c.srv.chDone: // server signals shutdown process
				r := NewExtendedResponse(LDAPResultUnwillingToPerform)
				r.SetDiagnosticMessage("server is about to stop")
				r.SetResponseName(NoticeOfDisconnection)

				m := ldap.NewLDAPMessageWithProtocolOp(r)

				c.chanOut <- m
				c.rwc.SetReadDeadline(time.Now().Add(time.Millisecond))
				return
			case <-c.closing:
				return
			}
		}
	}()

	if onc := c.srv.OnNewConnection; onc != nil {
		if err := onc(c.rwc); err != nil {
			log(c.Addr().String(), "Error OnNewConnection: %s", err)
			return
		}
	}

	c.requestList = make(map[int]*Message)
	inFlight := make(chan struct{}, c.srv.maxConcurrentRequests())

	for {

		if c.srv.ReadTimeout != 0 {
			c.rwc.SetReadDeadline(time.Now().Add(c.srv.ReadTimeout))
		}
		if c.srv.WriteTimeout != 0 {
			c.rwc.SetWriteDeadline(time.Now().Add(c.srv.WriteTimeout))
		}

		//Read client input as a ASN1/BER binary message
		messagePacket, err := c.ReadPacket()
		if err != nil {
			if opErr, ok := err.(*net.OpError); ok && opErr.Timeout() {
				log(c.Addr().String(), "Sorry client %d, i can not wait anymore (reading timeout) ! %s", c.Numero, err)
			} else {
				log(c.Addr().String(), "Error readMessagePacket: %s", err)
			}
			return
		}

		//Convert ASN1 binaryMessage to a ldap Message
		message, err := messagePacket.readMessage()

		if err != nil {
			log(c.Addr().String(), "Error reading Message (%d bytes) : %s%s", len(messagePacket.bytes), err.Error(), c.dump(messagePacket.bytes))
			continue
		}
		log(c.Addr().String(), "<<< %d - %s - %d bytes%s", c.Numero, message.ProtocolOpName(), len(messagePacket.bytes), c.dump(messagePacket.bytes))

		// When message is an UnbindRequest, stop serving
		if _, ok := message.ProtocolOp().(ldap.UnbindRequest); ok {
			return
		}

		// If client requests a startTls, do not handle it in a
		// goroutine, connection has to remain free until TLS is OK
		// @see RFC https://tools.ietf.org/html/rfc4511#section-4.14.1
		if req, ok := message.ProtocolOp().(ldap.ExtendedRequest); ok {
			if req.RequestName() == NoticeOfStartTLS {
				c.wg.Add(1)
				c.ProcessRequestMessage(&message)
				continue
			}
		}

		// An AbandonRequest must reach a request that holds one of the slots
		// below, so it does not wait for one. It is handled here, not in a
		// goroutine, so a client cannot start an unbounded number of them; a
		// handler that writes a response holds up the reader instead.
		if _, ok := message.ProtocolOp().(ldap.AbandonRequest); ok {
			c.wg.Add(1)
			c.ProcessRequestMessage(&message)
			continue
		}

		// Wait for a free slot before reading the next request, so the number
		// of requests waiting for their responses to be written is bounded.
		// The wait is bounded by ReadTimeout like a read: nothing here sees
		// the client go away, and requests that end only on Abandon or Cancel
		// release their slots only once close() abandons them.
		var readTimeout <-chan time.Time
		if c.srv.ReadTimeout != 0 {
			readTimeout = time.After(c.srv.ReadTimeout)
		}
		select {
		case inFlight <- struct{}{}:
		case <-c.srv.chDone:
			return
		case <-readTimeout:
			log(c.Addr().String(), "client %d: no request finished within the read timeout", c.Numero)
			return
		}

		// TODO: go/non go routine choice should be done in the ProcessRequestMessage
		// not in the client.serve func
		c.wg.Add(1)
		go func() {
			defer func() { <-inFlight }()
			c.ProcessRequestMessage(&message)
		}()
	}

}

// close closes client,
// * stop reading from client
// * signals to all currently running request processor to stop
// * wait for all request processor to end
// * close client connection
// * signal to server that client shutdown is ok
func (c *client) close() {
	log(c.Addr().String(), "client %d close()", c.Numero)
	defer c.srv.wg.Done()

	close(c.closing)
	<-c.shutdownDone // wait for shutdown-listener goroutine to finish

	// stop reading from client
	c.rwc.SetReadDeadline(time.Now().Add(time.Millisecond))
	log(c.Addr().String(), "client %d close() - stop reading from client", c.Numero)

	// signals to all currently running request processor to stop
	c.mutex.Lock()
	for messageID, request := range c.requestList {
		log(c.Addr().String(), "Client %d close() - sent abandon signal to request[messageID = %d]", c.Numero, messageID)
		go request.Abandon()
	}
	c.mutex.Unlock()
	log(c.Addr().String(), "client %d close() - Abandon signal sent to processors", c.Numero)

	c.wg.Wait()      // wait for all current running request processor to end
	close(c.chanOut) // No more message will be sent to client, close chanOUT
	log(c.Addr().String(), "client [%d] request processors ended", c.Numero)

	<-c.writeDone // Wait for the last message sent to be written
	c.callOnClose()
	c.rwc.Close() // close client connection
	log(c.Addr().String(), "client [%d] connection closed", c.Numero)
}

// dump returns the hex form of a message for the log, or nothing unless the
// server opted in: message bytes can carry credentials.
func (c *client) dump(b []byte) string {
	if c.srv == nil || !c.srv.DumpMessages {
		return ""
	}
	return fmt.Sprintf(" - hex=%x", b)
}

func (c *client) writeMessage(m *ldap.LDAPMessage) {
	data, _ := m.Write()
	log(c.Addr().String(), ">>> %d - %s - %d bytes%s", c.Numero, m.ProtocolOpName(), len(data.Bytes()), c.dump(data.Bytes()))
	c.bw.Write(data.Bytes())
	c.bw.Flush()
}

// ResponseWriter interface is used by an LDAP handler to
// construct an LDAP response.
type ResponseWriter interface {
	// Write writes the LDAPResponse to the connection as part of an LDAP reply.
	Write(po ldap.ProtocolOp)
}

type responseWriterImpl struct {
	chanOut   chan *ldap.LDAPMessage
	messageID int
}

func (w responseWriterImpl) Write(po ldap.ProtocolOp) {
	m := ldap.NewLDAPMessageWithProtocolOp(po)
	m.SetMessageID(w.messageID)
	w.chanOut <- m
}

func (w responseWriterImpl) writeWithControls(po ldap.ProtocolOp, controls ldap.Controls) {
	m := ldap.NewLDAPMessageWithProtocolOp(po)
	m.SetMessageID(w.messageID)
	m.SetControls(controls.Pointer())
	w.chanOut <- m
}

// controlsWriter is an optional interface for ResponseWriter implementations
// that support attaching controls to an LDAP response message.
type controlsWriter interface {
	writeWithControls(po ldap.ProtocolOp, controls ldap.Controls)
}

// WriteWithControls writes an LDAP response with the given controls attached
// to the LDAPMessage envelope. If the ResponseWriter does not support controls,
// it falls back to w.Write(po).
func WriteWithControls(w ResponseWriter, po ldap.ProtocolOp, controls ...ldap.Control) {
	if cw, ok := w.(controlsWriter); ok {
		cw.writeWithControls(po, ldap.Controls(controls))
		return
	}
	w.Write(po)
}

func (c *client) ProcessRequestMessage(message *ldap.LDAPMessage) {
	defer c.wg.Done()

	m := Message{
		LDAPMessage: message,
		Done:        make(chan bool, 2),
		Client:      c,
	}

	c.registerRequest(&m)
	defer c.unregisterRequest(&m)

	var w responseWriterImpl
	w.chanOut = c.chanOut
	w.messageID = m.MessageID().Int()

	if c.handler != nil {
		c.handler.ServeLDAP(w, &m)
	} else {
		c.srv.Handler.ServeLDAP(w, &m)
	}
}

func (c *client) registerRequest(m *Message) {
	c.mutex.Lock()
	c.requestList[m.MessageID().Int()] = m
	c.mutex.Unlock()
}

func (c *client) unregisterRequest(m *Message) {
	c.mutex.Lock()
	delete(c.requestList, m.MessageID().Int())
	c.mutex.Unlock()
}
