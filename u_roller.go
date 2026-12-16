package tls

import (
	"errors"
	"net"
	"sync"
	"time"
)

type Roller struct {
	HelloIDs            []ClientHelloID
	HelloIDMu           sync.Mutex
	WorkingHelloID      *ClientHelloID
	TcpDialTimeout      time.Duration
	TlsHandshakeTimeout time.Duration
	r                   *prng
}

const (
	RollerMinTcpDialTimeoutSecs        = 7
	RollerRandomTcpDialTimeoutSpanSecs = 14
	RollerMinTlsHandshakeTimeoutSecs   = 11
	RollerRandomTlsHandshakeSpanSecs   = 20
)

// NewRoller creates Roller object with default range of HelloIDs to cycle through until a
// working/unblocked one is found.
func NewRoller() (*Roller, error) {
	r, err := newPRNG()
	if err != nil {
		return nil, err
	}

	tcpDialTimeoutInc := r.Intn(RollerRandomTcpDialTimeoutSpanSecs)
	tcpDialTimeoutInc = RollerMinTcpDialTimeoutSecs + tcpDialTimeoutInc

	tlsHandshakeTimeoutInc := r.Intn(RollerRandomTlsHandshakeSpanSecs)
	tlsHandshakeTimeoutInc = RollerMinTlsHandshakeTimeoutSecs + tlsHandshakeTimeoutInc

	return &Roller{
		HelloIDs: []ClientHelloID{
			HelloChrome_Auto,
			HelloEdge_Auto,
			HelloFirefox_Auto,
			HelloSafari_Auto,
			HelloIOS_Auto,
		},
		TcpDialTimeout:      time.Second * time.Duration(tcpDialTimeoutInc),
		TlsHandshakeTimeout: time.Second * time.Duration(tlsHandshakeTimeoutInc),
		r:                   r,
	}, nil
}

// Dial attempts to establish connection to given address using different HelloIDs.
// If a working HelloID is found, it is used again for subsequent Dials.
// If tcp connection fails or all HelloIDs are tried, returns with last error.
//
// Usage examples:
//    Dial("tcp4", "google.com:443", "google.com")
//    Dial("tcp", "10.23.144.22:443", "mywebserver.org")
func (c *Roller) Dial(network, addr, serverName string) (*UConn, error) {
	c.HelloIDMu.Lock()
	helloIDs := make([]ClientHelloID, len(c.HelloIDs))
	copy(helloIDs, c.HelloIDs)
	if c.r != nil {
		c.r.randMutex.Lock()
		c.r.rand.Shuffle(len(helloIDs), func(i, j int) {
			helloIDs[i], helloIDs[j] = helloIDs[j], helloIDs[i]
		})
		c.r.randMutex.Unlock()
	}
	workingHelloId := c.WorkingHelloID // keep using same helloID, if it works
	c.HelloIDMu.Unlock()
	if workingHelloId != nil {
		helloIDFound := false
		for i, ID := range helloIDs {
			if ID == *workingHelloId {
				helloIDs[i] = helloIDs[0]
				helloIDs[0] = *workingHelloId // push working hello ID first
				helloIDFound = true
				break
			}
		}
		if !helloIDFound {
			helloIDs = append([]ClientHelloID{*workingHelloId}, helloIDs...)
		}
	}

	var tcpConn net.Conn
	var err error
	for _, helloID := range helloIDs {
		tcpConn, err = net.DialTimeout(network, addr, c.TcpDialTimeout)
		if err != nil {
			return nil, err // on tcp Dial failure return with error right away
		}

		client := UClient(tcpConn, nil, helloID)
		client.SetSNI(serverName)
		if c.TlsHandshakeTimeout > 0 {
			client.SetDeadline(time.Now().Add(c.TlsHandshakeTimeout))
		}
		err = client.Handshake()
		if c.TlsHandshakeTimeout > 0 {
			client.SetDeadline(time.Time{}) // unset timeout
		}
		if err != nil {
			_ = client.Close()
			continue // on tls Dial error keep trying HelloIDs
		}

		c.HelloIDMu.Lock()
		workingID := client.ClientHelloID
		c.WorkingHelloID = &workingID
		c.HelloIDMu.Unlock()
		return client, err
	}
	if err == nil {
		return nil, errors.New("tls: no HelloIDs configured in Roller")
	}
	return nil, err
}
