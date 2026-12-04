//go:build !linux && !darwin

package transport

import "net"

type genericUDPConn struct {
	udpBaseConn
}

func newUDPConn(uc *net.UDPConn, opt Options, _ Result, connected bool) Conn {
	c := &genericUDPConn{}
	c.init(uc, opt, connected)
	c.initRing(1, opt.MaxDatagram+1)
	return c
}

func receiveOffloadEnabled(Conn) bool { return false }

func (c *genericUDPConn) ReadBatch(p []Packet) (int, error) { return c.readBatch(p, c.fillOne) }

func (c *genericUDPConn) NewWriter() Writer {
	w := &udpBaseWriter{c: &c.udpBaseConn, q: newTxQueue(c.opt, false)}
	w.flush = w.sendEach
	return w
}
