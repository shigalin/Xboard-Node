package limiter

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"syscall"
	"time"
	"unsafe"
)

// From linux/sock_diag.h, linux/inet_diag.h and linux/tcp.h.
const (
	nlmFDumpIntr         = 0x10
	netlinkInetDiag      = 4
	sockDiagByFamily     = 20
	inetDiagInfo         = 2
	tcpEstablished       = 1
	sizeofDiagReq        = 56
	sizeofDiagMsg        = 72
	offsetofRetransmits  = 2 // in struct tcp_info, as are the next two
	offsetofProbes       = 3
	offsetofLastAckRecv  = 56 // milliseconds
	offsetofDiagSrcPort  = 4
	offsetofDiagDestPort = 6
	offsetofDiagSrc      = 8
	offsetofDiagDest     = 24
)

// ReadTCPPeers lists the connections established on the ports through the
// kernel's socket diagnostics, which need no privileges.
func ReadTCPPeers(ports ...uint16) (TCPPeers, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, netlinkInetDiag)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	timeout := syscall.Timeval{Sec: 2}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		return nil, err
	}
	peers := make(TCPPeers)
	buffer := make([]byte, 64<<10)
	if err := readTCPPeersForPorts(ports, func(sequence uint32, family byte, port uint16) error {
		return readTCPPeers(fd, sequence, family, port, buffer, peers)
	}); err != nil {
		return nil, err
	}
	return peers, nil
}

// readTCPPeersForPorts queries both address families for each port. An
// unsupported family (such as AF_INET6 when ipv6.disable=1) is ignored as long
// as another family succeeds on the port; if every family is unsupported, the
// error is returned so callers do not mistake missing sock_diag support for an
// empty socket table.
func readTCPPeersForPorts(ports []uint16, read func(sequence uint32, family byte, port uint16) error) error {
	sequence := uint32(0)
	for _, port := range ports {
		succeeded := 0
		var unsupported error
		for _, family := range []byte{syscall.AF_INET, syscall.AF_INET6} {
			sequence++
			err := read(sequence, family, port)
			if err == nil {
				succeeded++
				continue
			}
			if err == syscall.ENOENT || err == syscall.EAFNOSUPPORT || err == syscall.EPROTONOSUPPORT {
				unsupported = err
				continue
			}
			return err
		}
		if succeeded == 0 && unsupported != nil {
			return unsupported
		}
	}
	return nil
}

func readTCPPeers(fd int, sequence uint32, family byte, port uint16, buffer []byte, peers TCPPeers) error {
	request := make([]byte, syscall.SizeofNlMsghdr+sizeofDiagReq)
	header := (*syscall.NlMsghdr)(unsafe.Pointer(&request[0]))
	header.Len = uint32(len(request))
	header.Type = sockDiagByFamily
	header.Flags = syscall.NLM_F_REQUEST | syscall.NLM_F_DUMP
	header.Seq = sequence
	body := request[syscall.SizeofNlMsghdr:]
	body[0], body[1], body[2] = family, syscall.IPPROTO_TCP, 1<<(inetDiagInfo-1)
	binary.NativeEndian.PutUint32(body[4:], 1<<tcpEstablished)
	binary.BigEndian.PutUint16(body[8:], port)
	if err := syscall.Sendto(fd, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	for {
		n, _, err := syscall.Recvfrom(fd, buffer, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:n])
		if err != nil {
			return err
		}
		for _, message := range messages {
			if message.Header.Seq != sequence {
				continue
			}
			// NLM_F_DUMP_INTR means the kernel could only supply a partial table.
			if message.Header.Flags&nlmFDumpIntr != 0 {
				return syscall.EINTR
			}
			switch message.Header.Type {
			case syscall.NLMSG_DONE:
				return tcpDumpStatus(message.Data)
			case syscall.NLMSG_ERROR:
				if len(message.Data) >= 4 {
					if code := int32(binary.NativeEndian.Uint32(message.Data)); code != 0 {
						return syscall.Errno(-code)
					}
				}
				return fmt.Errorf("socket diagnostics: unexpected error message")
			case sockDiagByFamily:
				addTCPPeer(message.Data, port, peers)
			}
		}
	}
}

// A multipart dump can finish with a negative errno in NLMSG_DONE itself.
// Older kernels also send successful DONE messages with no payload.
func tcpDumpStatus(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if len(data) >= 4 {
		status := int32(binary.NativeEndian.Uint32(data))
		if status == 0 {
			return nil
		}
		if status < 0 {
			return syscall.Errno(-int64(status))
		}
	}
	return fmt.Errorf("socket diagnostics: invalid dump status")
}

func addTCPPeer(data []byte, port uint16, peers TCPPeers) {
	if len(data) < sizeofDiagMsg || binary.BigEndian.Uint16(data[offsetofDiagSrcPort:]) != port {
		return
	}
	address := func(offset int) netip.Addr {
		if data[0] == syscall.AF_INET {
			return netip.AddrFrom4([4]byte(data[offset:]))
		}
		return netip.AddrFrom16([16]byte(data[offset:])).Unmap()
	}
	local := address(offsetofDiagSrc)
	peer := TCPSource{Port: port, Client: netip.AddrPortFrom(address(offsetofDiagDest), binary.BigEndian.Uint16(data[offsetofDiagDestPort:]))}
	for attrs := data[sizeofDiagMsg:]; len(attrs) >= syscall.SizeofRtAttr; {
		length := int(binary.NativeEndian.Uint16(attrs))
		if length < syscall.SizeofRtAttr || length > len(attrs) {
			return
		}
		if binary.NativeEndian.Uint16(attrs[2:]) == inetDiagInfo {
			if info := attrs[syscall.SizeofRtAttr:length]; len(info) >= offsetofLastAckRecv+4 {
				// The same connection can be listed twice if the table changes.
				previous, listed := peers[peer]
				peers[peer] = TCPPeer{
					Ambiguous:  previous.Ambiguous || (listed && previous.local != local),
					local:      local,
					Silent:     time.Duration(binary.NativeEndian.Uint32(info[offsetofLastAckRecv:])) * time.Millisecond,
					Unanswered: int(info[offsetofRetransmits]) + int(info[offsetofProbes]),
				}
			}
			return
		}
		attrs = attrs[min((length+3)&^3, len(attrs)):]
	}
}
