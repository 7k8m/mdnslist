package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/miekg/dns"
	"golang.org/x/net/ipv4"
)

const (
	mdnsGroup          = "224.0.0.251"
	mdnsPort           = 5353
	serviceEnumeration = "_services._dns-sd._udp"
)

type multicastSocket struct {
	conn   *net.UDPConn
	packet *ipv4.PacketConn
	iface  *net.Interface
}

func main() {
	timeout := flag.Duration("timeout", time.Second, "maximum time to wait for each mDNS query")
	domain := flag.String("domain", "local.", "DNS-SD domain to browse")
	decodeUTF8 := flag.Bool("utf8", false, "show UTF-8 encoded host labels as Unicode")
	flag.Parse()

	if *timeout <= 0 {
		fmt.Fprintln(os.Stderr, "timeout must be greater than zero")
		os.Exit(2)
	}

	names, err := discover(*domain, *timeout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mDNS discovery failed:", err)
		os.Exit(1)
	}
	if len(names) == 0 {
		fmt.Println("No mDNS names found.")
		return
	}

	fmt.Println("mDNS names:")
	for _, name := range names {
		if *decodeUTF8 {
			decoded, err := decodeUTF8DNSName(name)
			if err != nil {
				fmt.Fprintln(os.Stderr, "could not decode mDNS name:", err)
				os.Exit(1)
			}
			name = decoded
		}
		fmt.Println(name)
	}
}

func decodeUTF8DNSName(name string) (string, error) {
	wire := make([]byte, 255)
	end, err := dns.PackDomainName(name, wire, 0, nil, false)
	if err != nil {
		return "", fmt.Errorf("packing %q: %w", name, err)
	}

	var labels []string
	for offset := 0; offset < end && wire[offset] != 0; {
		length := int(wire[offset])
		offset++
		label := wire[offset : offset+length]
		if !utf8.Valid(label) {
			return name, nil
		}
		labels = append(labels, string(label))
		offset += length
	}
	return strings.Join(labels, ".") + ".", nil
}

func discover(domain string, timeout time.Duration) ([]string, error) {
	sockets, err := openMulticastSockets()
	if err != nil {
		return nil, err
	}
	defer closeSockets(sockets)

	messages := make(chan *dns.Msg, 128)
	readErrors := make(chan error, len(sockets))
	done := make(chan struct{})
	defer close(done)
	for _, socket := range sockets {
		go receive(socket, messages, readErrors, done)
	}

	serviceName := dns.Fqdn(serviceEnumeration + "." + strings.TrimSuffix(domain, "."))
	if err := sendQuery(sockets, serviceName); err != nil {
		return nil, err
	}

	serviceTypes := make(map[string]struct{})
	if err := collectMessages(messages, readErrors, timeout, func(message *dns.Msg) {
		for _, record := range allRecords(message) {
			ptr, ok := record.(*dns.PTR)
			if !ok || !sameDNSName(ptr.Hdr.Name, serviceName) {
				continue
			}
			if serviceType, ok := serviceTypeFromEnumeration(ptr.Ptr, domain); ok {
				serviceTypes[serviceType] = struct{}{}
			}
		}
	}); err != nil {
		return nil, err
	}

	names := make(map[string]struct{})
	for serviceType := range serviceTypes {
		names[dns.Fqdn(serviceType+"."+strings.TrimSuffix(domain, "."))] = struct{}{}
		queryName := dns.Fqdn(serviceType + "." + strings.TrimSuffix(domain, "."))
		if err := sendQuery(sockets, queryName); err != nil {
			return nil, fmt.Errorf("querying %s: %w", queryName, err)
		}
	}

	serviceNames := make(map[string]struct{}, len(serviceTypes))
	for serviceType := range serviceTypes {
		name := dns.Fqdn(serviceType + "." + strings.TrimSuffix(domain, "."))
		serviceNames[strings.ToLower(name)] = struct{}{}
	}
	if err := collectMessages(messages, readErrors, timeout, func(message *dns.Msg) {
		for _, record := range allRecords(message) {
			switch rr := record.(type) {
			case *dns.PTR:
				if _, ok := serviceNames[dns.Fqdn(strings.ToLower(rr.Hdr.Name))]; ok {
					names[dns.Fqdn(rr.Ptr)] = struct{}{}
				}
			case *dns.SRV:
				if rr.Target != "." {
					names[dns.Fqdn(rr.Target)] = struct{}{}
				}
			}
		}
	}); err != nil {
		return nil, err
	}

	result := make([]string, 0, len(names))
	for name := range names {
		result = append(result, name)
	}
	sort.Strings(result)
	return result, nil
}

func openMulticastSockets() ([]multicastSocket, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("listing network interfaces: %w", err)
	}

	group := &net.UDPAddr{IP: net.ParseIP(mdnsGroup), Port: mdnsPort}
	var sockets []multicastSocket
	var openErrors []error
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 || !hasIPv4Address(iface) {
			continue
		}
		conn, err := net.ListenMulticastUDP("udp4", &iface, group)
		if err != nil {
			openErrors = append(openErrors, fmt.Errorf("%s: %w", iface.Name, err))
			continue
		}
		packet := ipv4.NewPacketConn(conn)
		if err := packet.SetMulticastInterface(&iface); err != nil {
			conn.Close()
			openErrors = append(openErrors, fmt.Errorf("%s: %w", iface.Name, err))
			continue
		}
		sockets = append(sockets, multicastSocket{conn: conn, packet: packet, iface: &iface})
	}

	if len(sockets) == 0 {
		if len(openErrors) == 0 {
			return nil, errors.New("no active IPv4 multicast interfaces found")
		}
		return nil, fmt.Errorf("could not listen for mDNS on any interface: %w", errors.Join(openErrors...))
	}
	return sockets, nil
}

func hasIPv4Address(iface net.Interface) bool {
	addresses, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, address := range addresses {
		ip, _, err := net.ParseCIDR(address.String())
		if err == nil && ip.To4() != nil {
			return true
		}
	}
	return false
}

func closeSockets(sockets []multicastSocket) {
	for _, socket := range sockets {
		_ = socket.conn.Close()
	}
}

func receive(socket multicastSocket, messages chan<- *dns.Msg, readErrors chan<- error, done <-chan struct{}) {
	buffer := make([]byte, 65535)
	for {
		n, _, _, err := socket.packet.ReadFrom(buffer)
		if err != nil {
			select {
			case <-done:
				return
			default:
			}
			select {
			case readErrors <- fmt.Errorf("reading mDNS on %s: %w", socket.iface.Name, err):
			case <-done:
			}
			return
		}
		message := new(dns.Msg)
		if err := message.Unpack(buffer[:n]); err != nil {
			continue
		}
		select {
		case messages <- message:
		case <-done:
			return
		}
	}
}

func sendQuery(sockets []multicastSocket, name string) error {
	packet, err := buildQuery(name)
	if err != nil {
		return err
	}

	group := &net.UDPAddr{IP: net.ParseIP(mdnsGroup), Port: mdnsPort}
	var sendErrors []error
	sent := false
	for _, socket := range sockets {
		_, err := socket.packet.WriteTo(packet, &ipv4.ControlMessage{IfIndex: socket.iface.Index}, group)
		if err != nil {
			sendErrors = append(sendErrors, fmt.Errorf("%s: %w", socket.iface.Name, err))
			continue
		}
		sent = true
	}
	if !sent {
		return fmt.Errorf("sending mDNS query: %w", errors.Join(sendErrors...))
	}
	return nil
}

func buildQuery(name string) ([]byte, error) {
	message := new(dns.Msg)
	message.SetQuestion(dns.Fqdn(name), dns.TypePTR)
	message.Id = 0
	message.RecursionDesired = false
	packet, err := message.Pack()
	if err != nil {
		return nil, fmt.Errorf("building mDNS query: %w", err)
	}
	return packet, nil
}

func collectMessages(messages <-chan *dns.Msg, readErrors <-chan error, timeout time.Duration, visit func(*dns.Msg)) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case message := <-messages:
			visit(message)
		case err := <-readErrors:
			return err
		case <-timer.C:
			return nil
		}
	}
}

func allRecords(message *dns.Msg) []dns.RR {
	records := make([]dns.RR, 0, len(message.Answer)+len(message.Ns)+len(message.Extra))
	records = append(records, message.Answer...)
	records = append(records, message.Ns...)
	records = append(records, message.Extra...)
	return records
}

func sameDNSName(left, right string) bool {
	return strings.EqualFold(dns.Fqdn(left), dns.Fqdn(right))
}

func serviceTypeFromEnumeration(instance, domain string) (string, bool) {
	instance = strings.TrimSuffix(instance, ".")
	suffix := "." + strings.TrimSuffix(domain, ".")
	if !strings.HasSuffix(strings.ToLower(instance), strings.ToLower(suffix)) {
		return "", false
	}
	serviceType := instance[:len(instance)-len(suffix)]
	if serviceType == "" {
		return "", false
	}
	return serviceType, true
}
