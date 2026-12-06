// A command-line tool for discovering DNS-SD services
// over multicast DNS on IPv4 and IPv6 networks.
package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/miekg/dns"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const (
	mdnsGroup          = "224.0.0.251"
	mdnsGroupIPv6      = "ff02::fb"
	mdnsPort           = 5353
	serviceEnumeration = "_services._dns-sd._udp"
)

type multicastSocket struct {
	conn    *net.UDPConn
	packet4 *ipv4.PacketConn
	packet6 *ipv6.PacketConn
	iface   *net.Interface
}

type multicastMode uint8

const (
	multicastIPv4 multicastMode = 1 << iota
	multicastIPv6
)

func main() {
	timeout := flag.Duration("timeout", time.Second, "maximum time to wait for each mDNS query")
	domain := flag.String("domain", "local.", "DNS-SD domain to browse")
	useIPv4 := flag.Bool("v4i", false, "use IPv4 multicast interfaces (default)")
	useIPv6 := flag.Bool("v6i", false, "use IPv6 multicast interfaces")
	useIPv4IPv6 := flag.Bool("v4v6i", false, "use both IPv4 and IPv6 multicast interfaces")
	decodeUTF8 := flag.Bool("utf8", false, "show UTF-8 encoded host labels as Unicode")
	showIPs := flag.Bool("ip", false, "show host IP addresses in /etc/hosts format")
	showPorts := flag.Bool("port", false, "show resolved service IP addresses and ports")
	flag.Parse()

	var requestedMode multicastMode
	if *useIPv4 {
		requestedMode |= multicastIPv4
	}
	if *useIPv6 {
		requestedMode |= multicastIPv6
	}
	if *useIPv4IPv6 {
		requestedMode |= multicastIPv4 | multicastIPv6
	}
	mode := selectedMulticastMode(requestedMode)
	if *timeout <= 0 {
		fmt.Fprintln(os.Stderr, "timeout must be greater than zero")
		os.Exit(2)
	}
	if *showIPs && *showPorts {
		fmt.Fprintln(os.Stderr, "-ip and -port cannot be used together")
		os.Exit(2)
	}

	names, addresses, endpoints, err := discover(*domain, *timeout, *showIPs, *showPorts, mode)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mDNS discovery failed:", err)
		os.Exit(1)
	}
	if len(names) == 0 {
		fmt.Println("No mDNS names found.")
		return
	}

	if *showIPs {
		lines, err := formatHostEntries(addresses, *decodeUTF8)
		if err != nil {
			fmt.Fprintln(os.Stderr, "could not decode mDNS name:", err)
			os.Exit(1)
		}
		if len(lines) == 0 {
			fmt.Println("No mDNS IP addresses found.")
			return
		}
		fmt.Println("# mDNS hosts:")
		for _, line := range lines {
			fmt.Println(line)
		}
		return
	}

	if *showPorts {
		lines, err := formatPortEntries(endpoints, addresses, *decodeUTF8)
		if err != nil {
			fmt.Fprintln(os.Stderr, "could not decode mDNS name:", err)
			os.Exit(1)
		}
		if len(lines) == 0 {
			fmt.Println("No mDNS service addresses found.")
			return
		}
		fmt.Println("# mDNS service addresses:")
		for _, line := range lines {
			fmt.Println(line)
		}
		return
	}

	fmt.Println("# mDNS names:")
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

func selectedMulticastMode(requested multicastMode) multicastMode {
	if requested == 0 {
		return multicastIPv4
	}
	return requested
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

type serviceEndpoint struct {
	name   string
	target string
	port   uint16
}

func discover(domain string, timeout time.Duration, includeIPs, includePorts bool, mode multicastMode) ([]string, map[string][]net.IP, map[serviceEndpoint]struct{}, error) {
	sockets, err := openMulticastSockets(mode)
	if err != nil {
		return nil, nil, nil, err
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
		return nil, nil, nil, err
	}

	serviceTypes, err := collectServiceTypes(messages, readErrors, timeout, serviceName, domain)
	if err != nil {
		return nil, nil, nil, err
	}

	names := make(map[string]struct{})
	for serviceType := range serviceTypes {
		names[dns.Fqdn(serviceType+"."+strings.TrimSuffix(domain, "."))] = struct{}{}
		queryName := dns.Fqdn(serviceType + "." + strings.TrimSuffix(domain, "."))
		if err := sendQuery(sockets, queryName); err != nil {
			return nil, nil, nil, fmt.Errorf("querying %s: %w", queryName, err)
		}
	}

	serviceNames := make(map[string]struct{}, len(serviceTypes))
	for serviceType := range serviceTypes {
		name := dns.Fqdn(serviceType + "." + strings.TrimSuffix(domain, "."))
		serviceNames[strings.ToLower(name)] = struct{}{}
	}
	results, err := collectServiceRecords(messages, readErrors, timeout, serviceNames, includeIPs, includePorts)
	if err != nil {
		return nil, nil, nil, err
	}

	if includeIPs || includePorts {
		for _, host := range results.hosts {
			for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
				if err := sendQueryType(sockets, host, qtype); err != nil {
					return nil, nil, nil, fmt.Errorf("querying %s for %s: %w", host, dns.TypeToString[qtype], err)
				}
			}
		}
		if len(results.hosts) > 0 {
			if err := collectMessages(messages, readErrors, timeout, func(message *dns.Msg) {
				addAddressRecords(allRecords(message), results.hosts, results.addresses)
			}); err != nil {
				return nil, nil, nil, err
			}
		}
	}

	for endpoint := range results.endpoints {
		if _, ok := results.serviceInstances[strings.ToLower(endpoint.name)]; !ok {
			delete(results.endpoints, endpoint)
		}
	}

	for name := range results.names {
		names[name] = struct{}{}
	}
	result := make([]string, 0, len(names))
	for name := range names {
		result = append(result, name)
	}
	sort.Strings(result)
	return result, results.addresses, results.endpoints, nil
}

func collectServiceTypes(messages <-chan *dns.Msg, readErrors <-chan error, timeout time.Duration, serviceName, domain string) (map[string]struct{}, error) {
	serviceTypes := make(map[string]struct{})
	err := collectMessages(messages, readErrors, timeout, func(message *dns.Msg) {
		for _, record := range allRecords(message) {
			ptr, ok := record.(*dns.PTR)
			if !ok || !sameDNSName(ptr.Hdr.Name, serviceName) {
				continue
			}
			if serviceType, ok := serviceTypeFromEnumeration(ptr.Ptr, domain); ok {
				serviceTypes[serviceType] = struct{}{}
			}
		}
	})
	return serviceTypes, err
}

type serviceRecordResults struct {
	names            map[string]struct{}
	hosts            map[string]string
	addresses        map[string][]net.IP
	serviceInstances map[string]struct{}
	endpoints        map[serviceEndpoint]struct{}
}

func collectServiceRecords(messages <-chan *dns.Msg, readErrors <-chan error, timeout time.Duration, serviceNames map[string]struct{}, includeIPs, includePorts bool) (*serviceRecordResults, error) {
	results := &serviceRecordResults{
		names:            make(map[string]struct{}),
		hosts:            make(map[string]string),
		addresses:        make(map[string][]net.IP),
		serviceInstances: make(map[string]struct{}),
		endpoints:        make(map[serviceEndpoint]struct{}),
	}
	err := collectMessages(messages, readErrors, timeout, func(message *dns.Msg) {
		records := allRecords(message)
		for _, record := range records {
			switch rr := record.(type) {
			case *dns.PTR:
				if _, ok := serviceNames[dns.Fqdn(strings.ToLower(rr.Hdr.Name))]; ok {
					instance := dns.Fqdn(rr.Ptr)
					results.names[instance] = struct{}{}
					results.serviceInstances[strings.ToLower(instance)] = struct{}{}
				}
			case *dns.SRV:
				if rr.Target != "." {
					target := dns.Fqdn(rr.Target)
					results.names[target] = struct{}{}
					results.hosts[strings.ToLower(target)] = target
					if includePorts {
						results.endpoints[serviceEndpoint{
							name:   dns.Fqdn(rr.Hdr.Name),
							target: target,
							port:   rr.Port,
						}] = struct{}{}
					}
				}
			}
		}
		if includeIPs || includePorts {
			addAddressRecords(records, results.hosts, results.addresses)
		}
	})
	return results, err
}

func addAddressRecords(records []dns.RR, hosts map[string]string, addresses map[string][]net.IP) {
	for _, record := range records {
		var ip net.IP
		switch rr := record.(type) {
		case *dns.A:
			ip = rr.A
		case *dns.AAAA:
			ip = rr.AAAA
		default:
			continue
		}

		host, ok := hosts[strings.ToLower(dns.Fqdn(record.Header().Name))]
		if !ok {
			continue
		}
		for _, existing := range addresses[host] {
			if existing.Equal(ip) {
				ip = nil
				break
			}
		}
		if ip != nil {
			addresses[host] = append(addresses[host], append(net.IP(nil), ip...))
		}
	}
}

func formatHostEntries(addresses map[string][]net.IP, decodeUTF8 bool) ([]string, error) {
	hosts := make([]string, 0, len(addresses))
	for host := range addresses {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)

	var lines []string
	for _, host := range hosts {
		name := host
		if decodeUTF8 {
			decoded, err := decodeUTF8DNSName(name)
			if err != nil {
				return nil, err
			}
			name = decoded
		}
		name = strings.TrimSuffix(name, ".")
		ips := append([]net.IP(nil), addresses[host]...)
		sort.Slice(ips, func(i, j int) bool {
			return ips[i].String() < ips[j].String()
		})
		for _, ip := range ips {
			lines = append(lines, ip.String()+" "+name)
		}
	}
	return lines, nil
}

func formatPortEntries(endpoints map[serviceEndpoint]struct{}, addresses map[string][]net.IP, decodeUTF8 bool) ([]string, error) {
	services := make([]serviceEndpoint, 0, len(endpoints))
	for endpoint := range endpoints {
		services = append(services, endpoint)
	}
	sort.Slice(services, func(i, j int) bool {
		if services[i].name != services[j].name {
			return services[i].name < services[j].name
		}
		if services[i].target != services[j].target {
			return services[i].target < services[j].target
		}
		return services[i].port < services[j].port
	})

	var lines []string
	for _, service := range services {
		name := service.name
		if decodeUTF8 {
			decoded, err := decodeUTF8DNSName(name)
			if err != nil {
				return nil, err
			}
			name = decoded
		}
		name = strings.TrimSuffix(name, ".")
		ips := append([]net.IP(nil), addresses[service.target]...)
		sort.Slice(ips, func(i, j int) bool {
			return ips[i].String() < ips[j].String()
		})
		for _, ip := range ips {
			address := net.JoinHostPort(ip.String(), strconv.Itoa(int(service.port)))
			lines = append(lines, address+" "+name)
		}
	}
	return lines, nil
}

func openMulticastSockets(mode multicastMode) ([]multicastSocket, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("listing network interfaces: %w", err)
	}

	var sockets []multicastSocket
	var openErrors []error
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 {
			continue
		}

		if mode&multicastIPv4 != 0 && hasIPv4Address(iface) {
			socket, err := openMulticastSocket(&iface, multicastIPv4)
			if err != nil {
				openErrors = append(openErrors, fmt.Errorf("%s IPv4: %w", iface.Name, err))
			} else {
				sockets = append(sockets, socket)
			}
		}
		if mode&multicastIPv6 != 0 && hasIPv6Address(iface) {
			socket, err := openMulticastSocket(&iface, multicastIPv6)
			if err != nil {
				openErrors = append(openErrors, fmt.Errorf("%s IPv6: %w", iface.Name, err))
			} else {
				sockets = append(sockets, socket)
			}
		}
	}

	if len(sockets) == 0 {
		family := multicastModeName(mode)
		if len(openErrors) == 0 {
			return nil, fmt.Errorf("no active %s multicast interfaces found", family)
		}
		return nil, fmt.Errorf("could not listen for mDNS on any interface: %w", errors.Join(openErrors...))
	}
	return sockets, nil
}

func multicastModeName(mode multicastMode) string {
	if mode&(multicastIPv4|multicastIPv6) == (multicastIPv4 | multicastIPv6) {
		return "IPv4 or IPv6"
	}
	if mode&multicastIPv6 != 0 {
		return "IPv6"
	}
	return "IPv4"
}

func openMulticastSocket(iface *net.Interface, family multicastMode) (multicastSocket, error) {
	groupIP := mdnsGroup
	network := "udp4"
	if family == multicastIPv6 {
		groupIP = mdnsGroupIPv6
		network = "udp6"
	}
	group := &net.UDPAddr{IP: net.ParseIP(groupIP), Port: mdnsPort}
	conn, err := net.ListenMulticastUDP(network, iface, group)
	if err != nil {
		return multicastSocket{}, err
	}

	socket := multicastSocket{conn: conn, iface: iface}
	var packetErr error
	if family == multicastIPv6 {
		socket.packet6 = ipv6.NewPacketConn(conn)
		packetErr = socket.packet6.SetMulticastInterface(iface)
	} else {
		socket.packet4 = ipv4.NewPacketConn(conn)
		packetErr = socket.packet4.SetMulticastInterface(iface)
	}
	if packetErr != nil {
		conn.Close()
		return multicastSocket{}, packetErr
	}
	return socket, nil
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

func hasIPv6Address(iface net.Interface) bool {
	addresses, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, address := range addresses {
		ip, _, err := net.ParseCIDR(address.String())
		if err == nil && ip.To4() == nil && ip.To16() != nil {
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
		var n int
		var err error
		if socket.packet6 != nil {
			n, _, _, err = socket.packet6.ReadFrom(buffer)
		} else {
			n, _, _, err = socket.packet4.ReadFrom(buffer)
		}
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
	return sendQueryType(sockets, name, dns.TypePTR)
}

func sendQueryType(sockets []multicastSocket, name string, qtype uint16) error {
	packet, err := buildQueryType(name, qtype)
	if err != nil {
		return err
	}

	var sendErrors []error
	sent := false
	for _, socket := range sockets {
		var err error
		if socket.packet6 != nil {
			group := &net.UDPAddr{IP: net.ParseIP(mdnsGroupIPv6), Port: mdnsPort}
			_, err = socket.packet6.WriteTo(packet, &ipv6.ControlMessage{IfIndex: socket.iface.Index}, group)
		} else {
			group := &net.UDPAddr{IP: net.ParseIP(mdnsGroup), Port: mdnsPort}
			_, err = socket.packet4.WriteTo(packet, &ipv4.ControlMessage{IfIndex: socket.iface.Index}, group)
		}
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
	return buildQueryType(name, dns.TypePTR)
}

func buildQueryType(name string, qtype uint16) ([]byte, error) {
	message := new(dns.Msg)
	message.SetQuestion(dns.Fqdn(name), qtype)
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
