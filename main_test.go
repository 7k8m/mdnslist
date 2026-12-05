package main

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

func TestSelectedIPv6Mode(t *testing.T) {
	tests := []struct {
		name      string
		useIPv4   bool
		useIPv6   bool
		wantIPv6  bool
		wantError bool
	}{
		{name: "default is IPv4"},
		{name: "explicit IPv4", useIPv4: true},
		{name: "IPv6", useIPv6: true, wantIPv6: true},
		{name: "conflicting options", useIPv4: true, useIPv6: true, wantError: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := selectedIPv6Mode(test.useIPv4, test.useIPv6)
			if (err != nil) != test.wantError {
				t.Fatalf("selectedIPv6Mode() error = %v, wantError %t", err, test.wantError)
			}
			if err == nil && got != test.wantIPv6 {
				t.Fatalf("selectedIPv6Mode() = %t, want %t", got, test.wantIPv6)
			}
		})
	}
}

func TestBuildQueryUsesMulticastDNSQuestion(t *testing.T) {
	packet, err := buildQuery("_services._dns-sd._udp.local")
	if err != nil {
		t.Fatal(err)
	}
	message := new(dns.Msg)
	if err := message.Unpack(packet); err != nil {
		t.Fatal(err)
	}
	if message.Id != 0 || message.RecursionDesired {
		t.Fatalf("query ID/RD = %d/%t, want 0/false", message.Id, message.RecursionDesired)
	}
	if len(message.Question) != 1 || message.Question[0].Name != "_services._dns-sd._udp.local." ||
		message.Question[0].Qtype != dns.TypePTR || message.Question[0].Qclass != dns.ClassINET {
		t.Fatalf("unexpected mDNS question: %#v", message.Question)
	}
}

func TestBuildQueryTypeUsesRequestedQuestion(t *testing.T) {
	packet, err := buildQueryType("printer.local", dns.TypeAAAA)
	if err != nil {
		t.Fatal(err)
	}
	message := new(dns.Msg)
	if err := message.Unpack(packet); err != nil {
		t.Fatal(err)
	}
	if len(message.Question) != 1 || message.Question[0].Name != "printer.local." ||
		message.Question[0].Qtype != dns.TypeAAAA {
		t.Fatalf("unexpected mDNS question: %#v", message.Question)
	}
}

func TestAddAddressRecordsForDiscoveredHosts(t *testing.T) {
	hosts := map[string]string{"printer.local.": "Printer.local."}
	addresses := make(map[string][]net.IP)
	records := []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: "printer.local.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.10")},
		&dns.AAAA{Hdr: dns.RR_Header{Name: "PRINTER.local.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET}, AAAA: net.ParseIP("2001:db8::10")},
		&dns.A{Hdr: dns.RR_Header{Name: "unrelated.local.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("192.0.2.11")},
	}
	addAddressRecords(records, hosts, addresses)
	addAddressRecords(records[:1], hosts, addresses)

	lines, err := formatHostEntries(addresses, false)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"192.0.2.10 Printer.local",
		"2001:db8::10 Printer.local",
	}
	if len(lines) != len(want) {
		t.Fatalf("formatHostEntries() = %#v, want %#v", lines, want)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("formatHostEntries() = %#v, want %#v", lines, want)
		}
	}
}

func TestFormatPortEntries(t *testing.T) {
	endpoints := map[serviceEndpoint]struct{}{
		{name: "printer._ipp._tcp.local.", target: "printer.local.", port: 631}: {},
	}
	addresses := map[string][]net.IP{
		"printer.local.": {
			net.ParseIP("2001:db8::10"),
			net.ParseIP("192.0.2.10"),
		},
	}

	lines, err := formatPortEntries(endpoints, addresses, false)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"192.0.2.10:631 printer._ipp._tcp.local",
		"[2001:db8::10]:631 printer._ipp._tcp.local",
	}
	if len(lines) != len(want) {
		t.Fatalf("formatPortEntries() = %#v, want %#v", lines, want)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("formatPortEntries() = %#v, want %#v", lines, want)
		}
	}
}

func TestServiceTypeFromEnumeration(t *testing.T) {
	tests := []struct {
		name     string
		instance string
		domain   string
		want     string
		ok       bool
	}{
		{
			name:     "standard local service",
			instance: "_http._tcp.local.",
			domain:   "local.",
			want:     "_http._tcp",
			ok:       true,
		},
		{
			name:     "custom domain",
			instance: "_printer._tcp.example.",
			domain:   "example.",
			want:     "_printer._tcp",
			ok:       true,
		},
		{
			name:     "case-insensitive domain",
			instance: "_http._tcp.LOCAL.",
			domain:   "local.",
			want:     "_http._tcp",
			ok:       true,
		},
		{
			name:     "different domain",
			instance: "_http._tcp.local.",
			domain:   "example.",
			ok:       false,
		},
		{
			name:     "domain only",
			instance: "local.",
			domain:   "local.",
			ok:       false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := serviceTypeFromEnumeration(test.instance, test.domain)
			if got != test.want || ok != test.ok {
				t.Fatalf("serviceTypeFromEnumeration(%q, %q) = (%q, %t), want (%q, %t)",
					test.instance, test.domain, got, ok, test.want, test.ok)
			}
		})
	}
}

func TestDecodeUTF8DNSName(t *testing.T) {
	got, err := decodeUTF8DNSName(`\195\169.local.`)
	if err != nil {
		t.Fatal(err)
	}
	if want := "é.local."; got != want {
		t.Fatalf("decodeUTF8DNSName() = %q, want %q", got, want)
	}
}

func TestDecodeUTF8DNSNameLeavesInvalidUTF8Escaped(t *testing.T) {
	name := `\255.local.`
	got, err := decodeUTF8DNSName(name)
	if err != nil {
		t.Fatal(err)
	}
	if got != name {
		t.Fatalf("decodeUTF8DNSName() = %q, want unchanged %q", got, name)
	}
}
