package main

import (
	"testing"

	"github.com/miekg/dns"
)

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
