package dnsserver

import (
	"context"
	"net"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/miekg/dns"

	"github.com/Javi-abarth/Bloqueador-de-anuncios/internal/storage"
)

func TestParseBlocklistLine(t *testing.T) {
	tests := []struct {
		line string
		want []string
	}{
		{"# comment line", nil},
		{"! adblock comment", nil},
		{"", nil},
		{"0.0.0.0 ads.example.com", []string{"ads.example.com"}},
		{"127.0.0.1 tracker.example.com pixel.example.com # inline", []string{"tracker.example.com", "pixel.example.com"}},
		{"0.0.0.0 localhost", nil},
		{"analytics.example.org", []string{"analytics.example.org"}},
		{"*.doubleclick.net", []string{"doubleclick.net"}},
		{"||adservice.google.com^", []string{"adservice.google.com"}},
	}

	for _, tc := range tests {
		got := parseBlocklistLine(tc.line)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("parseBlocklistLine(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
}

func TestBlockerWhitelistPriority(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := storage.New(dbPath, []string{"1.1.1.1:53"})
	if err != nil {
		t.Fatalf("storage.New: %v", err)
	}
	defer store.Close()

	b := NewBlocker(store)
	b.blocklist["ads.example.com"] = struct{}{}
	b.blocklist["doubleclick.net"] = struct{}{}

	if d := b.Evaluate("ads.example.com"); !d.Blocked || d.Reason != "blocklist" {
		t.Fatalf("expected ads.example.com blocked by blocklist, got %+v", d)
	}

	ctx := context.Background()
	if _, err := store.AddRule(ctx, "ads.example.com", storage.RuleWhitelist, "allow for test"); err != nil {
		t.Fatalf("AddRule whitelist: %v", err)
	}
	if _, err := store.AddRule(ctx, "custom-bad.example.com", storage.RuleBlacklist, "block for test"); err != nil {
		t.Fatalf("AddRule blacklist: %v", err)
	}
	if err := b.ReloadRules(ctx); err != nil {
		t.Fatalf("ReloadRules: %v", err)
	}

	if d := b.Evaluate("ads.example.com."); d.Blocked || d.Reason != "whitelist" {
		t.Fatalf("expected whitelist priority for ads.example.com, got %+v", d)
	}
	if d := b.Evaluate("custom-bad.example.com"); !d.Blocked || d.Reason != "blacklist" {
		t.Fatalf("expected custom-bad.example.com blocked by blacklist, got %+v", d)
	}
}

func TestCacheGetSet(t *testing.T) {
	c := NewCache(100)
	defer c.Close()

	q := dns.Question{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	msg := new(dns.Msg)
	msg.Rcode = dns.RcodeSuccess
	msg.Answer = append(msg.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
		A:   net.ParseIP("93.184.216.34").To4(),
	})

	c.Set(q, msg)
	got, ok := c.Get(q)
	if !ok || len(got.Answer) != 1 {
		t.Fatalf("expected cache hit with 1 answer, got ok=%v len=%d", ok, len(got.Answer))
	}
	if got.Answer[0].Header().Ttl == 0 || got.Answer[0].Header().Ttl > 120 {
		t.Fatalf("unexpected cached TTL: %d", got.Answer[0].Header().Ttl)
	}
}
