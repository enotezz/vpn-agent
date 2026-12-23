package sense

import (
	"strings"
	"testing"

	"vpn-agent/internal/config"
)

func TestParse(t *testing.T) {
	log := strings.Join([]string{
		// http-inbound: "//" перед целью, inbound-тег в маршруте
		"2026/12/21 22:44:22.964007 from 127.0.0.1:51344 accepted //api.example.org:443 [http-in -> sova-eu-28]",
		"2026/12/21 22:44:27.347353 from 127.0.0.1:51355 accepted //www.Example.com.:443 [http-in -> direct]",
		"2026/12/21 22:44:29.330032 from 127.0.0.1:51364 accepted //api.z.ai:443 [http-in -> direct]",
		"2026/12/21 22:44:53.794535 from 127.0.0.1:51381 accepted //example.com:443 [-> direct]",
		// socks-inbound: tcp:/udp: без "//"
		"2026/12/22 10:03:00 127.0.0.1:51784 accepted tcp:example.com:443 [socks-in -> direct]",
		"2026/12/22 10:03:02 127.0.0.1:51786 accepted tcp:discord.com:443 [-> sova-eu-28]",
		"2026/12/22 10:03:03 from 127.0.0.1:51787 accepted udp:Alpha.Example:80 [-> direct]",
		"2026/12/22 10:03:04 127.0.0.1:51788 accepted //1.2.3.4:443 [http-in -> direct]",
		"2026/12/22 10:03:05 127.0.0.1:51789 blocked //x.com:443 [http-in -> direct]",
		"2026/12/22 10:03:06 127.0.0.1:51790 accepted tcp:localhost:8443 [socks-in -> direct]",
		"Xray 26.11.9 (Xray, Penetrates Everything.) Custom (go1.27.3 darwin/arm64)",
		"2026/12/21 22:44:13.890519 [Warning] core: Xray 26.11.9 started",
		"мусор без формата",
		"",
	}, "\n")

	got, err := parseLog(strings.NewReader(log))
	if err != nil {
		t.Fatal(err)
	}
	// Парсер считает принятые назначения: www и apex — разные хосты (схлопывание
	// по hosts.Covers происходит позже, в candidates). blocked, мусор и
	// «blocked»-строки не считаются; localhost считается — его отсеет private().
	want := map[string]int{
		"api.example.org": 1, "www.example.com": 1, "api.z.ai": 1,
		"example.com": 2, "alpha.example": 1, "discord.com": 1, "localhost": 1,
	}
	for host, n := range want {
		if got[host] != n {
			t.Errorf("%s: %d обращений, хочется %d", host, got[host], n)
		}
	}
	for host := range got {
		if _, ok := want[host]; !ok {
			t.Errorf("лишний кандидат: %s", host)
		}
	}
}

func TestParseSkipsOverlongLine(t *testing.T) {
	// Одна испорченная длинная строка не должна останавливать разбор журнала:
	// иначе каждый прогон vpn-sense падал до ротации.
	var b strings.Builder
	b.WriteString("2026/12/22 10:00:00 from 127.0.0.1:5000 accepted //first.example:443 [http-in -> direct]\n")
	b.WriteString(strings.Repeat("x", 200<<10))
	b.WriteString("\n")
	b.WriteString("2026/12/22 10:01:00 from 127.0.0.1:5001 accepted //last.example:443 [http-in -> direct]\n")
	got, err := parseLog(strings.NewReader(b.String()))
	if err != nil {
		t.Fatalf("длинная строка не должна быть фатальной: %v", err)
	}
	if got["first.example"] != 1 || got["last.example"] != 1 {
		t.Errorf("строки вокруг длинной потеряны: %v", got)
	}
}

func TestParseIPandV6NotCounted(t *testing.T) {
	log := strings.Join([]string{
		"2026/12/22 10:03:00 127.0.0.1:5000 accepted tcp:149.154.167.50:443 [-> direct]",
		"2026/12/22 10:03:01 127.0.0.1:5001 accepted tcp:[2001:db8::1]:443 [-> direct]",
	}, "\n")
	got, err := parseLog(strings.NewReader(log))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("IP-литералы не должны считаться: %v", got)
	}
}

func TestPrivate(t *testing.T) {
	for host, want := range map[string]bool{
		"1.2.3.4": true, "127.0.0.1": true, "::1": true,
		"localhost": true, "nas.local": true, "hub.lan": true, "box.home": true,
		"router.internal": true, "hq.intranet": true, "ptr.arpa": true, "singlelabel": true,
		// RFC 6761: these resolve nowhere, on either path.
		"foo.localhost": true, "myapp.test": true, "x.invalid": true, "x.example": true,
		"x.onion": true, "host.localdomain": true,
		"example.com": false, "api.example.org": false, "deep.sub.example.org": false,
	} {
		if got := private(host, config.Get().Sense.PrivateTLDs); got != want {
			t.Errorf("private(%s) = %v, хочется %v", host, got, want)
		}
	}
}
