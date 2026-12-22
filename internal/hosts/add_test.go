package hosts

import (
	"strings"
	"testing"
	"time"
)

var addNow = time.Date(2026, 12, 22, 12, 0, 0, 0, time.Local)

func TestAddInsertsAboveTheMarker(t *testing.T) {
	in := "# vpn-slice hosts\ntypesafe.ai\n\n" + AutoMarker + "\nx.example # с 2026-12-20\n"
	next, added, present, err := Add(in, addNow, "new.example")
	if err != nil || len(added) != 1 || added[0] != "new.example" || len(present) != 0 {
		t.Fatalf("Add() = %q, %q, %q, %v", next, added, present, err)
	}
	want := "# vpn-slice hosts\ntypesafe.ai\nnew.example # vpnctl 2026-12-22\n" + AutoMarker + "\nx.example # с 2026-12-20\n"
	if next != want {
		t.Errorf("Add() =\n%q\nхочу:\n%q", next, want)
	}
	if !strings.Contains(next, "x.example # с 2026-12-20\n") {
		t.Errorf("секция изменена:\n%s", next)
	}
}

func TestAddWithoutMarkerAppends(t *testing.T) {
	next, added, present, err := Add("a.example", addNow, "new.example")
	if err != nil || len(added) != 1 || len(present) != 0 {
		t.Fatalf("Add() = %q, %q, %q, %v", next, added, present, err)
	}
	if next != "a.example\nnew.example # vpnctl 2026-12-22\n" {
		t.Errorf("Add() = %q", next)
	}
}

func TestAddToEmptyText(t *testing.T) {
	next, added, present, err := Add("", addNow, "new.example")
	if err != nil || len(added) != 1 || len(present) != 0 {
		t.Fatalf("Add() = %q, %q, %q, %v", next, added, present, err)
	}
	if next != "new.example # vpnctl 2026-12-22\n" {
		t.Errorf("Add() = %q", next)
	}
}

func TestAddKeepsPresentEntries(t *testing.T) {
	// A domain of the managed section counts too: it is listed all the same.
	in := "typesafe.ai\nsub.typesafe.ai\n" + AutoMarker + "\nx.example # с 2026-12-20\n"
	next, added, present, err := Add(in, addNow, "typesafe.ai", "deep.sub.typesafe.ai", "x.example")
	if err != nil || len(added) != 0 || len(present) != 3 {
		t.Fatalf("Add() = %q, %q, %q, %v", next, added, present, err)
	}
	if next != in {
		t.Errorf("файл изменился без добавлений:\n%q", next)
	}
}

func TestAddNormalizesEntries(t *testing.T) {
	// *.example.com and example.com are the same rule for xray, so an entry
	// the list carries in either form is present; a fresh one is lowercased.
	in := "*.listed.example\n"
	next, added, present, err := Add(in, addNow, "*.listed.example", "Example.COM.")
	if err != nil || len(added) != 1 || len(present) != 1 {
		t.Fatalf("Add() = %q, %q, %q, %v", next, added, present, err)
	}
	if present[0] != "listed.example" {
		t.Errorf("present = %q, хочется нормализованное имя", present)
	}
	if !strings.Contains(next, "example.com # vpnctl 2026-12-22\n") {
		t.Errorf("нижний регистр не записан:\n%s", next)
	}
}

func TestAddIPEntries(t *testing.T) {
	next, added, present, err := Add("10.0.0.0/8\n", addNow, "1.2.3.4", "10.0.0.5/8")
	if err != nil || len(added) != 1 || len(present) != 1 {
		t.Fatalf("Add() = %q, %q, %q, %v", next, added, present, err)
	}
	if added[0] != "1.2.3.4/32" {
		t.Errorf("added = %q, хочется 1.2.3.4/32", added)
	}
	if present[0] != "10.0.0.0/8" {
		t.Errorf("present = %q, хочется замаскированную сеть", present)
	}
	if !strings.Contains(next, "1.2.3.4/32 # vpnctl 2026-12-22\n") {
		t.Errorf("сеть не записана:\n%s", next)
	}
}

func TestAddRejectsBadEntries(t *testing.T) {
	// Nothing is built when one argument is bad: the caller has not written
	// a half of the request.
	for _, bad := range []string{"https://x.example/path", "a b", "1.2.3", "", "not a domain"} {
		next, added, present, err := Add("typesafe.ai\n", addNow, bad)
		if err == nil || !strings.Contains(err.Error(), "не домен и не адрес") {
			t.Errorf("Add(%q) err = %v, хочу отказ", bad, err)
		}
		if next != "" || added != nil || present != nil {
			t.Errorf("Add(%q) = %q, %q, %q при ошибке", bad, next, added, present)
		}
	}
}

func TestAddBadEntrySparesTheGoodOnes(t *testing.T) {
	next, added, present, err := Add("typesafe.ai\n", addNow, "new.example", "a b")
	if err == nil || added != nil || present != nil || next != "" {
		t.Errorf("Add() = %q, %q, %q, %v; хочу ошибку без результата", next, added, present, err)
	}
}

func TestAddDeduplicatesArguments(t *testing.T) {
	next, added, present, err := Add("", addNow, "a.example", "a.example", "A.EXAMPLE")
	if err != nil || len(added) != 1 || len(present) != 0 {
		t.Fatalf("Add() = %q, %q, %q, %v", next, added, present, err)
	}
	if strings.Count(next, "a.example") != 1 {
		t.Errorf("строка продублирована:\n%s", next)
	}
}
