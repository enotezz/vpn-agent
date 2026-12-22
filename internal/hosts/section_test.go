package hosts

import (
	"testing"
)

func TestMarkerIsAWholeLine(t *testing.T) {
	// A comment quoting the marker is text, not a boundary: taking it for
	// one would hand every manual entry below it to the next rewrite.
	text := "# так выглядит маркер: " + AutoMarker + "\ntypesafe.ai\nyoutube.com\n"
	if got := MarkerAt(text); got != -1 {
		t.Errorf("MarkerAt = %d для цитаты в комментарии", got)
	}
	manual, auto := SplitAt(text)
	if manual != text || auto != "" {
		t.Errorf("SplitAt обрезал ручную часть по цитате: %q / %q", manual, auto)
	}
	real := "typesafe.ai\nyoutube.com\n" + AutoMarker + "\nx.example # с 2026-12-22\n"
	if got := MarkerAt(real); got != len("typesafe.ai\nyoutube.com\n") {
		t.Errorf("MarkerAt = %d, хочется сразу после ручной части", got)
	}
	manual, auto = SplitAt(real)
	if manual != "typesafe.ai\nyoutube.com\n" || auto != AutoMarker+"\nx.example # с 2026-12-22\n" {
		t.Errorf("SplitAt = %q / %q", manual, auto)
	}
	if got := MarkerAt(AutoMarker); got != 0 {
		t.Errorf("маркер в начале файла: MarkerAt = %d", got)
	}
	if got := MarkerAt("prefix " + AutoMarker + "\n"); got != -1 {
		t.Errorf("маркер с текстом до него на строке принят за границу: %d", got)
	}
}

func TestSplitAtWithoutMarker(t *testing.T) {
	text := "typesafe.ai\nyoutube.com"
	manual, auto := SplitAt(text)
	if manual != text || auto != "" {
		t.Errorf("SplitAt без маркера = %q / %q", manual, auto)
	}
}
