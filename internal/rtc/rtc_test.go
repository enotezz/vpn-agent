package rtc

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name     string
		text     string
		want     Ports
		rejected []string
	}{
		{name: "empty", want: nil},
		{name: "comments and blanks", text: "# ports\n\n  3478  # STUN\n\t\n", want: Ports{{3478, 3478}}},
		{name: "BOM is dropped", text: "\uFEFF3478\n", want: Ports{{3478, 3478}}},
		{name: "range", text: "8801-8810\n", want: Ports{{8801, 8810}}},
		{name: "touching ranges merge", text: "3478\n3479\n", want: Ports{{3478, 3479}}},
		{name: "overlapping ranges merge whatever the order", text: "150-300\n100-200\n", want: Ports{{100, 300}}},
		{name: "ranges apart stay apart", text: "7-9\n1-5\n", want: Ports{{1, 5}, {7, 9}}},
		{name: "duplicates", text: "8088\n8088\n", want: Ports{{8088, 8088}}},
		{
			name: "bad lines are reported and skipped",
			text: "0\n65536\nabc\n5-3\n+80\n80-\n1.5\n3478\n",
			want: Ports{{3478, 3478}},
			rejected: []string{
				"bad port entry: 0 (port out of range 1-65535)",
				"bad port entry: 65536 (port out of range 1-65535)",
				"bad port entry: abc (not a port)",
				"bad port entry: 5-3 (the range ends before it starts)",
				"bad port entry: +80 (not a port)",
				"bad port entry: 80- (not a port)",
				"bad port entry: 1.5 (not a port)",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ports, rejected, err := Parse(strings.NewReader(tt.text))
			if err != nil {
				t.Fatal(err)
			}
			if got := ports.Enabled(); got != (len(tt.want) > 0) {
				t.Errorf("Enabled() = %v, want %v", got, len(tt.want) > 0)
			}
			if !reflect.DeepEqual(ports, tt.want) {
				t.Errorf("ports = %v, want %v", ports, tt.want)
			}
			if !reflect.DeepEqual(rejected, tt.rejected) {
				t.Errorf("rejected = %q, want %q", rejected, tt.rejected)
			}
		})
	}
}

func TestRead(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "rtc")
	ports, rejected, err := Read(missing)
	if err != nil || rejected != nil || ports.Enabled() {
		t.Fatalf("a missing file must be no capture: %v, %q, %v", ports, rejected, err)
	}
	path := filepath.Join(dir, "list")
	if err := os.WriteFile(path, []byte("3478\nbogus\n8801-8810\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ports, rejected, err = Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Ports{{3478, 3478}, {8801, 8810}}); !reflect.DeepEqual(ports, want) {
		t.Errorf("ports = %v, want %v", ports, want)
	}
	if len(rejected) != 1 || !strings.Contains(rejected[0], "bogus") {
		t.Errorf("rejected = %q, want the bogus line reported", rejected)
	}
	if _, _, err := Read(dir); err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Errorf("a directory must not read as a list: %v", err)
	}
}

func TestRule(t *testing.T) {
	ports := Ports{{3478, 3479}, {8088, 8088}, {8801, 8810}}
	want := "table <vpn-slice-lan> const { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 127.0.0.0/8, 224.0.0.0/4, 255.255.255.255 }\n" +
		"pass out quick route-to (" + TunName + " " + TunPeer + ") inet proto udp from any to ! <vpn-slice-lan> port { 3478:3479, 8088, 8801:8810 } keep state\n"
	if got := ports.Rule(); got != want {
		t.Errorf("Rule() = %q, want %q", got, want)
	}
}

func TestTemplateParses(t *testing.T) {
	data, err := os.ReadFile("../../etc/rtc")
	if err != nil {
		t.Fatal(err)
	}
	ports, rejected, err := Parse(strings.NewReader(string(data)))
	if err != nil || rejected != nil {
		t.Fatalf("the template must parse clean: %q, %v", rejected, err)
	}
	want := Ports{{3478, 3479}, {5349, 5349}, {8088, 8088}, {8801, 8810}, {19294, 19344}, {19302, 19302}, {50000, 50032}}
	want = want.normalize()
	if !reflect.DeepEqual(ports, want) {
		t.Errorf("etc/rtc = %v, want %v", ports, want)
	}
}
