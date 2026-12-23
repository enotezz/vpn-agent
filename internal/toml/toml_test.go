package toml

import (
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

func i64(n int64) int64     { return n }
func f64(f float64) float64 { return f }

func TestParse(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want Document
	}{
		{"empty", "", Document{}},
		{"comments and blanks only", "# head\n\n  \t\r\n# tail", Document{}},
		{"scalars", strings.Join([]string{
			`s = "a \"quoted\" \t \u00e9 \U0001F1FA \\ \e"`,
			`lit = 'raw \n not "escaped"'`,
			`i = 42`,
			`neg = -7`,
			`plus = +7`,
			`under = 1_000_000`,
			`hex = 0xDEAD_beef`,
			`oct = 0o755`,
			`bin = 0b1011`,
			`zero = 0`,
			`f = 3.5`,
			`fe = 1e6`,
			`fneg = -2.5e-3`,
			`fdot = 0.6`,
			`fzero = 0.0`,
			`b = true`,
			`n = false`,
			`word = "true" # a string, not a boolean`,
		}, "\n"), Document{
			"s":   "a \"quoted\" \t é 🇺 \\ \x1b",
			"lit": `raw \n not "escaped"`,
			"i":   i64(42), "neg": i64(-7), "plus": i64(7), "under": i64(1_000_000),
			"hex": i64(0xDEADBEEF), "oct": i64(0o755), "bin": i64(0b1011), "zero": i64(0),
			"f": f64(3.5), "fe": f64(1e6), "fneg": f64(-2.5e-3), "fdot": f64(0.6), "fzero": f64(0),
			"b": true, "n": false, "word": "true",
		}},
		{"arrays", strings.Join([]string{
			`a = [1, 2, 3]`,
			`empty = []`,
			`nested = [[1, 2], ["x"]]`,
			`multi = [`,
			`  "one",  # the first`,
			`  'two',`,
			`]`,
			`mixed = [1, "two", 3.0, true]`,
		}, "\n"), Document{
			"a":      []any{i64(1), i64(2), i64(3)},
			"empty":  []any{},
			"nested": []any{[]any{i64(1), i64(2)}, []any{"x"}},
			"multi":  []any{"one", "two"},
			"mixed":  []any{i64(1), "two", f64(3), true},
		}},
		{"tables, a super-table after its own", "[a.b]\ny = 2\n[a]\nx = 1\n", Document{
			"a": Document{"x": i64(1), "b": Document{"y": i64(2)}},
		}},
		{"tables with values above and beside", "top = 1\n[a]\nx = 1\n[b]\nx = 2\n", Document{
			"top": i64(1),
			"a":   Document{"x": i64(1)},
			"b":   Document{"x": i64(2)},
		}},
		{"array of tables", "[[pts]]\nx = 1\n[[pts]]\nx = 2\n[pts.sub]\nz = 3\n", Document{
			"pts": []any{Document{"x": i64(1)}, Document{"x": i64(2), "sub": Document{"z": i64(3)}}},
		}},
		{"dotted and quoted keys", strings.Join([]string{
			`a.b.c = 1`,
			`a.b.d = 2`,
			`"quoted key" = 4`,
			`'literal key' = 5`,
			`p."dotted.quoted".k = 6`,
			`[t]`,
			`x.y = 3`,
		}, "\n"), Document{
			"a":           Document{"b": Document{"c": i64(1), "d": i64(2)}},
			"quoted key":  i64(4),
			"literal key": i64(5),
			"p":           Document{"dotted.quoted": Document{"k": i64(6)}},
			"t":           Document{"x": Document{"y": i64(3)}},
		}},
		{"inline tables", `p = { x = 1, y = { z = "w" }, a.b = 2, empty = {} }`, Document{
			"p": Document{"x": i64(1), "y": Document{"z": "w"}, "a": Document{"b": i64(2)}, "empty": Document{}},
		}},
		{"multi-line strings", strings.Join([]string{
			`m = """`,
			`he said "hi\" and left`,
			`two\`,
			`   and   three`,
			`last"""`,
			`four = """"a""""`,
			`ml = '''`,
			`It's 'quoted' on \n many lines'''`,
			`crlf = """`,
			`a\r\nb"""`,
		}, "\n"), Document{
			"m":    "he said \"hi\" and left\ntwoand   three\nlast",
			"four": "\"a\"",
			"ml":   "It's 'quoted' on \\n many lines",
			"crlf": "a\r\nb",
		}},
		{"CRLF line endings", "a = 1\r\n[b]\r\nc = 2\r\n", Document{
			"a": i64(1), "b": Document{"c": i64(2)},
		}},
		{"a BOM", "\uFEFFa = 1\n", Document{"a": i64(1)}},
		{"inf and nan", "i = inf\nn = nan\n", Document{
			"i": f64(math.Inf(1)), "n": f64(math.NaN()),
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse([]byte(tt.src), "x.toml")
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			for k, v := range tt.want {
				if f, ok := v.(float64); ok && math.IsNaN(f) {
					if g, ok := got[k].(float64); !ok || !math.IsNaN(g) {
						t.Errorf("%s = %#v, want NaN", k, got[k])
					}
					delete(tt.want, k)
					delete(got, k)
				}
			}
			for k, want := range tt.want {
				if g := got[k]; !reflect.DeepEqual(g, want) {
					t.Errorf("%s = %#v (%T), want %#v (%T)", k, g, g, want, want)
				}
			}
			if len(got) != len(tt.want) {
				t.Errorf("Parse = %#v, %d keys, want %#v", got, len(got), tt.want)
			}
		})
	}
}

func TestParseRefuses(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want string
	}{
		{"a key twice", "a = 1\na = 2", "x.toml:2: key a is defined twice"},
		{"a key twice, the second dotted", "a = 1\na.b = 2", "x.toml:2: key a holds a value, not a table"},
		{"a table twice", "[a]\n[a]", "x.toml:2: table a is defined twice"},
		{"a table twice, nested", "[a.b]\n[a.b.c]\n[a.b]", "x.toml:3: table a.b is defined twice"},
		{"a dotted table taken by a header", "a.b.c = 1\n[a.b]", "x.toml:2: table a.b is defined twice"},
		{"a value taken by a header", "a = 1\n[a]", "x.toml:2: a holds a value, not a table"},
		{"a value taken by an array of tables", "a = 1\n[[a]]", "x.toml:2: a holds a value, not a table"},
		{"a table taken by an array of tables", "[a]\nb = 1\n[[a]]", "x.toml:3: a is a table, not an array of tables"},
		{"an array of tables taken by a table", "[[a]]\nb = 1\n[a]", "x.toml:3: a is an array of tables"},
		{"unterminated string", `a = "unterminated`, "x.toml:1: unterminated string"},
		{"a string over two lines", "a = \"two\nlines\"", `x.toml:1: a string ends at the end of its line: """ opens a multi-line one`},
		{"a control character", "a = \"x\x01y\"", "x.toml:1: control character \"\\x01\" in a string: escape it"},
		{"an unknown escape", `a = "\q"`, "x.toml:1: unknown escape \\q"},
		{"a short unicode escape", `a = "\u12"`, "x.toml:1: \\u takes 4 hexadecimal digits"},
		{"a surrogate", `a = "\ud800"`, "x.toml:1: \\u: not a Unicode scalar value"},
		{"invalid UTF-8", "a = \"\xff\"", "x.toml:1: invalid UTF-8"},
		{"a date", "a = 2024-01-05", "x.toml:1: dates and times are not supported: write 2024-01-05 as a string"},
		{"a time", "a = 12:30:00", "x.toml:1: dates and times are not supported: write 12:30:00 as a string"},
		{"a date-time", "a = 1979-05-27T07:32:00Z", "x.toml:1: dates and times are not supported: write 1979-05-27T07:32:00Z as a string"},
		{"no equals", "a 1", "x.toml:1: expected = after the key, found \"1\""},
		{"two pairs on a line", "a = 1 b = 2", "x.toml:1: expected the end of the line, found \"b\""},
		{"no value", "a = ", "x.toml:1: expected a value, found end of file"},
		{"no key", "= 1", "x.toml:1: expected a key, found \"=\""},
		{"an unclosed header", "[a", "x.toml:1: expected ] after the table name, found end of file"},
		{"an unclosed array of tables", "[[a]", "x.toml:1: expected ]] after the name of an array of tables, found end of file"},
		{"a stray closing bracket", "[a]]", "x.toml:1: expected the end of the line, found \"]\""},
		{"an unterminated array", "a = [1, 2", "x.toml:1: unterminated array"},
		{"a missing comma", "a = [1 2]", "x.toml:1: expected , or ] in an array, found \"2\""},
		{"an unterminated inline table", "a = { x = 1", "x.toml:1: unterminated inline table"},
		{"a key twice in an inline table", "a = { x = 1, x = 2 }", "x.toml:1: a key is defined twice"},
		{"an integer past 64 bits", "a = 9223372036854775808", "x.toml:1: 9223372036854775808 is not a 64-bit integer"},
		{"a leading zero", "a = 007", "x.toml:1: unknown value \"007\""},
		{"a misspelled boolean", "a = tru", "x.toml:1: unknown value \"tru\""},
		{"an unterminated multi-line string", "a = \"\"\"\nstill open", "x.toml:2: unterminated multi-line string"},
		{"too many quotes", `a = """""""""""`, "x.toml:1: 6 quotes in a row: a multi-line string ends on three"},
		{"a bare key with a space", "a b = 1", "x.toml:1: expected = after the key, found \"b\""},
		{"spaces around the dot of a key", "a . b = 1", "x.toml:1: expected a key, found \" \""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.src), "x.toml")
			if err == nil || err.Error() != tt.want {
				t.Fatalf("Parse error = %v, want %s", err, tt.want)
			}
		})
	}
}

type leaf struct {
	S    string            `toml:"s"`
	I    int               `toml:"i"`
	I8   int8              `toml:"i8"`
	U    uint16            `toml:"u"`
	F    float64           `toml:"f"`
	F32  float32           `toml:"f32"`
	B    bool              `toml:"b"`
	D    time.Duration     `toml:"d"`
	L    []string          `toml:"l"`
	N    []int             `toml:"n"`
	M    map[string]string `toml:"m"`
	Skip string            `toml:"-"`
}

// entries is a table whose every sub-table is one entry: the shape of the
// agents of the settings.
type entries struct {
	ByName map[string]leaf `toml:"*"`
}

type top struct {
	Name    string  `toml:"name"`
	Sub     leaf    `toml:"sub"`
	Entries entries `toml:"entries"`
	private string  // unexported: never read
}

func TestDecode(t *testing.T) {
	doc, err := Parse([]byte(strings.Join([]string{
		`name = "vpn"`,
		`[sub]`,
		`s = "text"`,
		`i = 7`,
		`i8 = 3`,
		`u = 9`,
		`f = 1`,
		`f32 = 2.5`,
		`b = true`,
		`d = "1h30m"`,
		`l = ["a", "b"]`,
		`n = [1, 2]`,
		`[sub.m]`,
		`k = "v"`,
		`[entries.one]`,
		`i = 1`,
		`[entries.two]`,
		`s = "two"`,
		`d = "5s"`,
	}, "\n")), "x.toml")
	if err != nil {
		t.Fatal(err)
	}
	var got top
	if err := Decode(doc, &got); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	want := top{
		Name: "vpn",
		Sub: leaf{
			S: "text", I: 7, I8: 3, U: 9, F: 1, F32: 2.5, B: true, D: 90 * time.Minute,
			L: []string{"a", "b"}, N: []int{1, 2}, M: map[string]string{"k": "v"},
		},
		Entries: entries{ByName: map[string]leaf{
			"one": {I: 1},
			"two": {S: "two", D: 5 * time.Second},
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Decode = %#v\nwant %#v", got, want)
	}
}

func TestDecodeAbsentLeavesZero(t *testing.T) {
	doc, err := Parse([]byte(`[sub]`), "x.toml")
	if err != nil {
		t.Fatal(err)
	}
	var got top
	if err := Decode(doc, &got); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if !reflect.DeepEqual(got, top{}) {
		t.Errorf("an empty document decoded into %#v, want the zero value", got)
	}
}

func TestDecodeRefuses(t *testing.T) {
	tests := []struct {
		name  string
		src   string
		want  string
		noTag bool
	}{
		{"an unknown key", "nope = 1", "unknown key nope", false},
		{"an unknown key deep down", "[sub]\nnope = 1", "unknown key sub.nope", false},
		{"an unknown table among the entries", "[entries.a]\ni = 1\n[entries.b]\nx = 2", "unknown key entries.b.x", false},
		{"several unknown keys", "b = 1\na = 1", "unknown key a, b", false},
		{"a string for an integer", "[sub]\ni = \"7\"", "sub.i: expected an integer", false},
		{"an integer for a string", "[sub]\ns = 7", "sub.s: expected a string", false},
		{"a float for an integer", "[sub]\ni = 7.5", "sub.i: expected an integer", false},
		{"a negative for an unsigned", "[sub]\nu = -1", "sub.u: expected an unsigned integer", false},
		{"an integer for a boolean", "[sub]\nb = 1", "sub.b: expected a boolean", false},
		{"a number for a duration", "[sub]\nd = 30", `sub.d: a duration is a string, "30s"`, false},
		{"a bad duration", "[sub]\nd = \"half an hour\"", `sub.d: not a duration: "half an hour"`, false},
		{"a value that does not fit", "[sub]\ni8 = 300", "sub.i8: 300 does not fit", false},
		{"a string for an array", "[sub]\nl = \"a\"", "sub.l: expected an array", false},
		{"a wrong array element", "[sub]\nn = [1, \"2\"]", "sub.n: [1]: expected an integer", false},
		{"a value for a table", "sub = 1", "sub: expected a table", false},
		{"a string for a map", "[sub]\nm = \"a\"", "sub.m: expected a table", false},
		{"a field without a tag", "oops = 1", "the document: field Oops carries no toml tag", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc, err := Parse([]byte(tt.src), "x.toml")
			if err != nil {
				t.Fatal(err)
			}
			var dst any = &top{}
			if tt.noTag {
				dst = &struct{ Oops string }{}
			}
			if err := Decode(doc, dst); err == nil || err.Error() != tt.want {
				t.Fatalf("Decode error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestDecodeNeedsAStruct(t *testing.T) {
	if err := Decode(Document{}, top{}); err == nil {
		t.Error("Decode into a value went through")
	}
}

func TestMerge(t *testing.T) {
	base := Document{"a": Document{"x": i64(1), "y": i64(2), "z": i64(3)}, "list": []any{i64(1)}, "s": "base"}
	over := Document{"a": Document{"y": i64(20), "w": i64(40)}, "list": []any{i64(9)}, "n": i64(1)}
	got := Merge(base, over)
	want := Document{
		"a":    Document{"x": i64(1), "y": i64(20), "z": i64(3), "w": i64(40)},
		"list": []any{i64(9)},
		"s":    "base",
		"n":    i64(1),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Merge = %#v\nwant %#v", got, want)
	}
	got["a"].(Document)["x"] = i64(99)
	if !reflect.DeepEqual(base, Document{"a": Document{"x": i64(1), "y": i64(2), "z": i64(3)}, "list": []any{i64(1)}, "s": "base"}) {
		t.Errorf("Merge let a table of base be changed: %v", base)
	}
}

func TestLeaves(t *testing.T) {
	doc := Document{
		"a": Document{"x": i64(1), "b": Document{"y": i64(2)}},
		"l": []any{i64(1), Document{"z": i64(3)}},
		"s": "text",
	}
	want := []string{"a.b.y", "a.x", "l", "s"}
	if got := Leaves(doc); !reflect.DeepEqual(got, want) {
		t.Errorf("Leaves = %v, want %v", got, want)
	}
}
