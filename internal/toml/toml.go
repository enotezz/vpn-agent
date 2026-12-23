// Package toml reads a TOML document into a tree of tables and decodes it
// into Go structs. It covers what the configuration of vpn-slice is written
// in — strings, integers, floats, booleans, arrays, inline tables, tables
// and arrays of tables — and refuses the rest, dates and times first of all,
// by name. Standard library only, like the whole module.
package toml

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Document is a parsed TOML document: a table is a map[string]any, an array
// a []any, and a scalar a string, an int64, a float64 or a bool.
type Document = map[string]any

// Parse reads a TOML document. name is what the errors call it.
func Parse(src []byte, name string) (Document, error) {
	p := &parser{
		src:    bytes.TrimPrefix(src, []byte("\uFEFF")),
		name:   name,
		line:   1,
		root:   Document{},
		tables: map[string]bool{},
		dotted: map[string]bool{},
		values: map[string]bool{},
	}
	p.cur = p.root
	if err := p.document(); err != nil {
		return nil, err
	}
	return p.root, nil
}

type parser struct {
	src     []byte
	name    string
	pos     int
	line    int
	root    Document
	cur     Document        // the table the last header opened
	curPath string          // its path, the way the registries spell it
	tables  map[string]bool // the tables a header defined: a second one is an error
	dotted  map[string]bool // the tables a dotted key defined: no header may take them
	values  map[string]bool // the keys that hold a value
}

func (p *parser) fail(format string, args ...any) error {
	return fmt.Errorf("%s:%d: %s", p.name, p.line, fmt.Sprintf(format, args...))
}

func (p *parser) eof() bool { return p.pos >= len(p.src) }

func (p *parser) peek() byte { return p.src[p.pos] }

func (p *parser) has(s string) bool { return bytes.HasPrefix(p.src[p.pos:], []byte(s)) }

func (p *parser) take(c byte) bool {
	if !p.eof() && p.src[p.pos] == c {
		p.pos++
		return true
	}
	return false
}

// seen is the character at the cursor, for an error message.
func (p *parser) seen() string {
	if p.eof() {
		return "end of file"
	}
	_, size := utf8.DecodeRune(p.src[p.pos:])
	return strconv.Quote(string(p.src[p.pos : p.pos+size]))
}

func (p *parser) document() error {
	for {
		p.blank()
		if p.eof() {
			return nil
		}
		var err error
		if p.peek() == '[' {
			err = p.header()
		} else {
			err = p.pair()
		}
		if err != nil {
			return err
		}
		if err := p.endOfLine(); err != nil {
			return err
		}
	}
}

// blank skips what carries nothing: spaces, tabs, line endings and comments.
func (p *parser) blank() {
	for !p.eof() {
		switch {
		case p.has("\r\n"):
			p.pos += 2
			p.line++
		case p.peek() == ' ' || p.peek() == '\t' || p.peek() == '\r' || p.peek() == '\n':
			if p.take('\n') {
				p.line++
			} else {
				p.pos++
			}
		case p.peek() == '#':
			for !p.eof() && p.src[p.pos] != '\n' {
				p.pos++
			}
		default:
			return
		}
	}
}

func (p *parser) spaces() {
	for !p.eof() && (p.peek() == ' ' || p.peek() == '\t') {
		p.pos++
	}
}

// endOfLine requires a comment, or nothing but blanks, up to the end of the
// line after a pair or a header.
func (p *parser) endOfLine() error {
	p.spaces()
	if p.eof() {
		return nil
	}
	if p.take('#') {
		for !p.eof() && p.src[p.pos] != '\n' {
			p.pos++
		}
	}
	if p.eof() {
		return nil
	}
	if p.has("\r\n") {
		p.pos += 2
		p.line++
		return nil
	}
	if p.take('\n') {
		p.line++
		return nil
	}
	return p.fail("expected the end of the line, found %s", p.seen())
}

// pair reads `key = value` into the current table.
func (p *parser) pair() error {
	path, err := p.keyPath()
	if err != nil {
		return err
	}
	p.spaces()
	if !p.take('=') {
		return p.fail("expected = after the key, found %s", p.seen())
	}
	p.spaces()
	value, err := p.value()
	if err != nil {
		return err
	}
	table, prefix := p.cur, p.curPath
	for i, part := range path {
		id := regId(prefix, part)
		if i == len(path)-1 {
			if _, exists := table[part]; exists {
				return p.fail("key %s is defined twice", strings.Join(path, "."))
			}
			table[part] = value
			p.values[id] = true
			return nil
		}
		next, ok := table[part].(Document)
		if !ok {
			if _, exists := table[part]; exists {
				return p.fail("key %s holds a value, not a table", strings.Join(path[:i+1], "."))
			}
			next = Document{}
			table[part] = next
			p.dotted[id] = true
		}
		table, prefix = next, id
	}
	return nil
}

// header reads [table] or [[array of tables]] and makes it the current one.
func (p *parser) header() error {
	p.pos++
	array := p.take('[')
	path, err := p.keyPath()
	if err != nil {
		return err
	}
	if !p.take(']') {
		return p.fail("expected ] after the table name, found %s", p.seen())
	}
	if array && !p.take(']') {
		return p.fail("expected ]] after the name of an array of tables, found %s", p.seen())
	}
	table, err := p.open(path, array)
	if err != nil {
		return err
	}
	p.cur, p.curPath = table, strings.Join(path, "\x00")
	return nil
}

// open walks to the table a header names, creating what is missing; an
// array of tables gets a new element instead.
func (p *parser) open(path []string, array bool) (Document, error) {
	name := strings.Join(path, ".")
	table := p.root
	for i, part := range path {
		id := strings.Join(path[:i+1], "\x00")
		last := i == len(path)-1
		next := table[part]
		switch existing := next.(type) {
		case nil:
			if p.values[id] {
				return nil, p.fail("%s holds a value, not a table", name)
			}
			if last && array {
				element := Document{}
				table[part] = []any{element}
				return element, nil
			}
			fresh := Document{}
			table[part] = fresh
			table = fresh
			if last {
				p.tables[id] = true
			}
		case Document:
			if last && array {
				return nil, p.fail("%s is a table, not an array of tables", name)
			}
			if last {
				if p.tables[id] || p.dotted[id] {
					return nil, p.fail("table %s is defined twice", name)
				}
				p.tables[id] = true
			}
			table = existing
		case []any:
			if last && array {
				element := Document{}
				table[part] = append(existing, element)
				return element, nil
			}
			if last {
				return nil, p.fail("%s is an array of tables", name)
			}
			// [a.b] under [[a]] is the table b of the last element of a.
			table, _ = existing[len(existing)-1].(Document)
			if table == nil {
				return nil, p.fail("%s is an array of tables", name)
			}
		default:
			return nil, p.fail("%s holds a value, not a table", name)
		}
	}
	return table, nil
}

// keyPath reads a key: one part, bare or quoted, or several joined by dots.
func (p *parser) keyPath() ([]string, error) {
	var path []string
	for {
		part, err := p.keyPart()
		if err != nil {
			return nil, err
		}
		path = append(path, part)
		p.spaces()
		if !p.take('.') {
			return path, nil
		}
	}
}

func (p *parser) keyPart() (string, error) {
	if p.eof() {
		return "", p.fail("expected a key, found end of file")
	}
	if c := p.peek(); c == '"' || c == '\'' {
		return p.string()
	}
	start := p.pos
	for !p.eof() && isBareKey(p.peek()) {
		p.pos++
	}
	if p.pos == start {
		return "", p.fail("expected a key, found %s", p.seen())
	}
	return string(p.src[start:p.pos]), nil
}

func isBareKey(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

func (p *parser) value() (any, error) {
	if p.eof() {
		return nil, p.fail("expected a value, found end of file")
	}
	switch p.peek() {
	case '"', '\'':
		return p.string()
	case '[':
		return p.array()
	case '{':
		return p.inlineTable()
	}
	return p.scalar()
}

// string reads a basic or a literal string, on one line or on three.
func (p *parser) string() (string, error) {
	if p.has(`"""`) {
		return p.multiline(true)
	}
	if p.has("'''") {
		return p.multiline(false)
	}
	quote := p.peek()
	p.pos++
	var b strings.Builder
	for {
		if p.eof() {
			return "", p.fail("unterminated string")
		}
		if p.take(quote) {
			return b.String(), nil
		}
		if p.has("\r\n") || p.src[p.pos] == '\n' {
			return "", p.fail(`a string ends at the end of its line: """ opens a multi-line one`)
		}
		var err error
		if quote == '"' && p.take('\\') {
			err = p.escape(&b)
		} else {
			err = p.character(&b)
		}
		if err != nil {
			return "", err
		}
	}
}

// character copies one rune to b, a control character refused.
func (p *parser) character(b *strings.Builder) error {
	c, size := utf8.DecodeRune(p.src[p.pos:])
	if c == utf8.RuneError && size <= 1 {
		return p.fail("invalid UTF-8")
	}
	if c < 0x20 && c != '\t' || c == 0x7f {
		return p.fail("control character %q in a string: escape it", string(c))
	}
	b.Write(p.src[p.pos : p.pos+size])
	p.pos += size
	return nil
}

// escape reads what follows a backslash in a basic string.
func (p *parser) escape(b *strings.Builder) error {
	if p.eof() {
		return p.fail("unterminated escape")
	}
	c := p.peek()
	p.pos++
	switch c {
	case 'b':
		b.WriteByte('\b')
	case 't':
		b.WriteByte('\t')
	case 'n':
		b.WriteByte('\n')
	case 'f':
		b.WriteByte('\f')
	case 'r':
		b.WriteByte('\r')
	case 'e':
		b.WriteByte(0x1b)
	case '"', '\\':
		b.WriteByte(c)
	case 'u', 'U':
		n := 4
		if c == 'U' {
			n = 8
		}
		if p.pos+n > len(p.src) || !isHex(p.src[p.pos:p.pos+n]) {
			return p.fail("\\%c takes %d hexadecimal digits", c, n)
		}
		r, err := strconv.ParseUint(string(p.src[p.pos:p.pos+n]), 16, 32)
		p.pos += n
		if err != nil || r > utf8.MaxRune || r >= 0xd800 && r <= 0xdfff {
			return p.fail("\\%c: not a Unicode scalar value", c)
		}
		b.WriteRune(rune(r))
	default:
		_, size := utf8.DecodeRune(p.src[p.pos-1:])
		return p.fail("unknown escape \\%s", p.src[p.pos-1:p.pos-1+size])
	}
	return nil
}

func isHex(s []byte) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// multiline reads a string on three quotes. The line ending right after the
// opening quotes is trimmed; in a basic one a backslash at the end of a line
// takes the line break and the blanks around it away.
func (p *parser) multiline(basic bool) (string, error) {
	quote := byte('"')
	if !basic {
		quote = '\''
	}
	p.pos += 3
	if p.has("\r\n") {
		p.pos += 2
		p.line++
	} else if p.take('\n') {
		p.line++
	}
	var b strings.Builder
	for {
		if p.eof() {
			return "", p.fail("unterminated multi-line string")
		}
		if n := p.quotes(quote); n >= 3 {
			if n > 5 {
				return "", p.fail("%d quotes in a row: a multi-line string ends on three", n)
			}
			b.WriteString(strings.Repeat(string(quote), n-3))
			p.pos += n
			return b.String(), nil
		}
		switch {
		case p.has("\r\n"):
			p.pos += 2
			p.line++
			b.WriteString("\r\n")
		case p.take('\n'):
			p.line++
			b.WriteByte('\n')
		case basic && p.peek() == '\\':
			save, line := p.pos, p.line
			p.pos++
			p.spaces()
			if !p.eof() && (p.src[p.pos] == '\n' || p.has("\r\n")) {
				p.blank() // the ending backslash: the break and the blanks after it are gone
				continue
			}
			p.pos, p.line = save, line
			p.pos++
			if err := p.escape(&b); err != nil {
				return "", err
			}
		default:
			if err := p.character(&b); err != nil {
				return "", err
			}
		}
	}
}

// quotes counts the closing quotes at the cursor, six at most.
func (p *parser) quotes(quote byte) int {
	n := 0
	for n < 6 && p.pos+n < len(p.src) && p.src[p.pos+n] == quote {
		n++
	}
	return n
}

// array reads an array: any values, a line break and a comment allowed
// between them, a trailing comma too.
func (p *parser) array() (any, error) {
	p.pos++
	out := []any{}
	for {
		p.blank()
		if p.eof() {
			return nil, p.fail("unterminated array")
		}
		if p.take(']') {
			return out, nil
		}
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		p.blank()
		if p.eof() {
			return nil, p.fail("unterminated array")
		}
		if p.take(',') {
			continue
		}
		if p.take(']') {
			return out, nil
		}
		return nil, p.fail("expected , or ] in an array, found %s", p.seen())
	}
}

// inlineTable reads { key = value, … } into a table of its own.
func (p *parser) inlineTable() (any, error) {
	p.pos++
	table := Document{}
	for {
		p.blank()
		if p.eof() {
			return nil, p.fail("unterminated inline table")
		}
		if p.take('}') {
			return table, nil
		}
		path, err := p.keyPath()
		if err != nil {
			return nil, err
		}
		p.spaces()
		if !p.take('=') {
			return nil, p.fail("expected = after the key, found %s", p.seen())
		}
		p.spaces()
		value, err := p.value()
		if err != nil {
			return nil, err
		}
		if err := put(table, path, value); err != nil {
			return nil, p.fail("%v", err)
		}
		p.blank()
		if p.eof() {
			return nil, p.fail("unterminated inline table")
		}
		if p.take(',') {
			continue
		}
		if p.take('}') {
			return table, nil
		}
		return nil, p.fail("expected , or } in an inline table, found %s", p.seen())
	}
}

var errDuplicate = errors.New("a key is defined twice")
var errNotATable = errors.New("a key holds a value, not a table")

// put stores value at path under table, the tables on the way created.
func put(table Document, path []string, value any) error {
	for i, part := range path {
		if i == len(path)-1 {
			if _, exists := table[part]; exists {
				return errDuplicate
			}
			table[part] = value
			return nil
		}
		next, ok := table[part].(Document)
		if !ok {
			if _, exists := table[part]; exists {
				return errNotATable
			}
			next = Document{}
			table[part] = next
		}
		table = next
	}
	return nil
}

var (
	intRe   = regexp.MustCompile(`^[+-]?(0x[0-9A-Fa-f_]+|0o[0-7_]+|0b[01_]+|0|[1-9](_?[0-9])*)$`)
	floatRe = regexp.MustCompile(`^[+-]?(0|[1-9](_?[0-9])*)(\.[0-9](_?[0-9])*)?([eE][+-]?[0-9](_?[0-9])*)?$`)
	dateRe  = regexp.MustCompile(`^[+-]?[0-9]{4}-[0-9]{2}-[0-9]{2}`)
)

func scalarChar(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c == '_' || c == '.' || c == ':' || c == '+' || c == '-'
}

// scalar reads a number or a boolean; a date or a time is refused by name.
func (p *parser) scalar() (any, error) {
	start := p.pos
	if !p.eof() && (p.src[p.pos] == '+' || p.src[p.pos] == '-') {
		p.pos++
	}
	for !p.eof() && scalarChar(p.src[p.pos]) {
		p.pos++
	}
	tok := string(p.src[start:p.pos])
	switch {
	case tok == "":
		return nil, p.fail("expected a value, found %s", p.seen())
	case tok == "true":
		return true, nil
	case tok == "false":
		return false, nil
	case tok == "inf" || tok == "+inf":
		return math.Inf(1), nil
	case tok == "-inf":
		return math.Inf(-1), nil
	case tok == "nan" || tok == "+nan" || tok == "-nan":
		return math.NaN(), nil
	case intRe.MatchString(tok):
		n, err := strconv.ParseInt(strings.ReplaceAll(tok, "_", ""), 0, 64)
		if err != nil {
			return nil, p.fail("%s is not a 64-bit integer", tok)
		}
		return n, nil
	case floatRe.MatchString(tok) && strings.ContainsAny(tok, ".eE"):
		f, err := strconv.ParseFloat(strings.ReplaceAll(tok, "_", ""), 64)
		if err != nil {
			return nil, p.fail("%s is not a number", tok)
		}
		return f, nil
	case strings.Contains(tok, ":") || dateRe.MatchString(tok):
		return nil, p.fail("dates and times are not supported: write %s as a string", tok)
	}
	return nil, p.fail("unknown value %q", tok)
}

// Merge returns base with over laid over it: tables of one name merge the
// same way, anything else — a scalar, an array — is replaced whole. Both
// inputs stay as they were.
func Merge(base, over Document) Document {
	out := make(Document, len(base)+len(over))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		if b, ok := out[k].(Document); ok {
			if o, ok := v.(Document); ok {
				out[k] = Merge(b, o)
				continue
			}
		}
		out[k] = v
	}
	return out
}

// Leaves lists the paths of every value of the document, tables left out.
func Leaves(doc Document) []string {
	var out []string
	var walk func(Document, string)
	walk = func(table Document, path string) {
		for name, value := range table {
			key := joinKey(path, name)
			if sub, ok := value.(Document); ok {
				walk(sub, key)
				continue
			}
			out = append(out, key)
		}
	}
	walk(doc, "")
	slices.Sort(out)
	return out
}

// regId is a registry path: the parts joined with a byte no key can hold.
func regId(prefix, part string) string {
	if prefix == "" {
		return part
	}
	return prefix + "\x00" + part
}

func joinKey(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

// Decode fills dst, a struct, from the document. A field carries its key in
// a `toml:"name"` tag, under the path of the struct it sits in: a struct is
// a table, and a map the entries of the table it sits in (`toml:"*"`). A
// key of the document no field takes is an error — a misspelled key must
// not pass for a setting — and so is a value that does not fit its field. A
// key no value carries leaves its field zero; a field marked `toml:"-"` is
// never read. A duration is a string, "30s"; an integer is an int64.
func Decode(doc Document, dst any) error {
	v := reflect.ValueOf(dst)
	if v.Kind() != reflect.Ptr || v.Elem().Kind() != reflect.Struct {
		return errors.New("toml: Decode needs a pointer to a struct")
	}
	used := map[string]bool{}
	if err := decodeTable(doc, v.Elem(), "", used); err != nil {
		return err
	}
	var unknown []string
	for _, key := range Leaves(doc) {
		if !used[key] {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return fmt.Errorf("unknown key %s", strings.Join(unknown, ", "))
	}
	return nil
}

func decodeTable(table Document, v reflect.Value, path string, used map[string]bool) error {
	t := v.Type()
	var claimed []string
	for i := range t.NumField() {
		if f := t.Field(i); f.IsExported() && f.Tag.Get("toml") != "*" && f.Tag.Get("toml") != "-" {
			claimed = append(claimed, f.Tag.Get("toml"))
		}
	}
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name := f.Tag.Get("toml")
		if name == "" {
			return fmt.Errorf("%s: field %s carries no toml tag", where(path), f.Name)
		}
		if name == "-" {
			continue
		}
		fv := v.Field(i)
		if name == "*" {
			if err := decodeEntries(table, fv, path, claimed, used); err != nil {
				return err
			}
			continue
		}
		value, ok := table[name]
		if !ok {
			continue
		}
		key := joinKey(path, name)
		if fv.Kind() == reflect.Struct {
			sub, ok := value.(Document)
			if !ok {
				return fmt.Errorf("%s: expected a table", key)
			}
			if err := decodeTable(sub, fv, key, used); err != nil {
				return err
			}
			continue
		}
		mark(key, value, used)
		if err := assign(fv, value); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	return nil
}

// mark takes key — and every value under it, when it is a table — as read.
func mark(key string, value any, used map[string]bool) {
	if sub, ok := value.(Document); ok {
		for name, child := range sub {
			mark(joinKey(key, name), child, used)
		}
		return
	}
	used[key] = true
}

// decodeEntries reads the tables of the document that no other field of the
// struct claims into a map field.
func decodeEntries(table Document, v reflect.Value, path string, claimed []string, used map[string]bool) error {
	if v.Kind() != reflect.Map {
		return fmt.Errorf("%s: toml:\"*\" takes a map", where(path))
	}
	if len(table) == 0 {
		return nil
	}
	m := reflect.MakeMap(v.Type())
	for name, value := range table {
		if sub, ok := value.(Document); ok && !slices.Contains(claimed, name) {
			elem := reflect.New(v.Type().Elem()).Elem()
			if err := decodeAny(sub, elem, joinKey(path, name), used); err != nil {
				return err
			}
			m.SetMapIndex(reflect.ValueOf(name), elem)
		}
	}
	if m.Len() > 0 {
		v.Set(m)
	}
	return nil
}

func decodeAny(value any, fv reflect.Value, key string, used map[string]bool) error {
	if fv.Kind() == reflect.Struct {
		sub, ok := value.(Document)
		if !ok {
			return fmt.Errorf("%s: expected a table", key)
		}
		return decodeTable(sub, fv, key, used)
	}
	mark(key, value, used)
	return assign(fv, value)
}

func assign(fv reflect.Value, value any) error {
	if fv.Type() == reflect.TypeOf(time.Duration(0)) {
		s, ok := value.(string)
		if !ok {
			return errors.New("a duration is a string, \"30s\"")
		}
		d, err := time.ParseDuration(s)
		if err != nil {
			return fmt.Errorf("not a duration: %q", s)
		}
		fv.SetInt(int64(d))
		return nil
	}
	switch fv.Kind() {
	case reflect.String:
		s, ok := value.(string)
		if !ok {
			return errors.New("expected a string")
		}
		fv.SetString(s)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, ok := value.(int64)
		if !ok {
			return errors.New("expected an integer")
		}
		if fv.OverflowInt(n) {
			return fmt.Errorf("%d does not fit", n)
		}
		fv.SetInt(n)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, ok := value.(int64)
		if !ok || n < 0 {
			return errors.New("expected an unsigned integer")
		}
		if fv.OverflowUint(uint64(n)) {
			return fmt.Errorf("%d does not fit", n)
		}
		fv.SetUint(uint64(n))
	case reflect.Float32, reflect.Float64:
		switch n := value.(type) {
		case int64:
			fv.SetFloat(float64(n))
		case float64:
			fv.SetFloat(n)
		default:
			return errors.New("expected a number")
		}
	case reflect.Bool:
		b, ok := value.(bool)
		if !ok {
			return errors.New("expected a boolean")
		}
		fv.SetBool(b)
	case reflect.Slice:
		items, ok := value.([]any)
		if !ok {
			return errors.New("expected an array")
		}
		out := reflect.MakeSlice(fv.Type(), len(items), len(items))
		for i, item := range items {
			if err := assign(out.Index(i), item); err != nil {
				return fmt.Errorf("[%d]: %w", i, err)
			}
		}
		fv.Set(out)
	case reflect.Map:
		entries, ok := value.(Document)
		if !ok {
			return errors.New("expected a table")
		}
		out := reflect.MakeMapWithSize(fv.Type(), len(entries))
		var names []string
		for name, item := range entries {
			names = append(names, name)
			elem := reflect.New(fv.Type().Elem()).Elem()
			if err := assign(elem, item); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			out.SetMapIndex(reflect.ValueOf(name), elem)
		}
		fv.Set(out)
	default:
		return fmt.Errorf("cannot fill a %s", fv.Type())
	}
	return nil
}

func where(path string) string {
	if path == "" {
		return "the document"
	}
	return path
}
