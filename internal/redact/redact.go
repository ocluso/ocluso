// Package redact masks secret values in a byte stream.
//
// The Writer is designed for interactive output:
//
//   - A secret split across any number of Write calls is still masked: the
//     writer holds back only the shortest tail of the stream that could be the
//     beginning of a secret, and emits everything else immediately.
//   - Because only a possible secret prefix is held, prompts such as
//     "Enter a value: " are emitted at once (their tail is not a secret prefix).
//   - If the producer goes quiet while a possible prefix is held, the held bytes
//     are released after a short idle timeout so the terminal never stalls. A
//     released prefix longer than RawFlushLimit is masked instead of shown, and
//     if the rest of the secret arrives later it is masked too.
//
// Besides the raw value, common encodings are masked: base64 (std and URL,
// at all three alignments, so "Basic base64(user:token)" headers are caught),
// JSON "\/" escaping, URL escaping (also with every byte escaped), hex in lower
// and upper case, and base32. Text that was reversed, cut up or encrypted is
// not recognised, and neither is an encoding with line breaks inside.
//
// Base64 and base32 characters don't line up with bytes, so the first and last
// byte of a value can share a character with what is around it. The shared
// character at the end is masked too. The one at the start stays: it holds at
// most 4 bits of the first byte, and holding back every character that could be
// one would make typing in an interactive program lag.
package redact

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Secret is a value to mask and the name shown in its place.
type Secret struct {
	Name  string
	Value string
}

// MinSecretLen: shorter values are not masked (they would mangle output).
const MinSecretLen = 6

// RawFlushLimit is the longest possible-secret prefix released unmasked on an
// idle flush (public token prefixes like "ghp_" or "glpat-" fit within it).
const RawFlushLimit = 6

// DefaultIdle is how long a possible prefix is held while the producer is quiet.
const DefaultIdle = 100 * time.Millisecond

var (
	bytePairs    = regexp.MustCompile(`..`)
	lowerEscapes = regexp.MustCompile(`%[0-9A-F]{2}`)
)

type pattern struct {
	b     []byte
	next  string // if set, one of these characters follows b and belongs to it
	label []byte
}

func (p *pattern) size() int {
	if p.next != "" {
		return len(p.b) + 1
	}
	return len(p.b)
}

// agrees reports whether data starts with the pattern, or is the start of it.
func (p *pattern) agrees(data []byte) bool {
	if len(data) <= len(p.b) {
		return bytes.HasPrefix(p.b, data)
	}
	return bytes.HasPrefix(data, p.b) && (p.next == "" || strings.IndexByte(p.next, data[len(p.b)]) >= 0)
}

const (
	base32Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	base64Std   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	base64URL   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)

// encodedWhole returns the characters that v alone decides when it is encoded
// after before other bytes, and the characters that can come next if v's last
// bits share one with what follows. bits is how many bits a character holds.
func encodedWhole(v, chars string, bits, before int) (whole, next string) {
	digit := func(at int) (d int) {
		for i := at; i < at+bits; i++ {
			d <<= 1
			if b := i/8 - before; b >= 0 && b < len(v) {
				d |= int(v[b]) >> (7 - i%8) & 1
			}
		}
		return d
	}
	start, end := before*8, (before+len(v))*8
	at := (start + bits - 1) / bits * bits
	var b strings.Builder
	for ; at+bits <= end; at += bits {
		b.WriteByte(chars[digit(at)])
	}
	if at < end {
		first := digit(at) // the bits that are not v's are 0
		next = chars[first : first+1<<(at+bits-end)]
	}
	return b.String(), next
}

// Label is the text that replaces a secret.
func Label(name string) string { return "[REDACTED:" + name + "]" }

// buildPatterns returns what to look for. With whole, encoded values are
// matched to their last character; without, only by the part that is the same
// wherever the value sits, which is enough to find one.
func buildPatterns(secrets []Secret, whole bool) (byFirst [256][]pattern, maxLen int) {
	seen := map[string]bool{}
	addNext := func(v, next, name string) {
		if len(v) < MinSecretLen || seen[v+"\x00"+next] {
			return
		}
		seen[v+"\x00"+next] = true
		p := pattern{b: []byte(v), next: next, label: []byte(Label(name))}
		byFirst[v[0]] = append(byFirst[v[0]], p)
		maxLen = max(maxLen, p.size())
	}
	add := func(v, name string) { addNext(v, "", name) }
	for _, s := range secrets {
		v := s.Value
		if len(v) < MinSecretLen {
			continue
		}
		add(v, s.Name)
		if strings.Contains(v, "/") {
			add(strings.ReplaceAll(v, "/", `\/`), s.Name)
		}
		// Programs differ in what they escape in a URL, and in the case of %2F.
		for _, q := range []string{url.QueryEscape(v), url.PathEscape(v), url.UserPassword("", v).String()[1:]} {
			add(q, s.Name)
			add(lowerEscapes.ReplaceAllStringFunc(q, strings.ToLower), s.Name)
		}
		h := hex.EncodeToString([]byte(v))
		add(h, s.Name)
		add(strings.ToUpper(h), s.Name)
		every := bytePairs.ReplaceAllString(h, "%$0")
		add(every, s.Name)
		add(strings.ToUpper(every), s.Name)
		// base32 works in 5-byte groups, so it has 5 alignments; see base64 below.
		for k := 0; k < 5 && k < len(v); k++ {
			if n := (len(v) - k) / 5 * 5; n >= 10 {
				add(base32.StdEncoding.EncodeToString([]byte(v[k:k+n])), s.Name)
			}
		}
		// base64: the encoding of the bytes that fill complete 3-byte groups is
		// identical wherever the value sits in a larger encoded string, for
		// each of the 3 possible alignments.
		for k := 0; k < 3 && k < len(v); k++ {
			sub := v[k:]
			n := len(sub) / 3 * 3
			if n < 9 {
				continue
			}
			add(base64.StdEncoding.EncodeToString([]byte(sub[:n])), s.Name)
			add(base64.URLEncoding.EncodeToString([]byte(sub[:n])), s.Name)
		}
		if !whole {
			continue
		}
		for before := range 5 {
			b, next := encodedWhole(v, base32Chars, 5, before)
			addNext(b, next, s.Name)
		}
		for before := range 3 {
			for _, chars := range []string{base64Std, base64URL} {
				b, next := encodedWhole(v, chars, 6, before)
				addNext(b, next, s.Name)
			}
		}
	}
	for i := range byFirst {
		ps := byFirst[i]
		sort.SliceStable(ps, func(a, b int) bool { return ps[a].size() > ps[b].size() })
	}
	return byFirst, maxLen
}

// Writer masks secrets in everything written to it before passing it on.
type Writer struct {
	mu      sync.Mutex
	out     io.Writer
	byFirst [256][]pattern
	maxLen  int
	pending []byte // not yet emitted
	carry   []byte // emitted by an idle flush; may be the start of a secret
	idle    time.Duration
	timer   *time.Timer
	err     error
	closed  bool
	counted bool          // carry holds a whole value that was counted
	Hidden  *atomic.Int64 // if set, counts the values masked
	// Tap, if set, sees the output as it came, before masking: ocluso's
	// decoys are looked for there (signal 5).
	Tap io.Writer
}

// NewWriter returns a masking writer. idle<=0 uses DefaultIdle.
func NewWriter(out io.Writer, secrets []Secret, idle time.Duration) *Writer {
	if idle <= 0 {
		idle = DefaultIdle
	}
	w := &Writer{out: out, idle: idle}
	w.byFirst, w.maxLen = buildPatterns(secrets, true)
	return w
}

// Write implements io.Writer. It always reports len(p) unless the
// underlying writer failed.
func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return 0, w.err
	}
	if w.Tap != nil {
		w.Tap.Write(p)
	}
	if w.maxLen == 0 { // nothing to mask
		w.emit(p)
		return len(p), w.err
	}
	w.pending = append(w.pending, p...)
	w.process()
	if len(w.pending) > 0 && !w.closed {
		if w.timer == nil {
			w.timer = time.AfterFunc(w.idle, w.idleFlush)
		} else {
			w.timer.Reset(w.idle)
		}
	}
	return len(p), w.err
}

func (w *Writer) emit(b []byte) {
	if w.err != nil || len(b) == 0 {
		return
	}
	_, w.err = w.out.Write(b)
}

func (w *Writer) matchAt(data []byte, i int) *pattern {
	for k := range w.byFirst[data[i]] {
		p := &w.byFirst[data[i]][k]
		if len(data)-i >= p.size() && p.agrees(data[i:]) {
			return p
		}
	}
	return nil
}

// properPrefix reports whether rest is a strict prefix of some pattern.
func (w *Writer) properPrefix(rest []byte) *pattern {
	if len(rest) == 0 || len(rest) >= w.maxLen {
		return nil
	}
	for k := range w.byFirst[rest[0]] {
		p := &w.byFirst[rest[0]][k]
		if len(rest) < p.size() && p.agrees(rest) {
			return p
		}
	}
	return nil
}

func (w *Writer) count() {
	if w.Hidden != nil {
		w.Hidden.Add(1)
	}
}

// Forms returns texts to find a value by: plain, escaped and encoded. Of an
// encoded one, up to a few characters at each end are left out.
func Forms(s Secret) [][]byte {
	by, _ := buildPatterns([]Secret{s}, false)
	var out [][]byte
	for _, ps := range by {
		for _, p := range ps {
			out = append(out, p.b)
		}
	}
	return out
}

// process emits everything that is decidable and holds the rest.
func (w *Writer) process() {
	off := len(w.carry)
	data := w.pending
	if off > 0 {
		data = append(append([]byte{}, w.carry...), w.pending...)
	}
	var out bytes.Buffer
	i, last := 0, off
	// Matches that started inside already-released bytes (idle flush).
	for i < off {
		if w.properPrefix(data[i:]) != nil {
			return // still ambiguous; keep holding everything
		}
		if p := w.matchAt(data, i); p != nil && i+p.size() > off {
			if !w.counted { // the label was shown, and this is the rest of it
				out.Write(p.label)
				w.count()
			}
			i += p.size()
			last = i
			break
		}
		i++
	}
	if i < off {
		i = off
	}
	held := len(data)
	for i < len(data) {
		// First, so that a match doesn't end early when more of it may come.
		if w.properPrefix(data[i:]) != nil {
			held = i
			break
		}
		if p := w.matchAt(data, i); p != nil {
			out.Write(data[last:i])
			out.Write(p.label)
			w.count()
			i += p.size()
			last = i
			continue
		}
		i++
	}
	if held < last {
		held = last
	}
	out.Write(data[last:held])
	w.emit(out.Bytes())
	w.pending = append([]byte{}, data[held:]...)
	w.carry, w.counted = nil, false
}

// flushHeld releases held bytes (called on idle and close).
func (w *Writer) flushHeld() {
	if len(w.pending) == 0 {
		return
	}
	total := append(append([]byte{}, w.carry...), w.pending...)
	if len(total) > RawFlushLimit {
		label := []byte("[REDACTED]")
		if p := w.properPrefix(total); p != nil {
			label = p.label
		}
		if p := w.matchAt(total, 0); p != nil && !w.counted { // held only in case more of it came
			label = p.label
			w.count()
			w.counted = true
		}
		if len(w.carry) > 0 && len(w.carry) > RawFlushLimit {
			label = nil // the label was already shown for the earlier part
		}
		w.emit(label)
	} else {
		w.emit(w.pending)
	}
	w.carry = total
	w.pending = nil
}

func (w *Writer) idleFlush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	w.flushHeld()
}

// Flush releases held bytes now (as an idle timeout would).
func (w *Writer) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.flushHeld()
	return w.err
}

// Close flushes and stops the idle timer. It does not close the underlying writer.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.timer != nil {
		w.timer.Stop()
	}
	w.flushHeld()
	w.closed = true
	return w.err
}

// String masks a complete string (non-streaming convenience).
func String(s string, secrets []Secret) string {
	var b bytes.Buffer
	w := NewWriter(&b, secrets, time.Hour)
	w.Write([]byte(s))
	w.Close()
	return b.String()
}
