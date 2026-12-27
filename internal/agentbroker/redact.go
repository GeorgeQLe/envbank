package agentbroker

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
)

// Redactor replaces every injected value, and the forms a program is most
// likely to print it in, before output is returned to an agent. Matching is
// span-based over the ORIGINAL output, so overlapping secrets cannot leave
// fragments. It cannot catch values a program transforms in other ways
// (reversed, encrypted, hashed, Unicode-renormalized, sent over the network);
// the approval prompt documents that residual risk.
type Redactor struct {
	needles []needle
}

type needle struct {
	text  []byte
	label string
	// lead and trail count the neighbouring characters that also carry bits of
	// the value (see embeddedBase64); they are removed with every match.
	lead, trail int
}

// minNeedle avoids replacing short fragments that collide with ordinary output.
const minNeedle = 8

// NewRedactor builds needles for each named value.
func NewRedactor(values map[string]string) *Redactor {
	seen := map[string]int{}
	r := &Redactor{}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		label := "[REDACTED:" + name + "]"
		add := func(n needle) {
			if len(n.text) < minNeedle {
				return
			}
			// Different alignments can share the same fixed text.
			// Preserve the widest coverage on each side and the first label.
			if i, ok := seen[string(n.text)]; ok {
				prev := &r.needles[i]
				prev.lead = max(prev.lead, n.lead)
				prev.trail = max(prev.trail, n.trail)
				return
			}
			seen[string(n.text)] = len(r.needles)
			n.label = label
			r.needles = append(r.needles, n)
		}
		for _, form := range forms(values[name]) {
			for _, encoded := range encodings(form) {
				add(needle{text: []byte(encoded)})
			}
			for _, n := range embeddedBase64(form) {
				add(n)
			}
		}
	}
	sort.SliceStable(r.needles, func(i, j int) bool { return len(r.needles[i].text) > len(r.needles[j].text) })
	return r
}

func encodings(value string) []string {
	raw := []byte(value)
	quoted, _ := json.Marshal(value)
	return []string{
		value,
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		hex.EncodeToString(raw),
		strings.ToUpper(hex.EncodeToString(raw)),
		url.QueryEscape(value),
		url.PathEscape(value),
		strings.Trim(string(quoted), `"`),
	}
}

// embeddedBase64 returns what base64 of a longer text contains when value is
// part of that text, as in "user:value" for HTTP Basic authentication. Three
// bytes become four characters, so the characters depend on the value's offset
// modulo 3. A needle holds only the characters fixed by the value itself; the
// ones shared with a neighbouring byte are counted in lead and trail.
func embeddedBase64(value string) []needle {
	var out []needle
	for offset := 0; offset < 3; offset++ {
		padded := append(make([]byte, offset), value...)
		start := (offset*8 + 5) / 6 // first character without bits of the prefix
		end := len(padded) * 8 / 6  // end of the characters without bits of a suffix
		if start >= end {
			continue
		}
		n := needle{}
		if offset != 0 {
			n.lead = 1
		}
		if len(padded)%3 != 0 {
			n.trail = 1
		}
		for _, encoding := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			n.text = []byte(encoding.EncodeToString(padded)[start:end])
			out = append(out, n)
		}
	}
	return out
}

// forms returns the value and the plain-text shapes it is commonly printed in.
func forms(value string) []string {
	forms := []string{value}
	if trimmed := strings.TrimSpace(value); trimmed != value {
		forms = append(forms, trimmed)
	}
	// Multi-line values: either line ending, and each line on its own (programs
	// often print a PEM or JSON blob line by line).
	if strings.ContainsAny(value, "\r\n") {
		lf := strings.ReplaceAll(value, "\r\n", "\n")
		forms = append(forms, lf, strings.ReplaceAll(lf, "\n", "\r\n"))
		for _, line := range strings.Split(lf, "\n") {
			forms = append(forms, strings.TrimRight(line, "\r"), strings.TrimSpace(line))
		}
	}
	return forms
}

// Redact returns the redacted output and the number of replaced spans. When
// `cut` is true the buffer was truncated at capture, so a trailing fragment
// (of any length) that begins a needle is also removed.
func (r *Redactor) Redact(out []byte, cut bool) ([]byte, int) {
	type span struct {
		start, end int
		label      string
	}
	var spans []span
	for _, n := range r.needles {
		for from := 0; from < len(out); {
			i := bytes.Index(out[from:], n.text)
			if i < 0 {
				break
			}
			start := from + i
			spans = append(spans, span{max(0, start-n.lead), min(len(out), start+len(n.text)+n.trail), n.label})
			from += i + 1 // overlapping occurrences too
		}
	}
	if cut {
		for _, n := range r.needles {
			for k := min(len(n.text)-1, len(out)); k >= 1; k-- {
				if bytes.Equal(out[len(out)-k:], n.text[:k]) {
					spans = append(spans, span{max(0, len(out)-k-n.lead), len(out), n.label})
					break
				}
			}
		}
	}
	if len(spans) == 0 {
		return out, 0
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	var b bytes.Buffer
	pos, count := 0, 0
	for i := 0; i < len(spans); {
		start, end, label := spans[i].start, spans[i].end, spans[i].label
		j := i + 1
		for ; j < len(spans) && spans[j].start < end; j++ { // merge overlaps
			end = max(end, spans[j].end)
		}
		b.Write(out[pos:start])
		b.WriteString(label)
		pos, count, i = end, count+1, j
	}
	b.Write(out[pos:])
	return b.Bytes(), count
}
