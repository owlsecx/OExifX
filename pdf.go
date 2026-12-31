package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ---- PDF ----

var (
	rePDFKey    = regexp.MustCompile(`/(Title|Author|Subject|Keywords|Creator|Producer|CreationDate|ModDate|Company|SourceModified)\s*(\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]*>)`)
	rePDFStream = regexp.MustCompile(`(?s)<<(.{0,600}?)>>\s*stream\r?\n`)
)

func pdfString(s string) string {
	switch {
	case strings.HasPrefix(s, "<"):
		h := strings.Map(func(r rune) rune {
			if strings.ContainsRune("0123456789abcdefABCDEF", r) {
				return r
			}
			return -1
		}, s)
		if len(h)%2 == 1 {
			h += "0"
		}
		b, _ := hex.DecodeString(h)
		if bytes.HasPrefix(b, []byte{0xFE, 0xFF}) {
			return utf16be(b[2:])
		}
		return latin1(b)
	case strings.HasPrefix(s, "("):
		s = s[1 : len(s)-1]
		var out []byte
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c != '\\' || i+1 >= len(s) {
				out = append(out, c)
				continue
			}
			i++
			switch s[i] {
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case '(', ')', '\\':
				out = append(out, s[i])
			case '\n':
			default:
				if s[i] >= '0' && s[i] <= '7' {
					j := i
					for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
						j++
					}
					v, _ := strconv.ParseUint(s[i:j], 8, 8)
					out = append(out, byte(v))
					i = j - 1
				} else {
					out = append(out, s[i])
				}
			}
		}
		if bytes.HasPrefix(out, []byte{0xFE, 0xFF}) {
			return utf16be(out[2:])
		}
		return latin1(out)
	}
	return s
}

// pdfDate turns D:20240101120000+02'00' into 2024-01-01 12:00:00 +02:00.
func pdfDate(s string) string {
	s = strings.TrimPrefix(s, "D:")
	if len(s) < 14 {
		return s
	}
	out := fmt.Sprintf("%s-%s-%s %s:%s:%s", s[0:4], s[4:6], s[6:8], s[8:10], s[10:12], s[12:14])
	if tz := strings.ReplaceAll(s[14:], "'", ""); len(tz) >= 5 {
		out += " " + tz[:3] + ":" + tz[3:5]
	} else if tz == "Z" {
		out += " UTC"
	}
	return out
}

func parsePDF(b []byte, m *Meta) {
	texts := [][]byte{b}
	streams, inflated := 0, 0
	for _, loc := range rePDFStream.FindAllSubmatchIndex(b, -1) {
		streams++
		dict := string(b[loc[2]:loc[3]])
		if !strings.Contains(dict, "/FlateDecode") || !(strings.Contains(dict, "/ObjStm") || strings.Contains(dict, "/Metadata")) {
			continue
		}
		body := b[loc[1]:]
		if j := bytes.Index(body, []byte("endstream")); j > 0 {
			if d, err := inflate(body[:j], 16<<20); err == nil || len(d) > 0 {
				texts = append(texts, d)
				inflated++
			}
		}
		if inflated > 400 {
			break
		}
	}
	seen := map[string]bool{}
	for _, t := range texts {
		for _, mm := range rePDFKey.FindAllSubmatch(t, -1) {
			k := string(mm[1])
			if seen[k] {
				continue
			}
			v := pdfString(string(mm[2]))
			if strings.HasSuffix(k, "Date") || k == "SourceModified" {
				v = pdfDate(v)
			}
			if strings.TrimSpace(v) != "" {
				seen[k] = true
				m.add("PDF", "Info", k, v)
			}
		}
		for off := 0; ; {
			i := bytes.Index(t[off:], []byte("<x:xmpmeta"))
			if i < 0 {
				break
			}
			i += off
			j := bytes.Index(t[i:], []byte("</x:xmpmeta>"))
			if j < 0 {
				break
			}
			m.addXMP(t[i : i+j+12])
			off = i + j
		}
	}
	m.Blocks = append(m.Blocks, fmt.Sprintf("%d stream(s), %d metadata/object stream(s) inflated", streams, inflated))
	c := bytes.Count(b, []byte("%%EOF"))
	if bytes.Contains(b[:min(len(b), 2048)], []byte("/Linearized")) {
		c-- // a file prepared for the web has one more end mark, not one more version
	}
	if c > 1 {
		m.add("PDF", "", "IncrementalUpdates", fmt.Sprintf("%d revisions (earlier versions remain inside the file)", c))
	}
}
