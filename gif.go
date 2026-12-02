package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

type gifBlock struct {
	start, end int
	kind       string // header | comment | xmp | app | gce | image | trailer
}

// gifBlocks walks a GIF into blocks (sub-block chains included).
func gifBlocks(b []byte) ([]gifBlock, error) {
	if len(b) < 13 {
		return nil, errors.New("GIF header truncated")
	}
	i := 13
	if b[10]&0x80 != 0 {
		i += 3 << (int(b[10]&7) + 1)
	}
	out := []gifBlock{{0, i, "header"}}
	skipSub := func(p int) (int, error) {
		for p < len(b) {
			n := int(b[p])
			p++
			if n == 0 {
				return p, nil
			}
			p += n
		}
		return p, errors.New("sub-block chain truncated")
	}
	for i < len(b) {
		s := i
		switch b[i] {
		case 0x3B:
			out = append(out, gifBlock{s, i + 1, "trailer"})
			return out, nil
		case 0x21:
			if i+2 > len(b) {
				return out, errors.New("extension truncated")
			}
			label := b[i+1]
			kind := "ext"
			switch label {
			case 0xFE:
				kind = "comment"
			case 0xF9:
				kind = "gce"
			case 0xFF:
				kind = "app"
				if i+14 <= len(b) && string(b[i+3:i+14]) == "XMP DataXMP" {
					kind = "xmp"
				}
			}
			p, err := skipSub(i + 2)
			if err != nil {
				return out, err
			}
			out = append(out, gifBlock{s, p, kind})
			i = p
		case 0x2C:
			if i+10 > len(b) {
				return out, errors.New("image descriptor truncated")
			}
			p := i + 10
			if b[i+9]&0x80 != 0 {
				p += 3 << (int(b[i+9]&7) + 1)
			}
			p++ // LZW minimum code size
			p, err := skipSub(p)
			if err != nil {
				return out, err
			}
			out = append(out, gifBlock{s, p, "image"})
			i = p
		default:
			return out, fmt.Errorf("unexpected byte 0x%02X at %d", b[i], i)
		}
	}
	return out, errors.New("no GIF trailer")
}

func gifSubData(b []byte) []byte {
	var out []byte
	for p := 0; p < len(b); {
		n := int(b[p])
		p++
		if n == 0 || p+n > len(b) {
			break
		}
		out = append(out, b[p:p+n]...)
		p += n
	}
	return out
}

func parseGIF(b []byte, m *Meta) {
	bs, err := gifBlocks(b)
	if err != nil {
		m.warn("%v", err)
	}
	m.Width, m.Height = int(binary.LittleEndian.Uint16(b[6:])), int(binary.LittleEndian.Uint16(b[8:]))
	frames := 0
	for _, x := range bs {
		switch x.kind {
		case "comment":
			m.add("GIF", "comment", "Comment", latin1(gifSubData(b[x.start+2:x.end])))
		case "xmp":
			seg := b[x.start:x.end]
			if i := bytes.Index(seg, []byte("<?xpacket begin")); i >= 0 {
				if j := bytes.Index(seg[i:], []byte("<?xpacket end")); j > 0 {
					m.addXMP(seg[i : i+j])
				}
			}
		case "image":
			frames++
			continue
		}
		if x.kind != "gce" {
			m.Blocks = append(m.Blocks, fmt.Sprintf("%s %s", x.kind, humanBytes(x.end-x.start)))
		}
	}
	m.Blocks = append(m.Blocks, fmt.Sprintf("%d image frame(s)", frames))
	m.Scrubbable = err == nil
}
