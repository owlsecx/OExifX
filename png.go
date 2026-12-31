package main

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"unicode/utf8"
)

func inflate(d []byte, limit int64) ([]byte, error) {
	r, err := zlib.NewReader(bytes.NewReader(d))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(io.LimitReader(r, limit))
}

type pngChunk struct {
	typ        string
	data       []byte
	start, end int
	crcOK      bool
}

func pngChunks(b []byte) ([]pngChunk, error) {
	var out []pngChunk
	for i := 8; i+12 <= len(b); {
		n := int(binary.BigEndian.Uint32(b[i:]))
		if n < 0 || i+12+n > len(b) {
			return out, fmt.Errorf("chunk at %d overruns the file", i)
		}
		typ := string(b[i+4 : i+8])
		c := pngChunk{typ, b[i+8 : i+8+n], i, i + 12 + n, crc32.ChecksumIEEE(b[i+4:i+8+n]) == binary.BigEndian.Uint32(b[i+8+n:])}
		out = append(out, c)
		i += 12 + n
		if typ == "IEND" {
			return out, nil
		}
	}
	return out, errors.New("no IEND chunk — truncated PNG")
}

func parsePNG(b []byte, m *Meta) {
	cs, err := pngChunks(b)
	if err != nil {
		m.warn("%v", err)
	}
	idat := 0
	for _, c := range cs {
		if !c.crcOK {
			m.warn("chunk %s has a bad CRC", c.typ)
		}
		switch c.typ {
		case "IHDR":
			if len(c.data) >= 8 {
				m.Width, m.Height = int(binary.BigEndian.Uint32(c.data)), int(binary.BigEndian.Uint32(c.data[4:]))
			}
		case "IDAT":
			idat += len(c.data)
			continue
		case "tEXt":
			k, v, _ := bytes.Cut(c.data, []byte{0})
			m.pngText(string(k), latin1(v))
		case "zTXt":
			k, rest, _ := bytes.Cut(c.data, []byte{0})
			if len(rest) > 1 {
				if v, err := inflate(rest[1:], 4<<20); err == nil {
					m.pngText(string(k), latin1(v))
				} else {
					m.warn("zTXt %s: %v", k, err)
				}
			}
		case "iTXt":
			k, rest, _ := bytes.Cut(c.data, []byte{0})
			if len(rest) >= 2 {
				comp := rest[0] == 1
				rest = rest[2:]
				_, rest, _ = bytes.Cut(rest, []byte{0}) // language
				_, rest, _ = bytes.Cut(rest, []byte{0}) // translated keyword
				v := rest
				if comp {
					if x, err := inflate(rest, 4<<20); err == nil {
						v = x
					}
				}
				m.pngText(string(k), string(v))
			}
		case "eXIf":
			if err := parseTIFF(c.data, m); err != nil {
				m.warn("eXIf: %v", err)
			}
		case "tIME":
			if len(c.data) == 7 {
				m.add("PNG", "tIME", "LastModified", fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d UTC",
					binary.BigEndian.Uint16(c.data), c.data[2], c.data[3], c.data[4], c.data[5], c.data[6]))
			}
		case "iCCP":
			k, _, _ := bytes.Cut(c.data, []byte{0})
			m.add("PNG", "iCCP", "ICCProfile", latin1(k))
		}
		m.Blocks = append(m.Blocks, fmt.Sprintf("%s %s", c.typ, humanBytes(len(c.data))))
	}
	if idat > 0 {
		m.Blocks = append(m.Blocks, fmt.Sprintf("IDAT ×n %s", humanBytes(idat)))
	}
	m.Scrubbable = err == nil
}

func latin1(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

// pngText handles plain keywords, XMP and ImageMagick "Raw profile" hex blobs.
func (m *Meta) pngText(k, v string) {
	switch {
	case k == "XML:com.adobe.xmp":
		m.addXMP([]byte(v))
	case strings.HasPrefix(k, "Raw profile type "):
		// "\nexif\n    1234\n45786966..." — hex of an APP1 payload
		f := strings.Fields(v)
		if len(f) >= 3 {
			raw, err := hex.DecodeString(strings.Join(f[2:], ""))
			if err == nil {
				switch {
				case strings.HasSuffix(k, "exif") || strings.HasSuffix(k, "APP1"):
					if bytes.HasPrefix(raw, []byte("Exif\x00\x00")) {
						raw = raw[6:]
					}
					parseTIFF(raw, m)
				case strings.HasSuffix(k, "iptc"):
					parseIPTC(raw, m)
				case strings.HasSuffix(k, "xmp"):
					m.addXMP(raw)
				}
				return
			}
		}
		m.add("PNG", "text", k, v)
	default:
		m.add("PNG", "text", k, v)
	}
}
