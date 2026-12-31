package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

type riffChunk struct {
	id         string
	data       []byte
	start, end int
}

func webpChunks(b []byte) ([]riffChunk, error) {
	var out []riffChunk
	end := min(len(b), 8+int(binary.LittleEndian.Uint32(b[4:])))
	for i := 12; i+8 <= end; {
		n := int(binary.LittleEndian.Uint32(b[i+4:]))
		if n < 0 || i+8+n > end {
			return out, fmt.Errorf("chunk at %d overruns the file", i)
		}
		e := i + 8 + n + n%2
		out = append(out, riffChunk{string(b[i : i+4]), b[i+8 : i+8+n], i, min(e, end)})
		i = e
	}
	return out, nil
}

func parseWebP(b []byte, m *Meta) {
	cs, err := webpChunks(b)
	if err != nil {
		m.warn("%v", err)
	}
	for _, c := range cs {
		switch c.id {
		case "VP8X":
			if len(c.data) >= 10 {
				m.Width = 1 + (int(c.data[4]) | int(c.data[5])<<8 | int(c.data[6])<<16)
				m.Height = 1 + (int(c.data[7]) | int(c.data[8])<<8 | int(c.data[9])<<16)
			}
		case "EXIF":
			d := c.data
			if bytes.HasPrefix(d, []byte("Exif\x00\x00")) {
				d = d[6:]
			}
			if err := parseTIFF(d, m); err != nil {
				m.warn("EXIF: %v", err)
			}
		case "XMP ":
			m.addXMP(c.data)
		}
		m.Blocks = append(m.Blocks, fmt.Sprintf("%s %s", strings.TrimSpace(c.id), humanBytes(len(c.data))))
	}
	m.Scrubbable = err == nil
}
