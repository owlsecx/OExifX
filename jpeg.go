package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// ====================================================================
//  FORMAT PARSERS
// ====================================================================

func detectFormat(b []byte, name string) string {
	switch {
	case len(b) >= 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF:
		return "JPEG"
	case len(b) >= 8 && string(b[:8]) == "\x89PNG\r\n\x1a\n":
		return "PNG"
	case len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP":
		return "WebP"
	case len(b) >= 6 && (string(b[:6]) == "GIF87a" || string(b[:6]) == "GIF89a"):
		return "GIF"
	case len(b) >= 4 && (string(b[:4]) == "II*\x00" || string(b[:4]) == "MM\x00*"):
		return "TIFF"
	case len(b) >= 5 && string(b[:5]) == "%PDF-":
		return "PDF"
	case len(b) >= 12 && string(b[4:8]) == "ftyp":
		switch brand := string(b[8:12]); {
		case strings.Contains(brand, "hei") || brand == "mif1" || brand == "msf1" || brand == "avif" || brand == "hevc":
			return "HEIC"
		case brand == "qt  ":
			return "MOV"
		}
		return "MP4"
	case len(b) >= 8 && (string(b[4:8]) == "moov" || string(b[4:8]) == "wide" || string(b[4:8]) == "mdat" && strings.EqualFold(filepath.Ext(name), ".mov")):
		return "MOV"
	case len(b) >= 4 && string(b[:4]) == "PK\x03\x04":
		switch strings.ToLower(filepath.Ext(name)) {
		case ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm":
			return "OOXML"
		case ".odt", ".ods", ".odp", ".odg":
			return "ODF"
		}
		if bytes.Contains(b[:min(len(b), 4096)], []byte("[Content_Types].xml")) {
			return "OOXML"
		}
		if bytes.Contains(b[:min(len(b), 200)], []byte("mimetypeapplication/vnd.oasis")) {
			return "ODF"
		}
		return "ZIP"
	}
	return ""
}

var jpegMarkerName = map[byte]string{0xC0: "SOF0", 0xC1: "SOF1", 0xC2: "SOF2", 0xC4: "DHT", 0xDB: "DQT", 0xDD: "DRI",
	0xDA: "SOS", 0xFE: "COM", 0xE0: "APP0", 0xE1: "APP1", 0xE2: "APP2", 0xED: "APP13", 0xEE: "APP14"}

type jpegSeg struct {
	marker byte
	start  int // offset of the 0xFF
	end    int // offset after the segment (for SOS: end of the picture)
	data   []byte
}

// jpegSegments splits a JPEG up to and including SOS (the rest is image data).
func jpegSegments(b []byte) ([]jpegSeg, error) {
	var out []jpegSeg
	i := 2
	for i+4 <= len(b) {
		if b[i] != 0xFF {
			return out, fmt.Errorf("marker expected at offset %d", i)
		}
		mk := b[i+1]
		if mk == 0xFF { // fill byte
			i++
			continue
		}
		if mk == 0xD9 {
			out = append(out, jpegSeg{mk, i, i + 2, nil})
			return out, nil
		}
		if mk >= 0xD0 && mk <= 0xD7 || mk == 0x01 {
			i += 2
			continue
		}
		n := int(binary.BigEndian.Uint16(b[i+2:]))
		if n < 2 || i+2+n > len(b) {
			return out, fmt.Errorf("segment 0x%02X at %d overruns the file", mk, i)
		}
		s := jpegSeg{mk, i, i + 2 + n, b[i+4 : i+2+n]}
		if mk == 0xDA {
			s.end = jpegEnd(b, s.end)
			out = append(out, s)
			return out, nil
		}
		out = append(out, s)
		i += 2 + n
	}
	return out, errors.New("no SOS marker — truncated JPEG")
}

// jpegEnd finds the end marker of the picture whose first scan starts at i.
func jpegEnd(b []byte, i int) int {
	for i+1 < len(b) {
		k := bytes.IndexByte(b[i:], 0xFF)
		if k < 0 || i+k+1 >= len(b) {
			break
		}
		i += k
		switch mk := b[i+1]; {
		case mk == 0xD9:
			return i + 2
		case mk == 0xFF:
			i++
		case mk == 0 || mk >= 0xD0 && mk <= 0xD7:
			i += 2
		default: // tables and scans of a progressive picture
			if i+4 > len(b) {
				return len(b)
			}
			n := int(binary.BigEndian.Uint16(b[i+2:]))
			if n < 2 || i+2+n > len(b) {
				return len(b)
			}
			i += 2 + n
		}
	}
	return len(b)
}

// trailing reads what stands behind the picture: phones put a second picture
// or a short film there, with its own position and serial numbers.
func (m *Meta) trailing(rest []byte) {
	if len(bytes.Trim(rest, "\x00")) == 0 {
		return
	}
	m.add("JPEG", "", "DataBehindImage", humanBytes(len(rest)))
	at := bytes.Index(rest, []byte{0xFF, 0xD8, 0xFF})
	if f := bytes.Index(rest, []byte("ftyp")); f >= 4 && (at < 0 || f-4 < at) {
		at = f - 4
	}
	if at < 0 {
		return
	}
	sub := readMeta("", rest[at:])
	for _, t := range sub.Tags {
		t.Group = "Behind:" + t.Group
		m.Tags = append(m.Tags, t)
	}
	if m.GPS == nil {
		m.GPS = sub.GPS
	}
}

func parseJPEG(b []byte, m *Meta) {
	segs, err := jpegSegments(b)
	if err != nil {
		m.warn("%v", err)
	}
	var extXMP bool
	for _, s := range segs {
		name := jpegMarkerName[s.marker]
		if name == "" {
			name = fmt.Sprintf("0x%02X", s.marker)
			if s.marker >= 0xE0 && s.marker <= 0xEF {
				name = fmt.Sprintf("APP%d", s.marker-0xE0)
			}
		}
		d := s.data
		label := name
		switch {
		case s.marker == 0xE1 && bytes.HasPrefix(d, []byte("Exif\x00")):
			label += " Exif"
			if len(d) > 6 {
				if err := parseTIFF(d[6:], m); err != nil {
					m.warn("Exif: %v", err)
				}
				if off, ok := m.nums["IFD1:thumboff"]; ok {
					if l, ok := m.nums["IFD1:thumblen"]; ok {
						o, n := int(off[0])+6, int(l[0])
						if o > 6 && n > 0 && o+n <= len(d) {
							m.thumb = d[o : o+n]
						}
					}
				}
			}
		case s.marker == 0xE1 && bytes.HasPrefix(d, []byte("http://ns.adobe.com/xap/1.0/\x00")):
			label += " XMP"
			m.addXMP(d[29:])
		case s.marker == 0xE1 && bytes.HasPrefix(d, []byte("http://ns.adobe.com/xmp/extension/\x00")):
			label += " XMP-extended"
			extXMP = true
		case s.marker == 0xED && bytes.HasPrefix(d, []byte("Photoshop 3.0\x00")):
			label += " Photoshop/IPTC"
			parsePhotoshopIRB(d[14:], m)
		case s.marker == 0xE2 && bytes.HasPrefix(d, []byte("ICC_PROFILE\x00")):
			label += " ICC"
			if len(d) > 14+48 {
				m.add("JPEG", "", "ICCProfile", iccDesc(d[14:]))
			}
		case s.marker == 0xE0 && bytes.HasPrefix(d, []byte("JFIF\x00")):
			label += " JFIF"
		case s.marker == 0xEE && bytes.HasPrefix(d, []byte("Adobe")):
			label += " Adobe"
		case s.marker == 0xFE:
			m.add("JPEG", "COM", "Comment", strings.ToValidUTF8(string(d), "?"))
		case s.marker >= 0xC0 && s.marker <= 0xCF && s.marker != 0xC4 && s.marker != 0xC8 && s.marker != 0xCC && len(d) >= 5:
			m.Height, m.Width = int(binary.BigEndian.Uint16(d[1:])), int(binary.BigEndian.Uint16(d[3:]))
		}
		if s.marker == 0xDA {
			m.Blocks = append(m.Blocks, fmt.Sprintf("SOS + image data %s", humanBytes(s.end-s.start)))
			continue
		}
		m.Blocks = append(m.Blocks, fmt.Sprintf("%s %s", label, humanBytes(len(d))))
	}
	if n := len(segs); err == nil && n > 0 && segs[n-1].end < len(b) {
		m.trailing(b[segs[n-1].end:])
	}
	if extXMP {
		m.add("XMP", "", "ExtendedXMP", "present (multi-segment)")
	}
	m.Scrubbable = err == nil
}

// iccDesc pulls the profile description ("sRGB IEC61966-2.1") if readable.
func iccDesc(p []byte) string {
	if len(p) < 132 {
		return fmt.Sprintf("%s profile", humanBytes(len(p)))
	}
	n := int(binary.BigEndian.Uint32(p[128:]))
	for i := 0; i < n && 132+12*i+12 <= len(p); i++ {
		e := 132 + 12*i
		if string(p[e:e+4]) == "desc" {
			o, l := int(binary.BigEndian.Uint32(p[e+4:])), int(binary.BigEndian.Uint32(p[e+8:]))
			if o+l <= len(p) && l > 12 {
				d := p[o : o+l]
				switch string(d[:4]) {
				case "desc":
					if sl := int(binary.BigEndian.Uint32(d[8:])); 12+sl <= len(d) {
						return strings.Trim(string(d[12:12+sl]), "\x00")
					}
				case "mluc":
					if len(d) >= 28 {
						so, sl := int(binary.BigEndian.Uint32(d[20:])), int(binary.BigEndian.Uint32(d[24:]))
						if so+sl <= len(d) {
							return utf16be(d[so : so+sl])
						}
					}
				}
			}
		}
	}
	return fmt.Sprintf("%s profile", humanBytes(len(p)))
}
