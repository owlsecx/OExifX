package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
)

// ====================================================================
//  TIFF / EXIF
// ====================================================================

var tiffNames = map[string]map[uint16]string{
	"IFD0": {0x010E: "ImageDescription", 0x010F: "Make", 0x0110: "Model", 0x0112: "Orientation", 0x011A: "XResolution",
		0x011B: "YResolution", 0x0128: "ResolutionUnit", 0x0131: "Software", 0x0132: "DateTime", 0x013B: "Artist",
		0x013C: "HostComputer", 0x0100: "ImageWidth", 0x0101: "ImageLength", 0x0213: "YCbCrPositioning",
		0x8298: "Copyright", 0x8769: "ExifIFD", 0x8825: "GPSIFD", 0x9C9B: "XPTitle", 0x9C9C: "XPComment",
		0x9C9D: "XPAuthor", 0x9C9E: "XPKeywords", 0x9C9F: "XPSubject", 0xC62F: "CameraSerialNumber",
		0xC614: "UniqueCameraModel", 0x02BC: "ApplicationNotes", 0x83BB: "IPTC-NAA", 0x8773: "ICCProfile",
		0x4746: "Rating", 0xA480: "GDALMetadata"},
	"Exif": {0x829A: "ExposureTime", 0x829D: "FNumber", 0x8822: "ExposureProgram", 0x8827: "ISO", 0x9000: "ExifVersion",
		0x9003: "DateTimeOriginal", 0x9004: "DateTimeDigitized", 0x9010: "OffsetTime", 0x9011: "OffsetTimeOriginal",
		0x9012: "OffsetTimeDigitized", 0x9101: "ComponentsConfiguration", 0x9201: "ShutterSpeedValue",
		0x9202: "ApertureValue", 0x9204: "ExposureBiasValue", 0x9205: "MaxApertureValue", 0x9207: "MeteringMode",
		0x9209: "Flash", 0x920A: "FocalLength", 0x927C: "MakerNote", 0x9286: "UserComment", 0x9290: "SubSecTime",
		0x9291: "SubSecTimeOriginal", 0x9292: "SubSecTimeDigitized", 0xA000: "FlashpixVersion", 0xA001: "ColorSpace",
		0xA002: "PixelXDimension", 0xA003: "PixelYDimension", 0xA005: "InteropIFD", 0xA217: "SensingMethod",
		0xA401: "CustomRendered", 0xA402: "ExposureMode", 0xA403: "WhiteBalance", 0xA404: "DigitalZoomRatio",
		0xA405: "FocalLengthIn35mmFilm", 0xA406: "SceneCaptureType", 0xA420: "ImageUniqueID", 0xA430: "CameraOwnerName",
		0xA431: "BodySerialNumber", 0xA432: "LensSpecification", 0xA433: "LensMake", 0xA434: "LensModel",
		0xA435: "LensSerialNumber", 0x8830: "SensitivityType", 0x8832: "RecommendedExposureIndex"},
	"GPS": {0x0000: "GPSVersionID", 0x0001: "GPSLatitudeRef", 0x0002: "GPSLatitude", 0x0003: "GPSLongitudeRef",
		0x0004: "GPSLongitude", 0x0005: "GPSAltitudeRef", 0x0006: "GPSAltitude", 0x0007: "GPSTimeStamp",
		0x0008: "GPSSatellites", 0x000C: "GPSSpeedRef", 0x000D: "GPSSpeed", 0x0010: "GPSImgDirectionRef",
		0x0011: "GPSImgDirection", 0x0012: "GPSMapDatum", 0x001B: "GPSProcessingMethod", 0x001D: "GPSDateStamp",
		0x001F: "GPSHPositioningError"},
	"Interop": {0x0001: "InteropIndex", 0x0002: "InteropVersion"},
	"IFD1": {0x0103: "Compression", 0x0201: "ThumbnailOffset", 0x0202: "ThumbnailLength", 0x011A: "XResolution",
		0x011B: "YResolution", 0x0128: "ResolutionUnit"},
}

var typeSize = map[uint16]int{1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4}

type tiffReader struct {
	b       []byte
	bo      binary.ByteOrder
	m       *Meta
	seen    map[uint32]bool
	entries int
}

// parseTIFF walks IFD0 → Exif / GPS / Interop and IFD1 (thumbnail), with
// bounds checks, loop protection and an entry budget for hostile files.
func parseTIFF(b []byte, m *Meta) error {
	if len(b) < 8 {
		return errors.New("TIFF header truncated")
	}
	t := &tiffReader{b: b, m: m, seen: map[uint32]bool{}}
	switch string(b[:2]) {
	case "II":
		t.bo = binary.LittleEndian
	case "MM":
		t.bo = binary.BigEndian
	default:
		return errors.New("not a TIFF header")
	}
	if t.bo.Uint16(b[2:]) != 42 {
		return errors.New("bad TIFF magic")
	}
	next := t.readIFD(t.bo.Uint32(b[4:]), "IFD0")
	if next != 0 {
		t.readIFD(next, "IFD1")
	}
	return nil
}

func (t *tiffReader) readIFD(off uint32, group string) uint32 {
	if off == 0 || t.seen[off] || int(off)+2 > len(t.b) {
		if off != 0 && int(off)+2 > len(t.b) {
			t.m.warn("%s offset %d outside the TIFF block", group, off)
		}
		return 0
	}
	t.seen[off] = true
	n := int(t.bo.Uint16(t.b[off:]))
	if n > 1000 {
		t.m.warn("%s claims %d entries — truncated", group, n)
		n = 1000
	}
	p := int(off) + 2
	for i := 0; i < n; i++ {
		e := p + 12*i
		if e+12 > len(t.b) {
			t.m.warn("%s entry %d truncated", group, i)
			return 0
		}
		if t.entries++; t.entries > 5000 {
			t.m.warn("too many TIFF entries — stopped")
			return 0
		}
		tag, typ, cnt := t.bo.Uint16(t.b[e:]), t.bo.Uint16(t.b[e+2:]), t.bo.Uint32(t.b[e+4:])
		sz, ok := typeSize[typ]
		if !ok || cnt > 1<<24 {
			continue
		}
		total := sz * int(cnt)
		var data []byte
		if total <= 4 {
			data = t.b[e+8 : e+8+total]
		} else {
			vo := int(t.bo.Uint32(t.b[e+8:]))
			if vo < 0 || vo+total > len(t.b) {
				t.m.warn("%s tag 0x%04X points outside the block", group, tag)
				continue
			}
			data = t.b[vo : vo+total]
		}
		t.entry(group, tag, typ, int(cnt), data)
	}
	if e := p + 12*n; e+4 <= len(t.b) {
		return t.bo.Uint32(t.b[e:])
	}
	return 0
}

func (t *tiffReader) nums(typ uint16, cnt int, d []byte) []float64 {
	var out []float64
	for i := 0; i < cnt && i < 64; i++ {
		switch typ {
		case 1, 7:
			out = append(out, float64(d[i]))
		case 6:
			out = append(out, float64(int8(d[i])))
		case 3:
			out = append(out, float64(t.bo.Uint16(d[2*i:])))
		case 8:
			out = append(out, float64(int16(t.bo.Uint16(d[2*i:]))))
		case 4, 13:
			out = append(out, float64(t.bo.Uint32(d[4*i:])))
		case 9:
			out = append(out, float64(int32(t.bo.Uint32(d[4*i:]))))
		case 5, 10:
			n, den := t.bo.Uint32(d[8*i:]), t.bo.Uint32(d[8*i+4:])
			if den == 0 {
				out = append(out, 0)
				continue
			}
			if typ == 10 {
				out = append(out, float64(int32(n))/float64(int32(den)))
			} else {
				out = append(out, float64(n)/float64(den))
			}
		case 11:
			out = append(out, float64(math.Float32frombits(t.bo.Uint32(d[4*i:]))))
		case 12:
			out = append(out, math.Float64frombits(t.bo.Uint64(d[8*i:])))
		}
	}
	return out
}

func fmtNum(v float64) string {
	if v == math.Trunc(v) && math.Abs(v) < 1e15 {
		return strconv.FormatInt(int64(v), 10)
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

func (t *tiffReader) entry(group string, tag, typ uint16, cnt int, d []byte) {
	id := fmt.Sprintf("0x%04X", tag)
	name := tiffNames[group][tag]
	if name == "" {
		name = tiffNames["IFD0"][tag] // IFD1 / odd writers reuse IFD0 tags
	}
	if name == "" {
		name = "Tag" + id
	}
	switch {
	case tag == 0x8769 && group == "IFD0":
		t.readIFD(t.bo.Uint32(d), "Exif")
		return
	case tag == 0x8825 && group == "IFD0":
		t.readIFD(t.bo.Uint32(d), "GPS")
		return
	case tag == 0xA005 && group == "Exif":
		t.readIFD(t.bo.Uint32(d), "Interop")
		return
	case group == "IFD1" && tag == 0x0201:
		t.m.nums["IFD1:thumboff"] = []float64{float64(t.bo.Uint32(d))}
	case group == "IFD1" && tag == 0x0202:
		t.m.nums["IFD1:thumblen"] = []float64{float64(t.bo.Uint32(d))}
	}
	if len(t.m.Tags) > 2000 {
		return
	}
	var v string
	switch {
	case typ == 2:
		v = strings.TrimRight(string(d), "\x00 ")
		if i := strings.IndexByte(v, 0); i >= 0 {
			v = v[:i]
		}
		v = strings.ToValidUTF8(v, "?")
	case tag >= 0x9C9B && tag <= 0x9C9F: // XP* tags: UTF-16LE in BYTE arrays
		v = utf16le(d)
	case tag == 0x927C:
		v = fmt.Sprintf("(%s vendor MakerNote, not decoded)", humanBytes(len(d)))
	case tag == 0x9286:
		v = userComment(d)
	case tag == 0x8773 || tag == 0x83BB || tag == 0x02BC:
		v = fmt.Sprintf("(%s block)", humanBytes(len(d)))
		if tag == 0x02BC {
			t.m.addXMP(d)
		}
		if tag == 0x83BB {
			parseIPTC(d, t.m)
		}
	case typ == 7 && (tag == 0x9000 || tag == 0xA000 || group == "Interop"):
		v = strings.TrimRight(string(d), "\x00")
	case typ == 7:
		if len(d) > 32 {
			v = fmt.Sprintf("(%s binary)", humanBytes(len(d)))
		} else {
			v = hex.EncodeToString(d)
		}
	default:
		ns := t.nums(typ, cnt, d)
		t.m.nums[group+":"+id] = ns
		var parts []string
		for i, x := range ns {
			if i == 16 {
				parts = append(parts, "…")
				break
			}
			parts = append(parts, fmtNum(x))
		}
		v = strings.Join(parts, " ")
	}
	t.m.add(group, id, name, v)
}

func utf16le(d []byte) string {
	var u []uint16
	for i := 0; i+1 < len(d); i += 2 {
		c := uint16(d[i]) | uint16(d[i+1])<<8
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

func utf16be(d []byte) string {
	var u []uint16
	for i := 0; i+1 < len(d); i += 2 {
		u = append(u, uint16(d[i])<<8|uint16(d[i+1]))
	}
	return string(utf16.Decode(u))
}

func userComment(d []byte) string {
	if len(d) < 8 {
		return ""
	}
	code, body := string(bytes.TrimRight(d[:8], "\x00 ")), d[8:]
	switch code {
	case "UNICODE":
		if len(body) >= 2 && body[0] == 0 {
			return strings.TrimSpace(utf16be(body))
		}
		return strings.TrimSpace(utf16le(body))
	}
	return strings.TrimSpace(strings.ToValidUTF8(strings.Trim(string(body), "\x00 "), "?"))
}

// finishGPS converts the GPS IFD's degree/minute/second rationals.
func (m *Meta) finishGPS() {
	lat, lon := m.nums["GPS:0x0002"], m.nums["GPS:0x0004"]
	if len(lat) < 3 || len(lon) < 3 {
		return
	}
	dms := func(v []float64) float64 { return v[0] + v[1]/60 + v[2]/3600 }
	g := GPSFix{Lat: dms(lat), Lon: dms(lon)}
	for _, t := range m.Tags {
		switch {
		case t.Group == "GPS" && t.Name == "GPSLatitudeRef" && strings.HasPrefix(strings.ToUpper(t.Value), "S"):
			g.Lat = -g.Lat
		case t.Group == "GPS" && t.Name == "GPSLongitudeRef" && strings.HasPrefix(strings.ToUpper(t.Value), "W"):
			g.Lon = -g.Lon
		case t.Group == "GPS" && t.Name == "GPSDateStamp":
			g.Time = t.Value
		}
	}
	if g.Lat == 0 && g.Lon == 0 || math.Abs(g.Lat) > 90 || math.Abs(g.Lon) > 180 {
		return
	}
	if a := m.nums["GPS:0x0006"]; len(a) == 1 {
		alt := a[0]
		if r := m.nums["GPS:0x0005"]; len(r) == 1 && r[0] == 1 {
			alt = -alt
		}
		g.Alt = &alt
	}
	if ts := m.nums["GPS:0x0007"]; len(ts) == 3 {
		g.Time = strings.TrimSpace(g.Time + fmt.Sprintf(" %02.0f:%02.0f:%02.0f UTC", ts[0], ts[1], math.Floor(ts[2])))
	}
	m.GPS = &g
}
