package main

import (
	"bytes"
	"fmt"
	"image"
	"math"
	"strings"
)

// ====================================================================
//  METADATA MODEL
// ====================================================================

// Tag is one metadata value with the container it came from.
type Tag struct {
	Group string `json:"group"` // IFD0 Exif GPS Interop IFD1 XMP IPTC JPEG PNG WebP GIF PDF Office
	ID    string `json:"id,omitempty"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

type GPSFix struct {
	Lat  float64  `json:"lat"`
	Lon  float64  `json:"lon"`
	Alt  *float64 `json:"alt,omitempty"`
	Time string   `json:"time,omitempty"`
}

func (g GPSFix) String() string {
	ns, ew := "N", "E"
	if g.Lat < 0 {
		ns = "S"
	}
	if g.Lon < 0 {
		ew = "W"
	}
	s := fmt.Sprintf("%.6f°%s, %.6f°%s", math.Abs(g.Lat), ns, math.Abs(g.Lon), ew)
	if g.Alt != nil {
		s += fmt.Sprintf(", %.0f m", *g.Alt)
	}
	return s
}

func (g GPSFix) MapURL() string {
	return fmt.Sprintf("https://www.openstreetmap.org/?mlat=%.6f&mlon=%.6f#map=17/%.6f/%.6f", g.Lat, g.Lon, g.Lat, g.Lon)
}

type Meta struct {
	Path       string    `json:"path"`
	Format     string    `json:"format"`
	Size       int64     `json:"size"`
	Width      int       `json:"width,omitempty"`
	Height     int       `json:"height,omitempty"`
	Tags       []Tag     `json:"tags"`
	GPS        *GPSFix   `json:"gps,omitempty"`
	Blocks     []string  `json:"blocks"` // container structure: "APP1 Exif 4.1 KB"
	Warnings   []string  `json:"warnings,omitempty"`
	Findings   []Finding `json:"findings"`
	Grade      string    `json:"grade"`
	Score      int       `json:"score"`
	Unknown    bool      `json:"not_recognised,omitempty"`
	all        []Finding // before a severity filter: the grade, exit code and policy use these
	Scrubbable bool      `json:"scrubbable"`
	thumb      []byte
	nums       map[string][]float64 // numeric TIFF values by "Group:ID"
}

func (m *Meta) add(group, id, name, value string) {
	value = strings.TrimSpace(strings.Trim(value, "\x00"))
	if value == "" {
		return
	}
	m.Tags = append(m.Tags, Tag{group, id, name, value})
}

func (m *Meta) warn(f string, a ...any) { m.Warnings = append(m.Warnings, fmt.Sprintf(f, a...)) }

func (m *Meta) get(name string) string {
	for _, t := range m.Tags {
		if strings.EqualFold(t.Name, name) {
			return t.Value
		}
	}
	return ""
}

func humanBytes(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// ====================================================================
//  ANALYSIS
// ====================================================================

func readMeta(path string, b []byte) *Meta {
	m := &Meta{Path: path, Format: detectFormat(b, path), Size: int64(len(b)), Tags: []Tag{}, Findings: []Finding{},
		Blocks: []string{}, nums: map[string][]float64{}}
	func() {
		defer func() {
			if r := recover(); r != nil {
				m.warn("parser stopped on malformed data: %v", r)
			}
		}()
		switch m.Format {
		case "JPEG":
			parseJPEG(b, m)
		case "PNG":
			parsePNG(b, m)
		case "WebP":
			parseWebP(b, m)
		case "GIF":
			parseGIF(b, m)
		case "TIFF":
			if err := parseTIFF(b, m); err != nil {
				m.warn("%v", err)
			}
			m.thumb = nil
		case "PDF":
			parsePDF(b, m)
		case "OOXML", "ODF":
			parseOffice(b, m)
		case "HEIC", "MP4", "MOV":
			parseBMFF(b, m)
		case "ZIP":
			m.warn("plain ZIP archive — not a document format OExifX reads")
		default:
			m.warn("unrecognised format")
		}
		if fix := m.GPS; fix == nil {
			m.finishGPS()
		} else if m.finishGPS(); m.GPS == nil {
			m.GPS = fix
		}
	}()
	if m.Width == 0 {
		if cfg, _, err := image.DecodeConfig(bytes.NewReader(b)); err == nil {
			m.Width, m.Height = cfg.Width, cfg.Height
		}
	}
	m.Findings = analyze(m)
	m.all = m.Findings
	m.Score, m.Grade = exposure(m.all)
	if m.Format == "" || m.Format == "ZIP" || len(m.Warnings) > 0 && len(m.Tags) == 0 && m.Width == 0 {
		m.Unknown, m.Score, m.Grade = true, 0, "N/A"
	}
	return m
}
