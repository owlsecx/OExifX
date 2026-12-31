package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// ====================================================================
//  SEVERITY
// ====================================================================

const (
	SevCritical = "CRITICAL"
	SevHigh     = "HIGH"
	SevMedium   = "MEDIUM"
	SevLow      = "LOW"
	SevInfo     = "INFO"
)

var sevRank = map[string]int{SevCritical: 5, SevHigh: 4, SevMedium: 3, SevLow: 2, SevInfo: 1}

var sevOrder = []string{SevCritical, SevHigh, SevMedium, SevLow, SevInfo}

func sevColor(s string) string {
	switch s {
	case SevCritical:
		return col(s, R+B)
	case SevHigh:
		return col(s, R)
	case SevMedium:
		return col(s, OR)
	case SevLow:
		return col(s, YLW)
	}
	return col(s, DIM)
}

// Finding is one privacy exposure.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Severity string   `json:"severity"`
	Title    string   `json:"title"`
	Evidence string   `json:"evidence"`
	Detail   string   `json:"detail,omitempty"`
	Fix      string   `json:"fix,omitempty"`
	parts    []string // every single piece of evidence, Evidence shows the first four
}

type ruleInfo struct{ ID, Sev, Title, Fix string }

var ruleCatalog = []ruleInfo{
	{"META-GPS", SevHigh, "GPS location embedded", "Scrub before sharing; disable location tagging in the camera app."},
	{"META-SERIAL", SevHigh, "Device serial number / unique ID", "Serials link every photo to one physical device — scrub them."},
	{"META-PATH", SevHigh, "Local file path with a user name", "Paths reveal user names and folder layout; scrub XMP history / templates."},
	{"META-THUMB-MISMATCH", SevHigh, "Embedded thumbnail differs from the image", "The thumbnail may still show what was cropped or edited out — scrub it."},
	{"META-TRAILING", SevMedium, "More data behind the image", "Phones store a second picture or a short film there; scrub to remove it."},
	{"META-PERSON", SevMedium, "Person name (author / owner / editor)", "Remove author fields unless attribution is intended."},
	{"META-REVISION-AUTHORS", SevMedium, "Track-change / comment authors", "Accept changes, delete comments and run document inspection, or scrub."},
	{"META-CONTACT", SevMedium, "E-mail address in metadata", "Remove contact details from metadata."},
	{"META-PLACE", SevMedium, "Place name (city / location fields)", "Location text is as revealing as GPS for many photos."},
	{"META-THUMB", SevMedium, "Embedded thumbnail / preview", "Previews can lag behind edits; scrub them with the rest."},
	{"META-HISTORY", SevMedium, "Editing history / document lineage", "XMP history and document IDs link copies to their originals."},
	{"META-PDF-REVISIONS", SevMedium, "PDF incremental updates", "Earlier versions are still inside the file — re-save / flatten the PDF."},
	{"META-DEVICE", SevLow, "Camera / device make and model", "Narrows down who could have taken the picture."},
	{"META-SOFTWARE", SevLow, "Software / tool fingerprint", "Tool and version strings help fingerprint the author's environment."},
	{"META-TIME", SevLow, "Capture time and timezone", "Timestamps (and UTC offsets) date the content and hint at location."},
	{"META-COMMENT", SevLow, "Free-text comment / description", "Check comments for internal notes before publishing."},
	{"META-COMPANY", SevLow, "Organisation / manager field", "Company and manager fields identify the organisation."},
	{"META-MAKERNOTE", SevLow, "Vendor MakerNote block", "Undecoded vendor data often holds more serials and settings — scrub it."},
}

var ruleByID = func() map[string]ruleInfo {
	m := map[string]ruleInfo{}
	for _, r := range ruleCatalog {
		m[r.ID] = r
	}
	return m
}()

func newFinding(id, ev, detail string) Finding {
	r := ruleByID[id]
	return Finding{RuleID: id, Severity: r.Sev, Title: r.Title, Evidence: ev, Detail: detail, Fix: r.Fix}
}

func gradeColor(g string) string {
	switch g {
	case "A+", "A":
		return col(g, GRN+B)
	case "B":
		return col(g, CY+B)
	case "C":
		return col(g, YLW+B)
	case "D":
		return col(g, OR+B)
	}
	return col(g, R+B)
}

func worst(fs []Finding) string {
	w := ""
	for _, f := range fs {
		if sevRank[f.Severity] > sevRank[w] {
			w = f.Severity
		}
	}
	return w
}

var showAll bool

func printMeta(m *Meta) {
	kv("File", m.Path)
	dim := ""
	if m.Width > 0 {
		dim = fmt.Sprintf(" · %d×%d", m.Width, m.Height)
	}
	kv("Format", fmt.Sprintf("%s · %s%s", defaultStr(m.Format, "unknown"), humanBytes(int(m.Size)), dim))
	kv("Tags", strconv.Itoa(len(m.Tags)))
	if m.Unknown {
		kv("Exposure", "no grade")
	} else {
		kv("Exposure", gradeColor(m.Grade)+col(fmt.Sprintf("  (privacy score %d/100)", m.Score), DIM))
	}
	if m.GPS != nil {
		kv("GPS", col(m.GPS.String(), R+B))
		kv("Map", m.GPS.MapURL())
	}
	if len(m.Blocks) > 0 {
		kv("Structure", trunc(strings.Join(m.Blocks, " · "), 110))
	}
	for _, w := range m.Warnings {
		warnMsg(w)
	}
	fmt.Println()
	if n := len(m.all) - len(m.Findings); n > 0 {
		info(fmt.Sprintf("%d finding(s) below the chosen severity are hidden, the grade counts them", n))
	}
	if m.Unknown {
		warnMsg("This file could not be read as a known format; nothing can be said about it.")
	} else if len(m.all) == 0 {
		okMsg("No privacy-relevant metadata found.")
	} else if len(m.Findings) > 0 {
		var rows [][]string
		for _, f := range m.Findings {
			rows = append(rows, []string{sevColor(f.Severity), f.RuleID, trunc(f.Evidence, 70)})
		}
		table([]string{"SEV", "RULE", "EVIDENCE"}, rows)
	}
	if showAll && len(m.Tags) > 0 {
		fmt.Println()
		var rows [][]string
		for _, t := range m.Tags {
			rows = append(rows, []string{t.Group, trunc(t.Name, 30), trunc(strings.ReplaceAll(t.Value, "\n", "⏎"), 70)})
		}
		table([]string{"GROUP", "TAG", "VALUE"}, rows)
	} else if len(m.Tags) > 0 {
		info(fmt.Sprintf("%d tag(s) — show them all with --all", len(m.Tags)))
	}
}

func printBatch(ms []*Meta) {
	var rows [][]string
	counts := map[string]int{}
	gps := 0
	for _, m := range ms {
		w := worst(m.all)
		if m.Unknown {
			counts["not recognised"]++
		} else {
			counts[defaultStr(w, "clean")]++
		}
		if m.GPS != nil {
			gps++
		}
		var ids []string
		for _, f := range m.Findings {
			if sevRank[f.Severity] >= sevRank[SevMedium] {
				ids = append(ids, strings.TrimPrefix(f.RuleID, "META-"))
			}
		}
		rows = append(rows, []string{gradeColor(m.Grade), trunc(m.Path, 48), defaultStr(m.Format, "?"), strconv.Itoa(len(m.Tags)), trunc(strings.Join(ids, ","), 44)})
	}
	table([]string{"GRADE", "FILE", "FORMAT", "TAGS", "EXPOSURES (MEDIUM+)"}, rows)
	fmt.Println()
	kv("Files", strconv.Itoa(len(ms)))
	kv("With GPS", strconv.Itoa(gps))
	var cs []string
	for _, s := range append(append([]string{}, sevOrder...), "clean", "not recognised") {
		if counts[s] > 0 {
			cs = append(cs, fmt.Sprintf("%s %d", s, counts[s]))
		}
	}
	kv("Worst finding", strings.Join(cs, " · "))
}

type reportDoc struct {
	Tool      string  `json:"tool"`
	Version   string  `json:"version"`
	Generated string  `json:"generated"`
	Files     []*Meta `json:"files"`
}

func render(ms []*Meta, format string) (string, error) {
	switch strings.ToLower(format) {
	case "json":
		b, _ := json.MarshalIndent(reportDoc{APPNAME, VERSION, time.Now().UTC().Format(time.RFC3339), ms}, "", "  ")
		return string(b) + "\n", nil
	case "csv":
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		w.Write([]string{"file", "format", "severity", "rule_id", "title", "evidence", "detail"})
		for _, m := range ms {
			for _, f := range m.Findings {
				w.Write([]string{m.Path, m.Format, f.Severity, f.RuleID, f.Title, f.Evidence, f.Detail})
			}
		}
		w.Flush()
		return buf.String(), nil
	case "md", "markdown":
		var b strings.Builder
		fmt.Fprintf(&b, "# %s report\n\n", APPNAME)
		for _, m := range ms {
			g := m.Grade
			fmt.Fprintf(&b, "## `%s`\n\n- Format: %s · %d tag(s) · grade **%s**\n", m.Path, m.Format, len(m.Tags), g)
			if m.GPS != nil {
				fmt.Fprintf(&b, "- GPS: %s ([map](%s))\n", m.GPS, m.GPS.MapURL())
			}
			b.WriteString("\n| Severity | Rule | Evidence |\n|---|---|---|\n")
			for _, f := range m.Findings {
				fmt.Fprintf(&b, "| %s | %s | %s |\n", f.Severity, f.RuleID, strings.ReplaceAll(f.Evidence, "|", `\|`))
			}
			b.WriteString("\n")
		}
		return b.String(), nil
	case "html":
		return exportHTML(ms), nil
	case "", "txt", "text":
		var b strings.Builder
		fmt.Fprintf(&b, "%s v%s — %s\n", APPNAME, VERSION, TAGLINE)
		for _, m := range ms {
			g := m.Grade
			fmt.Fprintf(&b, "\n%s\n  format %s · %d tags · grade %s\n", m.Path, m.Format, len(m.Tags), g)
			if m.GPS != nil {
				fmt.Fprintf(&b, "  GPS %s  %s\n", m.GPS, m.GPS.MapURL())
			}
			for _, w := range m.Warnings {
				fmt.Fprintf(&b, "  note: %s\n", w)
			}
			for _, f := range m.Findings {
				fmt.Fprintf(&b, "  [%s] %s: %s\n", f.Severity, f.RuleID, f.Evidence)
			}
			if showAll {
				for _, t := range m.Tags {
					fmt.Fprintf(&b, "    %-8s %-32s %s\n", t.Group, t.Name, strings.ReplaceAll(t.Value, "\n", " "))
				}
			}
		}
		return b.String(), nil
	}
	return "", fmt.Errorf("unknown format %q (txt|md|json|csv|html)", format)
}

// geoJSON maps every GPS fix as a FeatureCollection (open in any GIS / geojson.io).
func geoJSON(ms []*Meta) string {
	type feat struct {
		Type     string         `json:"type"`
		Geometry map[string]any `json:"geometry"`
		Props    map[string]any `json:"properties"`
	}
	fc := struct {
		Type     string `json:"type"`
		Features []feat `json:"features"`
	}{"FeatureCollection", []feat{}}
	for _, m := range ms {
		if m.GPS == nil {
			continue
		}
		coords := []float64{m.GPS.Lon, m.GPS.Lat}
		if m.GPS.Alt != nil {
			coords = append(coords, *m.GPS.Alt)
		}
		fc.Features = append(fc.Features, feat{"Feature", map[string]any{"type": "Point", "coordinates": coords},
			map[string]any{"file": m.Path, "time": m.GPS.Time, "device": strings.TrimSpace(m.get("Make") + " " + m.get("Model"))}})
	}
	b, _ := json.MarshalIndent(fc, "", "  ")
	return string(b) + "\n"
}

func writeOut(content, path string) error {
	if path == "" || path == "-" {
		fmt.Print(content)
		return nil
	}
	return os.WriteFile(path, []byte(content), 0o644)
}
