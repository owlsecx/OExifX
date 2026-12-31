package main

import (
	"encoding/json"
	"fmt"
	"html"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ====================================================================
//  HTML REPORT
// ====================================================================

func htmlRows(rows [][]string) [][]string {
	out := [][]string{}
	for _, row := range rows {
		cells := []string{}
		for _, c := range row {
			cells = append(cells, html.EscapeString(c))
		}
		out = append(out, cells)
	}
	return out
}

func page(title string, meta [][2]string, body, note string) string {
	meta = append([][2]string{{"Generated", time.Now().UTC().Format(time.RFC3339)}}, meta...)
	return htmlPage(APPNAME, VERSION, AUTHOR+" · "+WEBSITE, title, meta, body, note)
}

// exportHTML is one self-contained page; all text of the files is escaped.
func exportHTML(ms []*Meta) string {
	e := html.EscapeString
	count, gps, unknown := map[string]int{}, 0, 0
	files, finds, places := [][]string{}, [][]string{}, [][]string{}
	for _, m := range ms {
		for _, f := range m.all {
			count[f.Severity]++
		}
		if m.Unknown {
			unknown++
		}
		files = append(files, []string{e(m.Grade), e(m.Path), e(defaultStr(m.Format, "not recognised")), strconv.Itoa(len(m.Tags)),
			e(humanBytes(int(m.Size))), e(strings.Join(m.Warnings, "; "))})
		for _, f := range m.Findings {
			finds = append(finds, []string{htmlChip(f.Severity, strings.ToLower(f.Severity)), e(f.Title), e(m.Path), e(f.Evidence), e(f.Fix)})
		}
		if m.GPS != nil {
			gps++
			places = append(places, []string{e(m.Path), e(m.GPS.String()), e(m.GPS.Time)})
		}
	}
	tiles := [][3]string{{"Files", strconv.Itoa(len(ms)), "read"}, {"With GPS", strconv.Itoa(gps), "files"}}
	for _, s := range sevOrder[1:4] {
		tiles = append(tiles, [3]string{s[:1] + strings.ToLower(s[1:]), strconv.Itoa(count[s]), "findings"})
	}
	if len(ms) == 1 {
		tiles[0] = [3]string{"Grade", ms[0].Grade, fmt.Sprintf("privacy score %d/100", ms[0].Score)}
	}
	body := htmlTiles(tiles)
	if len(finds) > 0 {
		body += "<h2>What the files give away</h2>" + htmlSearch("Filter by file, finding, text…") +
			htmlTable([]string{"Severity", "Finding", "File", "Evidence", "What to do"}, finds, true)
	}
	if len(places) > 0 {
		body += "<h2>Places</h2>" + htmlTable([]string{"File", "Position", "Time"}, places, true)
	}
	body += "<h2>Files</h2>" + htmlTable([]string{"Grade", "File", "Format", "Tags", "Size", "Notes"}, files, true)
	if showAll || len(ms) == 1 {
		tags := [][]string{}
		for _, m := range ms {
			for _, t := range m.Tags {
				tags = append(tags, []string{e(m.Path), e(t.Group), e(t.Name), e(trunc(t.Value, 2000))})
			}
		}
		if len(tags) > 0 {
			body += "<h2>Every tag</h2>" + htmlTable([]string{"File", "Group", "Tag", "Value"}, tags, true)
		}
	}
	note := ""
	if unknown > 0 {
		note = fmt.Sprintf("%d file(s) could not be read as a known format and have no grade", unknown)
	}
	return page("metadata report", nil, body, note)
}

// reportFormat: --format, else the ending of the output file.
func reportFormat(format, output string) string {
	if format != "" || output == "" {
		return strings.ToLower(format)
	}
	switch ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(output), ".")); ext {
	case "md", "json", "csv", "html":
		return ext
	case "htm":
		return "html"
	}
	return "txt"
}

// special writes the result of --link, --compare or --policy: JSON, a page or
// plain lines. done is false when the coloured screen version is wanted.
func special(format, output string, data any, title string, meta [][2]string, parts []htmlPart) (done bool, err error) {
	switch reportFormat(format, output) {
	case "":
		return false, nil
	case "json":
		b, err := json.MarshalIndent(data, "", "  ")
		if err != nil {
			return true, err
		}
		return true, writeOut(string(b)+"\n", output)
	case "html":
		body := ""
		for _, p := range parts {
			body += "<h2>" + html.EscapeString(p.Title) + "</h2>" + htmlTable(p.Head, htmlRows(p.Rows), true)
		}
		return true, writeOut(page(title, meta, body, ""), output)
	case "txt", "text", "plain":
		var b strings.Builder
		for _, p := range parts {
			b.WriteString(p.Title + "\n")
			for _, row := range p.Rows {
				b.WriteString("  " + strings.Join(row, "  |  ") + "\n")
			}
		}
		return true, writeOut(b.String(), output)
	}
	return true, fmt.Errorf("format %q is not available here (txt|json|html)", format)
}

type htmlPart struct {
	Title string
	Head  []string
	Rows  [][]string
}

func linkParts(groups []linkGroup, tl []timelineEntry) []htmlPart {
	a, b := htmlPart{Title: "Links", Head: []string{"Kind", "Strength", "Value", "Files"}}, htmlPart{Title: "Timeline", Head: []string{"Time", "File", "Device", "Position"}}
	for _, g := range groups {
		s := "strong"
		if g.Weak {
			s = "weak"
		}
		a.Rows = append(a.Rows, []string{g.Kind, s, g.Value, strings.Join(g.Files, ", ")})
	}
	for _, t := range tl {
		pos := ""
		if t.GPS != nil {
			pos = strings.TrimSpace(t.GPS.String() + " " + t.Place)
		}
		b.Rows = append(b.Rows, []string{t.Time, t.File, t.Device, pos})
	}
	return []htmlPart{a, b}
}

func compareParts(cs []metaChange, gone, added []string) []htmlPart {
	p := htmlPart{Title: "Changes", Head: []string{"Change", "Tag", "A", "B"}}
	for _, c := range cs {
		p.Rows = append(p.Rows, []string{c.Kind, c.Key, trunc(c.Old, 500), trunc(c.New, 500)})
	}
	q := htmlPart{Title: "Exposures", Head: []string{"Change", "Rule"}}
	for _, x := range gone {
		q.Rows = append(q.Rows, []string{"gone", x})
	}
	for _, x := range added {
		q.Rows = append(q.Rows, []string{"new", x})
	}
	return []htmlPart{p, q}
}

func policyParts(vs []violation) []htmlPart {
	p := htmlPart{Title: "Violations and warnings", Head: []string{"Level", "Rule", "File", "Why"}}
	for _, v := range vs {
		p.Rows = append(p.Rows, []string{v.Level, v.Rule, v.File, v.Message})
	}
	return []htmlPart{p}
}

// inputEnded is set when the keyboard or pipe is closed.
var inputEnded bool

func readLine() string {
	s, err := stdin.ReadString('\n')
	inputEnded = err != nil
	return strings.TrimSpace(s)
}
