package main

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
)

// ====================================================================
//  OSINT: link files by shared identifiers + capture timeline
// ====================================================================

type linkGroup struct {
	Kind  string   `json:"kind"` // serial | owner | document | email | user | device | place
	Value string   `json:"value"`
	Files []string `json:"files"`
	Weak  bool     `json:"weak,omitempty"` // common values (a phone model) link weakly
}

type timelineEntry struct {
	Time   string  `json:"time"`
	File   string  `json:"file"`
	Device string  `json:"device,omitempty"`
	GPS    *GPSFix `json:"gps,omitempty"`
	Place  string  `json:"place,omitempty"`
}

var reUserName = regexp.MustCompile(`(?i)(?:\\Users\\|/Users/|/home/)([^\\/\s"<>]+)`)

func normTime(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 19 && v[4] == ':' && v[7] == ':' { // EXIF 2024:01:31 10:00:00
		v = v[:4] + "-" + v[5:7] + "-" + v[8:10] + v[10:19]
	}
	v = strings.Replace(v, "T", " ", 1)
	if len(v) >= 19 {
		return v[:19]
	}
	return v
}

func haversine(a, b GPSFix) float64 {
	const R = 6371000.0
	la1, la2 := a.Lat*math.Pi/180, b.Lat*math.Pi/180
	dla, dlo := la2-la1, (b.Lon-a.Lon)*math.Pi/180
	h := math.Sin(dla/2)*math.Sin(dla/2) + math.Cos(la1)*math.Cos(la2)*math.Sin(dlo/2)*math.Sin(dlo/2)
	return 2 * R * math.Asin(math.Sqrt(h))
}

// linkFiles groups files that share an identifying value and orders all
// timestamped files into a timeline. GPS fixes within 250 m form a place.
func linkFiles(ms []*Meta) ([]linkGroup, []timelineEntry) {
	idx := map[string]map[string]bool{}
	display := map[string]string{}
	add := func(kind, val, file string) {
		val = strings.TrimSpace(val)
		if val == "" || len(val) < 3 {
			return
		}
		k := kind + "\x00" + strings.ToLower(val)
		if idx[k] == nil {
			idx[k] = map[string]bool{}
			display[k] = val // first spelling seen
		}
		idx[k][file] = true
	}
	var tl []timelineEntry
	for _, m := range ms {
		var when, device string
		for _, t := range m.Tags {
			v, n := t.Value, t.Name
			switch {
			case in(serialTags, n) && !strings.HasPrefix(v, "("):
				add("serial", n+"="+v, m.Path)
			case in(personTags, n) && n != "Copyright" && n != "dc:rights" && n != "CopyrightNotice":
				add("owner", v, m.Path)
			case n == "xmpMM:OriginalDocumentID" || n == "xmpMM:DocumentID" || n == "stRef:documentID" || n == "ContentIdentifier":
				add("document", v, m.Path)
			case n == "Make" || n == "Model":
				device = strings.TrimSpace(device + " " + v)
			case n == "Company":
				add("organisation", v, m.Path)
			}
			for _, e := range reEmail.FindAllString(v, 3) {
				if tld := strings.ToLower(e[strings.LastIndexByte(e, '.')+1:]); !fileExts[tld] {
					add("email", strings.ToLower(e), m.Path)
				}
			}
			for _, u := range reUserName.FindAllStringSubmatch(v, 3) {
				add("user", u[1], m.Path)
			}
			if when == "" && (n == "DateTimeOriginal" || n == "CreationDate" || n == "xmp:CreateDate" || n == "CreateDate" || n == "created" || n == "photoshop:DateCreated") {
				when = normTime(v)
			}
		}
		if device != "" {
			add("device", device, m.Path)
		}
		if when != "" || m.GPS != nil {
			tl = append(tl, timelineEntry{Time: when, File: m.Path, Device: device, GPS: m.GPS})
		}
	}
	// places: greedy clusters of GPS fixes within 250 m
	type place struct {
		c     GPSFix
		files []string
	}
	var places []*place
	for i := range tl {
		g := tl[i].GPS
		if g == nil {
			continue
		}
		var hit *place
		for _, p := range places {
			if haversine(p.c, *g) <= 250 {
				hit = p
				break
			}
		}
		if hit == nil {
			hit = &place{c: *g}
			places = append(places, hit)
		}
		hit.files = append(hit.files, tl[i].File)
		tl[i].Place = fmt.Sprintf("P%d", indexOf(places, hit)+1)
	}
	var groups []linkGroup
	for i, p := range places {
		if len(p.files) >= 2 {
			groups = append(groups, linkGroup{Kind: "place", Value: fmt.Sprintf("P%d ≈ %.5f, %.5f (250 m)", i+1, p.c.Lat, p.c.Lon), Files: p.files})
		}
	}
	for k, files := range idx {
		if len(files) < 2 {
			continue
		}
		kind, val, _ := strings.Cut(k, "\x00")
		_ = val
		var fs []string
		for f := range files {
			fs = append(fs, f)
		}
		sort.Strings(fs)
		g := linkGroup{Kind: kind, Value: display[k], Files: fs, Weak: kind == "device" || kind == "organisation"}
		if g.Value == "" {
			g.Value = originalValue(ms, kind, val)
		}
		groups = append(groups, g)
	}
	rank := map[string]int{"serial": 0, "document": 1, "email": 2, "owner": 3, "user": 4, "place": 5, "organisation": 6, "device": 7}
	sort.SliceStable(groups, func(i, j int) bool {
		if rank[groups[i].Kind] != rank[groups[j].Kind] {
			return rank[groups[i].Kind] < rank[groups[j].Kind]
		}
		return len(groups[i].Files) > len(groups[j].Files)
	})
	sort.SliceStable(tl, func(i, j int) bool {
		if (tl[i].Time == "") != (tl[j].Time == "") {
			return tl[j].Time == ""
		}
		return tl[i].Time < tl[j].Time
	})
	return groups, tl
}

func indexOf[T comparable](xs []T, x T) int {
	for i, v := range xs {
		if v == x {
			return i
		}
	}
	return -1
}

// originalValue recovers the original spelling of a lower-cased key.
func originalValue(ms []*Meta, kind, low string) string {
	if kind == "device" || kind == "email" || kind == "user" {
		return low
	}
	for _, m := range ms {
		for _, t := range m.Tags {
			if strings.EqualFold(strings.TrimSpace(t.Value), low) || strings.EqualFold(t.Name+"="+strings.TrimSpace(t.Value), low) {
				if kind == "serial" {
					return t.Name + "=" + t.Value
				}
				return t.Value
			}
		}
	}
	return low
}

func printLinks(groups []linkGroup, tl []timelineEntry, n int) {
	sectionHeader(fmt.Sprintf("Links between %d file(s)", n))
	if len(groups) == 0 {
		okMsg("No shared identifiers — nothing ties these files together.")
	}
	for _, g := range groups {
		strength := col("strong", R+B)
		if g.Weak {
			strength = col("weak", DIM)
		}
		fmt.Println("  " + col(pad(strings.ToUpper(g.Kind), 13), CY+B) + strength + "  " + col(trunc(g.Value, 70), W) + col(fmt.Sprintf("  (%d files)", len(g.Files)), DIM))
		for i, f := range g.Files {
			if i == 6 {
				fmt.Println("      " + col(fmt.Sprintf("… %d more", len(g.Files)-6), DIM))
				break
			}
			fmt.Println("      " + col("• "+f, GY))
		}
	}
	if len(tl) > 0 {
		fmt.Println()
		sectionHeader("Capture timeline")
		var rows [][]string
		for _, t := range tl {
			gps := ""
			if t.GPS != nil {
				gps = fmt.Sprintf("%.5f, %.5f %s", t.GPS.Lat, t.GPS.Lon, t.Place)
			}
			rows = append(rows, []string{defaultStr(t.Time, "—"), trunc(t.File, 40), trunc(t.Device, 24), gps})
		}
		table([]string{"TIME", "FILE", "DEVICE", "GPS"}, rows)
	}
}
