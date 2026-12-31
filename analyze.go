package main

import (
	"bytes"
	"fmt"
	"image"
	"math"
	"regexp"
	"strings"
)

var (
	reUserPath = regexp.MustCompile(`(?i)(?:[A-Z]:\\(?:Users|Documents and Settings)\\[^\\/"<>|]+|/(?:Users|home)/[^/\s"<>]+|\\\\[A-Za-z0-9._-]+\\[^\\\s"<>]+)`)
	reEmail    = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
)

var fileExts = set("png", "jpg", "jpeg", "gif", "svg", "webp", "tif", "tiff", "bmp", "ico", "psd", "pdf", "html", "js", "css", "json", "xml", "txt")

// tag name sets, compared case-insensitively against Tag.Name
var (
	serialTags  = set("BodySerialNumber", "LensSerialNumber", "CameraSerialNumber", "aux:SerialNumber", "aux:LensSerialNumber", "ImageUniqueID", "exifEX:BodySerialNumber", "exifEX:LensSerialNumber")
	personTags  = set("Artist", "XPAuthor", "CameraOwnerName", "Copyright", "By-line", "Writer-Editor", "Contact", "dc:creator", "dc:rights", "photoshop:AuthorsPosition", "photoshop:CaptionWriter", "xmpRights:Owner", "Author", "creator", "lastModifiedBy", "initial-creator", "printed-by", "aux:OwnerName", "exifEX:CameraOwnerName", "Iptc4xmpCore:CreatorContactInfo", "CopyrightNotice")
	placeTags   = set("City", "Sub-location", "Province-State", "Country", "photoshop:City", "photoshop:State", "photoshop:Country", "Iptc4xmpCore:Location", "Iptc4xmpExt:LocationShown", "Iptc4xmpExt:City")
	deviceTags  = set("Make", "Model", "LensMake", "LensModel", "UniqueCameraModel", "tiff:Make", "tiff:Model", "aux:Lens", "exifEX:LensModel", "HostComputer")
	softTags    = set("Software", "Encoder", "Creator", "Producer", "xmp:CreatorTool", "pdf:Producer", "Application", "AppVersion", "generator", "OriginatingProgram", "ProgramVersion", "Template")
	timeTags    = set("CreateDate", "ModifyDate", "DateTimeOriginal", "DateTimeDigitized", "DateTime", "OffsetTimeOriginal", "OffsetTime", "CreationDate", "ModDate", "xmp:CreateDate", "xmp:ModifyDate", "photoshop:DateCreated", "DateCreated", "created", "modified", "creation-date", "LastModified")
	commentTags = set("Title", "Information", "ImageDescription", "UserComment", "XPComment", "XPSubject", "XPTitle", "XPKeywords", "Comment", "Caption-Abstract", "dc:description", "Description", "Keywords", "description")
	historyTags = set("xmpMM:History", "xmpMM:DocumentID", "xmpMM:OriginalDocumentID", "xmpMM:InstanceID", "xmpMM:DerivedFrom", "stRef:documentID", "Revision", "revision", "editing-cycles", "TotalTime", "editing-duration", "photoshop:DocumentAncestors")
	companyTags = set("Company", "Manager", "HyperlinkBase")
)

func set(xs ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[strings.ToLower(x)] = true
	}
	return m
}

func in(s map[string]bool, name string) bool { return s[strings.ToLower(name)] }

// analyze turns tags into privacy findings (one per rule, evidence merged).
func analyze(m *Meta) []Finding {
	type acc struct {
		ev   []string
		seen map[string]bool
	}
	got := map[string]*acc{}
	hit := func(id, ev string) {
		a := got[id]
		if a == nil {
			a = &acc{seen: map[string]bool{}}
			got[id] = a
		}
		if !a.seen[ev] {
			a.seen[ev] = true
			a.ev = append(a.ev, ev)
		}
	}
	placeholder := func(v string) bool {
		l := strings.ToLower(strings.TrimSpace(v))
		return l == "" || l == "unknown" || l == "none" || l == "-" || l == "0" || l == "pt0s" || strings.HasPrefix(l, "(")
	}
	for _, t := range m.Tags {
		v, n := t.Value, t.Name
		short := n + "=" + trunc(strings.ReplaceAll(v, "\n", " "), 60)
		switch {
		case in(serialTags, n) && !placeholder(v) && strings.Trim(v, "0 ") != "":
			hit("META-SERIAL", short)
		case in(personTags, n) && !placeholder(v):
			hit("META-PERSON", short)
		case n == "RevisionAndCommentAuthors":
			hit("META-REVISION-AUTHORS", trunc(v, 120))
		case in(placeTags, n) && !placeholder(v):
			hit("META-PLACE", short)
		case in(deviceTags, n) && !placeholder(v):
			hit("META-DEVICE", short)
		case in(softTags, n) && !placeholder(v):
			hit("META-SOFTWARE", short)
		case in(timeTags, n) && !placeholder(v) && !strings.HasPrefix(v, "0000"):
			hit("META-TIME", short)
		case in(commentTags, n) && !placeholder(v) && !isBoilerplate(v):
			hit("META-COMMENT", short)
		case in(historyTags, n) && !placeholder(v) && !(v == "1" && (strings.EqualFold(n, "revision") || n == "editing-cycles")):
			hit("META-HISTORY", short)
		case in(companyTags, n) && !placeholder(v):
			hit("META-COMPANY", short)
		case n == "DataBehindImage":
			hit("META-TRAILING", v)
		case n == "MakerNote":
			hit("META-MAKERNOTE", v)
		case n == "IncrementalUpdates":
			hit("META-PDF-REVISIONS", v)
		}
		if p := reUserPath.FindString(v); p != "" {
			hit("META-PATH", n+": "+trunc(p, 70))
		}
		for _, e := range reEmail.FindAllString(v, 3) {
			// "icon@2x.png" is a file name, not an address
			if tld := strings.ToLower(e[strings.LastIndexByte(e, '.')+1:]); !fileExts[tld] {
				hit("META-CONTACT", n+": "+e)
				break
			}
		}
	}
	if m.GPS != nil {
		ev := m.GPS.String()
		if m.GPS.Time != "" {
			ev += " @ " + m.GPS.Time
		}
		hit("META-GPS", ev)
	}
	tiny := false // a 1×1 placeholder (what --scrub leaves in documents) is no preview
	if cfg, _, err := image.DecodeConfig(bytes.NewReader(m.thumb)); err == nil && cfg.Width <= 2 && cfg.Height <= 2 {
		tiny = true
	}
	if len(m.thumb) > 0 && !tiny {
		id, ev := "META-THUMB", humanBytes(len(m.thumb))+" preview"
		if cfg, _, err := image.DecodeConfig(bytes.NewReader(m.thumb)); err == nil && m.Width > 0 && m.Height > 0 && cfg.Height > 0 {
			ev = fmt.Sprintf("%dx%d preview of a %dx%d image", cfg.Width, cfg.Height, m.Width, m.Height)
			ra, rt := float64(m.Width)/float64(m.Height), float64(cfg.Width)/float64(cfg.Height)
			// a rotated thumbnail keeps the inverse ratio; anything else means the image was cropped
			if math.Abs(ra-rt)/ra > 0.04 && math.Abs(1/ra-rt)*ra > 0.04 && m.Format != "OOXML" && m.Format != "ODF" {
				id = "META-THUMB-MISMATCH"
				ev += fmt.Sprintf(" — aspect %.2f vs %.2f", rt, ra)
			}
		}
		hit(id, ev)
	}
	var out []Finding
	for _, r := range ruleCatalog {
		if a := got[r.ID]; a != nil {
			ev := strings.Join(a.ev, " · ")
			detail := ""
			if r.ID == "META-GPS" {
				detail = m.GPS.MapURL()
			}
			if len(a.ev) > 4 {
				ev = strings.Join(a.ev[:4], " · ") + fmt.Sprintf(" · +%d more", len(a.ev)-4)
			}
			f := newFinding(r.ID, ev, detail)
			f.parts = a.ev
			out = append(out, f)
		}
	}
	if out == nil {
		out = []Finding{}
	}
	return out
}

// isBoilerplate filters descriptions cameras write by default.
func isBoilerplate(v string) bool {
	l := strings.ToLower(strings.TrimSpace(v))
	for _, b := range []string{"olympus digital camera", "sony dsc", "default", "screenshot", "digital camera", "created with gimp"} {
		if l == b {
			return true
		}
	}
	return len(strings.Trim(l, " ._-")) == 0
}

func exposure(fs []Finding) (int, string) {
	score := 100
	for _, f := range fs {
		score -= map[string]int{SevCritical: 40, SevHigh: 25, SevMedium: 10, SevLow: 3}[f.Severity]
	}
	score = max(score, 0)
	g := "F"
	switch {
	case score >= 97:
		g = "A+"
	case score >= 90:
		g = "A"
	case score >= 80:
		g = "B"
	case score >= 65:
		g = "C"
	case score >= 50:
		g = "D"
	}
	return score, g
}
