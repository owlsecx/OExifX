// ============================================================
//
//	OExifX — Metadata Reader & Scrubber
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Language: Go (stdlib only) — OWL suite
//
//	Reads the metadata people forget they publish — EXIF (IFD0 / Exif /
//	GPS / Interop / IFD1 thumbnail), XMP, IPTC, JPEG comments, PNG text
//	chunks, WebP / GIF metadata, PDF Info + XMP, and OOXML / ODF document
//	properties including track-change and comment authors — and grades
//	the privacy exposure: GPS fixes, device serial numbers, names, user
//	paths, emails, pre-edit thumbnails, editing history.
//
//	The scrubber removes metadata without re-encoding (JPEG, PNG, WebP,
//	GIF, OOXML, ODF), keeps colour profiles and orientation, and verifies
//	the result: image data byte-identical and pixels decode the same.
//	MP4 / MOV / HEIC (ISO-BMFF) read + in-place scrub, OSINT
//	linking across files (shared serials, owners, documents, places) with
//	a capture timeline, a CI publishing policy gate, and metadata compare.
//	Files are only written when --scrub is given.
//
// ============================================================
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const APPNAME = "OExifX"

const SUITE = "Owl Forensics Suite"

const TAGLINE = "Metadata Reader & Scrubber"

const SUBLINE = "EXIF · GPS · Video/HEIC · Office · Scrub · OSINT Links · CI Policy · Compare"

const VERSION = "2.0.0"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

func defaultStr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func slicesHas(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// ====================================================================
//  INTERACTIVE TUI
// ====================================================================

var lastMetas []*Meta

// ====================================================================
//  CLI
// ====================================================================

func usage() {
	banner()
	fmt.Print(`USAGE:
  OExifX [flags] PATH ...      files or folders (folders are walked)
  With no PATH the interactive TUI starts.

READ (JPEG PNG WebP GIF TIFF HEIC · MP4 MOV · PDF · DOCX XLSX PPTX ODT …):
  --all               List every tag, not just the privacy findings
  --min-sev SEV       Hide findings below SEV (INFO|LOW|MEDIUM|HIGH|CRITICAL)
  --geojson FILE      Write every GPS fix as GeoJSON
  --extract-thumb     Save embedded thumbnails as NAME.thumb.jpg

SCRUB (JPEG · PNG · WebP · GIF · HEIC · MP4/MOV · DOCX/XLSX/PPTX · ODT/ODS/ODP):
  --scrub             Write a cleaned copy NAME.clean.EXT (verified, no re-encode)
  --out FILE          Output path (single input only)
  --in-place          Replace the original (atomic rename)
  --strip-icc         Also remove colour profiles (kept by default)
  --no-orientation    Do not keep the Orientation tag in JPEGs

OSINT / CI / COMPARE:
  --link              Link files by shared serials, owners, document IDs, emails,
                      user names and places (≤ 250 m), plus a capture timeline
  --policy FILE       Publishing gate: deny / warn / allow rules, max-severity,
                      allow-value TAG=REGEX ("--policy default" = built-in rules);
                      --format github prints ::error annotations, plain for logs
  --compare A B       What changed in the metadata between two files

OUTPUT:
  --format FMT        txt | md | json | csv | html (default: from the ending of
                      --output, else a coloured report); --link, --compare and
                      --policy write txt, json or html
  --output FILE       Write the report to FILE
  --demo              Synthetic photo, mockup and contract
  --selftest          Parser / scrubber / fuzz regression suite
  --no-color          Disable colours
  --version           Print version
  --help              Show this help

EXIT CODES:
  0 nothing HIGH or above · 1 error, or no file of a known format
  3 HIGH exposure (GPS, serials, user paths …) or a policy violation

EXAMPLES:
  OExifX IMG_0042.jpg
  OExifX --all report.docx
  OExifX ~/Pictures --geojson where.geojson
  OExifX --scrub photo.jpg && OExifX photo.clean.jpg
  OExifX --scrub --in-place ./to-publish/
  OExifX --link ~/case/photos --format json --output links.json
  OExifX --policy default --format github ./site/static/
  OExifX --compare original.jpg original.clean.jpg
  OExifX clip.mov            # MP4 / MOV / HEIC: GPS, device, dates; --scrub keeps offsets valid
`)
}

// parseInterleaved lets flags appear before or after positional paths.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func main() { os.Exit(run()) }

func failMsg(err error) int { errMsg(err.Error()); return 1 }

// judge checks files; one that cannot be opened is a violation too.
func (p *policy) judge(files, warns []string) []violation {
	var vs []violation
	for _, w := range warns {
		vs = append(vs, violation{"", "UNREADABLE", "error", w})
	}
	for _, f := range files {
		m, _, err := loadMeta(f)
		if err != nil {
			vs = append(vs, violation{f, "UNREADABLE", "error", err.Error()})
			continue
		}
		vs = append(vs, p.evaluate(m)...)
	}
	if len(files) == 0 {
		vs = append(vs, violation{"", "UNREADABLE", "error", "no file to check"})
	}
	return vs
}

func run() int {
	fs := flag.NewFlagSet(APPNAME, flag.ContinueOnError)
	fs.Usage = usage
	all := fs.Bool("all", false, "")
	minSev := fs.String("min-sev", "INFO", "")
	geo := fs.String("geojson", "", "")
	thumbs := fs.Bool("extract-thumb", false, "")
	doScrub := fs.Bool("scrub", false, "")
	out := fs.String("out", "", "")
	inPlace := fs.Bool("in-place", false, "")
	stripICC := fs.Bool("strip-icc", false, "")
	noOrient := fs.Bool("no-orientation", false, "")
	format := fs.String("format", "", "")
	output := fs.String("output", "", "")
	demo := fs.Bool("demo", false, "")
	self := fs.Bool("selftest", false, "")
	nocol := fs.Bool("no-color", false, "")
	ver := fs.Bool("version", false, "")
	link := fs.Bool("link", false, "")
	pol := fs.String("policy", "", "")
	compare := fs.Bool("compare", false, "")
	paths, err := parseInterleaved(fs, os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if *nocol {
		noColor = true
	}
	showAll = *all
	sopt = scrubOpts{keepICC: !*stripICC, keepOrientation: !*noOrient}
	ms := strings.ToUpper(*minSev)
	if _, ok := sevRank[ms]; !ok {
		errMsg("unknown --min-sev " + *minSev)
		return 1
	}
	switch {
	case *ver:
		fmt.Printf("%s v%s — %s\n", APPNAME, VERSION, TAGLINE)
		return 0
	case *self:
		if runSelfTest() != 0 {
			return 1
		}
		return 0
	case *demo:
		banner()
		sectionHeader("Demo — synthetic photo, mockup and contract")
		for i, m := range runDemo() {
			if i > 0 {
				fmt.Println()
				rule()
			}
			printMeta(m)
		}
		return 0
	case len(paths) == 0:
		mainMenu()
		return 0
	}
	if *compare {
		if len(paths) != 2 {
			errMsg("--compare needs two files")
			return 1
		}
		ma, _, err := loadMeta(paths[0])
		if err != nil {
			return failMsg(err)
		}
		mb, _, err := loadMeta(paths[1])
		if err != nil {
			return failMsg(err)
		}
		cs, gone, added := compareMeta(ma, mb)
		done, err := special(*format, *output, map[string]any{"a": ma.Path, "b": mb.Path, "changes": cs, "exposures_gone": gone, "exposures_new": added},
			"metadata compare", [][2]string{{"A", ma.Path + " · grade " + ma.Grade}, {"B", mb.Path + " · grade " + mb.Grade}}, compareParts(cs, gone, added))
		if err != nil {
			return failMsg(err)
		}
		if !done {
			banner()
			sectionHeader("Metadata Compare")
			printCompare(ma, mb, cs, gone, added)
		}
		if len(cs) > 0 {
			return 3
		}
		return 0
	}
	files, warns := collect(paths, *doScrub)
	missing := append([]string{}, warns...)
	if *out != "" && len(files) != 1 {
		errMsg("--out needs exactly one input file")
		return 1
	}
	if *doScrub {
		if *format == "" {
			banner()
			sectionHeader("Scrub")
		}
		bad := len(warns)
		for _, w := range warns {
			fmt.Fprintln(os.Stderr, w)
		}
		if len(files) == 0 {
			return failMsg(errors.New("nothing to scrub"))
		}
		for _, f := range files {
			after, r, err := scrubFile(f, *out, *inPlace)
			if err != nil {
				bad++
				if *format == "" {
					warnMsg(f + ": " + err.Error())
				} else {
					fmt.Fprintln(os.Stderr, f+": "+err.Error())
				}
				continue
			}
			dst := *out
			if *inPlace {
				dst = f
			} else if dst == "" {
				dst = cleanName(f)
			}
			if *format == "" {
				printScrub(f, after, r, dst)
			} else {
				fmt.Fprintf(os.Stderr, "scrubbed %s → %s (%d block(s) removed; %s)\n", f, dst, len(r.Removed), r.Verified)
			}
		}
		if bad > 0 {
			return 1
		}
		return 0
	}
	var metas []*Meta
	for _, f := range files {
		m, _, err := loadMeta(f)
		if err != nil {
			warns = append(warns, err.Error())
			continue
		}
		if len(m.Tags) == 0 && m.Unknown {
			warns = append(warns, f+": not a format this tool reads")
		}
		var keep []Finding
		for _, x := range m.Findings {
			if sevRank[x.Severity] >= sevRank[ms] {
				keep = append(keep, x)
			}
		}
		if keep == nil {
			keep = []Finding{}
		}
		m.Findings = keep
		metas = append(metas, m)
		if *thumbs && len(m.thumb) > 0 {
			t := strings.TrimSuffix(f, filepath.Ext(f)) + ".thumb.jpg"
			if bytes.HasPrefix(m.thumb, []byte("\x89PNG")) {
				t = strings.TrimSuffix(t, ".jpg") + ".png"
			}
			if err := os.WriteFile(t, m.thumb, 0o644); err == nil {
				warns = append(warns, "thumbnail saved: "+t)
			}
		}
	}
	if *pol != "" {
		p, err := loadPolicy(*pol)
		if err != nil {
			return failMsg(err)
		}
		vs := p.judge(files, missing)
		if *format == "github" || *format == "plain" && *output == "" {
			printViolations(vs, len(files), *format)
		} else if done, err := special(*format, *output, map[string]any{"policy": p.source, "files": len(files), "violations": vs}, "publishing policy",
			[][2]string{{"Policy", p.source}, {"Files", strconv.Itoa(len(files))}}, policyParts(vs)); err != nil {
			return failMsg(err)
		} else if !done {
			banner()
			sectionHeader("Publishing Policy — " + p.source)
			printViolations(vs, len(files), "")
		}
		for _, v := range vs {
			if v.Level == "error" {
				return 3
			}
		}
		return 0
	}
	if *link {
		groups, tl := linkFiles(metas)
		if len(metas) == 0 {
			return failMsg(errors.New("no readable file"))
		}
		done, err := special(*format, *output, map[string]any{"files": len(metas), "links": groups, "timeline": tl}, "links between files",
			[][2]string{{"Files", strconv.Itoa(len(metas))}}, linkParts(groups, tl))
		if err != nil {
			return failMsg(err)
		}
		if !done {
			banner()
			printLinks(groups, tl, len(metas))
		}
		strong := 0
		for _, g := range groups {
			if !g.Weak {
				strong++
			}
		}
		if strong > 0 {
			return 3
		}
		return 0
	}
	if *geo != "" {
		if err := writeOut(geoJSON(metas), *geo); err != nil {
			errMsg(err.Error())
			return 1
		}
	}
	if *format == "" && *output == "" {
		banner()
		switch len(metas) {
		case 0:
		case 1:
			sectionHeader("Metadata Report")
			printMeta(metas[0])
		default:
			sectionHeader(fmt.Sprintf("Metadata Report — %d files", len(metas)))
			printBatch(metas)
		}
		for _, w := range warns {
			warnMsg(w)
		}
	} else {
		s, err := render(metas, reportFormat(*format, *output))
		if err != nil {
			errMsg(err.Error())
			return 1
		}
		if err := writeOut(s, *output); err != nil {
			errMsg(err.Error())
			return 1
		}
		for _, w := range warns {
			fmt.Fprintln(os.Stderr, "warning: "+w)
		}
	}
	if len(metas) == 0 {
		return 1
	}
	for _, m := range metas {
		if sevRank[worst(m.all)] >= sevRank[SevHigh] {
			return 3
		}
	}
	for _, m := range metas {
		if !m.Unknown {
			return 0
		}
	}
	return 1 // nothing was a format this tool reads
}
