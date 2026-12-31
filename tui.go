package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type tuiAction struct {
	name, desc string
	fn         func()
}

var tuiActions []tuiAction

func init() {
	tuiActions = []tuiAction{
		{"Inspect a file", "findings · GPS · structure", uiInspect},
		{"Show every tag", "full EXIF / XMP / IPTC / doc dump", uiAllTags},
		{"Inspect a folder", "batch exposure summary", uiFolder},
		{"Scrub a file", "clean copy, verified, nothing re-encoded", uiScrub},
		{"Scrub a folder", "clean copies of every supported file", uiScrubFolder},
		{"GPS map export", "GeoJSON of every geotagged file", uiGeo},
		{"Link files (OSINT)", "shared serials · owners · places · timeline", uiLink},
		{"Policy check (CI)", "would these files pass publishing rules?", uiPolicy},
		{"Compare two files", "metadata added / removed / changed", uiCompare},
		{"Extract thumbnail", "save the embedded preview", uiThumb},
		{"Rule catalog", "what each exposure means", uiCatalog},
		{"Export last result", "txt · md · json · csv · html", uiExport},
		{"Run demo", "photo · mockup · contract (synthetic)", uiDemo},
		{"Self-test", "parsers · scrubbers · fuzzing", func() { sectionHeader("Self-Test"); runSelfTest() }},
	}
}

func mainMenu() {
	for {
		clear()
		banner()
		fmt.Println("  " + col("⬡  Main Menu", B+CY))
		fmt.Println()
		for i, a := range tuiActions {
			fmt.Println("  " + col(pad(fmt.Sprintf("[%d]", i+1), 4), CY+B) + "  " +
				col(pad(a.name, 26), W) + col("─ "+a.desc, DIM))
		}
		fmt.Println()
		fmt.Println("  " + col(pad("[H]", 4), YLW+B) + "  " + col(pad("Help & Usage", 26), W) + col("─ How to use, every option, CLI flags & examples", DIM))
		fmt.Println("  " + col(pad("[0]", 4), R+B) + "  " + col(pad("Exit", 26), W) + col("─ Quit "+APPNAME, DIM))
		fmt.Println()
		rule()
		c := strings.TrimLeft(prompt("Select option"), "0")
		if c == "" {
			okMsg("Goodbye.")
			return
		}
		if strings.EqualFold(c, "h") || strings.EqualFold(c, "help") || c == "?" {
			tuiHelp()
			continue
		}
		n, err := strconv.Atoi(c)
		if err != nil || n < 1 || n > len(tuiActions) {
			errMsg("Unknown option")
			pause()
			continue
		}
		clear()
		banner()
		tuiActions[n-1].fn()
		pause()
	}
}

func uiInspectWith(all bool) {
	p := prompt("file path")
	if p == "" {
		return
	}
	m, _, err := loadMeta(p)
	if err != nil {
		errMsg(err.Error())
		return
	}
	lastMetas = []*Meta{m}
	saved := showAll
	showAll = all
	fmt.Println()
	printMeta(m)
	showAll = saved
}

func uiInspect() { sectionHeader("Inspect a File"); uiInspectWith(false) }

func uiAllTags() { sectionHeader("Every Tag"); uiInspectWith(true) }

func uiFolder() {
	sectionHeader("Inspect a Folder")
	p := prompt("folder (blank = .)")
	if p == "" {
		p = "."
	}
	files, warns := collect([]string{p}, false)
	var ms []*Meta
	for _, f := range files {
		m, _, err := loadMeta(f)
		if err != nil {
			warns = append(warns, err.Error())
			continue
		}
		ms = append(ms, m)
	}
	for _, w := range warns {
		warnMsg(w)
	}
	if len(ms) == 0 {
		warnMsg("no supported files found")
		return
	}
	lastMetas = ms
	printBatch(ms)
}

func uiScrub() {
	sectionHeader("Scrub a File")
	p := prompt("file path")
	if p == "" {
		return
	}
	out := prompt(fmt.Sprintf("output (blank = %s)", cleanName(p)))
	after, r, err := scrubFile(p, out, false)
	if err != nil {
		errMsg(err.Error())
		return
	}
	if out == "" {
		out = cleanName(p)
	}
	fmt.Println()
	printScrub(p, after, r, out)
}

func uiScrubFolder() {
	sectionHeader("Scrub a Folder")
	p := prompt("folder")
	if p == "" {
		return
	}
	files, _ := collect([]string{p}, true)
	info(fmt.Sprintf("%d supported file(s); cleaned copies are written next to them as *.clean.*", len(files)))
	if !strings.HasPrefix(strings.ToLower(prompt("continue? [y/N]")), "y") {
		return
	}
	ok, skipped := 0, 0
	for _, f := range files {
		after, r, err := scrubFile(f, "", false)
		if err != nil {
			skipped++
			warnMsg(f + ": " + err.Error())
			continue
		}
		ok++
		printScrub(f, after, r, cleanName(f))
	}
	okMsg(fmt.Sprintf("%d cleaned, %d skipped", ok, skipped))
}

func uiGeo() {
	sectionHeader("GPS Map Export")
	p := prompt("file or folder (blank = last result)")
	ms := lastMetas
	if p != "" {
		files, _ := collect([]string{p}, false)
		ms = nil
		for _, f := range files {
			if m, _, err := loadMeta(f); err == nil {
				ms = append(ms, m)
			}
		}
	}
	n := 0
	for _, m := range ms {
		if m.GPS != nil {
			n++
			fmt.Println("  " + col("•", R) + " " + col(m.Path, W) + col("  "+m.GPS.String(), DIM))
		}
	}
	if n == 0 {
		okMsg("no geotagged files")
		return
	}
	out := prompt("GeoJSON file (blank = oexifx-gps.geojson)")
	if out == "" {
		out = "oexifx-gps.geojson"
	}
	if err := writeOut(geoJSON(ms), out); err != nil {
		errMsg(err.Error())
		return
	}
	okMsg(fmt.Sprintf("%d point(s) → %s (open at geojson.io or in QGIS)", n, out))
}

func uiLink() {
	sectionHeader("Link Files (OSINT)")
	p := prompt("folder or files")
	files, _ := collect(strings.Fields(p), false)
	var ms []*Meta
	for _, f := range files {
		if m, _, err := loadMeta(f); err == nil {
			ms = append(ms, m)
		}
	}
	if len(ms) < 2 {
		warnMsg("need at least two supported files")
		return
	}
	lastMetas = ms
	groups, tl := linkFiles(ms)
	printLinks(groups, tl, len(ms))
}

func uiPolicy() {
	sectionHeader("Policy Check")
	pf := prompt("policy file (blank = built-in default)")
	if pf == "" {
		pf = "default"
	}
	p, err := loadPolicy(pf)
	if err != nil {
		errMsg(err.Error())
		return
	}
	files, warns := collect(strings.Fields(prompt("files / folder to check")), false)
	vs := p.judge(files, warns)
	fmt.Println()
	printViolations(vs, len(files), "")
	if pf == "default" {
		fmt.Println()
		info("built-in rules: deny GPS / serials / user paths / thumbnail mismatch / emails / revision authors")
	}
}

func uiCompare() {
	sectionHeader("Compare Two Files")
	ma, _, err := loadMeta(prompt("file A"))
	if err != nil {
		errMsg(err.Error())
		return
	}
	mb, _, err := loadMeta(prompt("file B"))
	if err != nil {
		errMsg(err.Error())
		return
	}
	fmt.Println()
	cs, gone, added := compareMeta(ma, mb)
	printCompare(ma, mb, cs, gone, added)
}

func uiThumb() {
	sectionHeader("Extract Thumbnail")
	p := prompt("file path")
	m, _, err := loadMeta(p)
	if err != nil {
		errMsg(err.Error())
		return
	}
	if len(m.thumb) == 0 {
		warnMsg("no embedded thumbnail")
		return
	}
	ext := ".jpg"
	if bytes.HasPrefix(m.thumb, []byte("\x89PNG")) {
		ext = ".png"
	}
	out := strings.TrimSuffix(p, filepath.Ext(p)) + ".thumb" + ext
	if err := os.WriteFile(out, m.thumb, 0o644); err != nil {
		errMsg(err.Error())
		return
	}
	okMsg(fmt.Sprintf("thumbnail (%s) → %s", humanBytes(len(m.thumb)), out))
}

func uiCatalog() {
	sectionHeader("Rule Catalog")
	var rows [][]string
	for _, r := range ruleCatalog {
		rows = append(rows, []string{r.ID, sevColor(r.Sev), r.Title})
	}
	table([]string{"RULE", "SEV", "TITLE"}, rows)
	fmt.Println()
	info("Reads: JPEG · PNG · WebP · GIF · TIFF · HEIC · MP4/MOV · PDF · DOCX/XLSX/PPTX · ODT/ODS/ODP")
	info("Scrubs: JPEG · PNG · WebP · GIF · HEIC · MP4/MOV · OOXML · ODF (PDF / TIFF: read-only)")
}

func uiExport() {
	sectionHeader("Export Last Result")
	if len(lastMetas) == 0 {
		warnMsg("inspect something first")
		return
	}
	f := prompt("format [txt|md|json|csv|html, blank = from the file name]")
	out := prompt("output file (blank = stdout)")
	s, err := render(lastMetas, reportFormat(f, out))
	if err != nil {
		errMsg(err.Error())
		return
	}
	if err := writeOut(s, out); err != nil {
		errMsg(err.Error())
	} else if out != "" {
		okMsg("wrote " + out)
	}
}

func uiDemo() {
	sectionHeader("Demo — synthetic photo, mockup and contract")
	ms := runDemo()
	lastMetas = ms
	for i, m := range ms {
		if i > 0 {
			fmt.Println()
			rule()
		}
		printMeta(m)
	}
	fmt.Println()
	info("try: OExifX --scrub on a copy of your own photo, then inspect the .clean file")
}
