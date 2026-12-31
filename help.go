package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OExifX reads and removes hidden metadata from photos, videos and documents: JPEG, PNG, WebP, GIF, TIFF, HEIC, MP4 / MOV, PDF, Office (DOCX / XLSX / PPTX) and OpenDocument files. It reports what could expose you: GPS location, camera and phone serial numbers, owner and author names, software, edit history, dates and embedded thumbnails (which may still show the uncropped picture).",
	"Scrubbing writes a clean copy without re-encoding the image or video, so quality is unchanged, and then re-reads the copy to verify that the metadata is really gone. For investigations, it can link many files together (same camera serial, same owner, nearby places) and build a timeline.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. To check a single file use [1]; to clean it use [4]. [6] and [12] can reuse the last result. [H] opens this help, [0] or a blank line quits.",
	"Originals are never changed from this menu. Clean copies are saved as NAME.clean.EXT next to the original.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Inspect a file: enter a path. Shows privacy findings by severity, GPS position with a map link, and the file structure."},
	{"2", "Show every tag: the same, but lists every EXIF / XMP / IPTC / document property found."},
	{"3", "Inspect a folder: enter a folder (blank = current). Gives an exposure summary for every supported file."},
	{"4", "Scrub a file: enter a path and an output name (blank = NAME.clean.EXT). Shows what was removed and confirms the copy is clean."},
	{"5", "Scrub a folder: enter a folder. It shows how many files will be cleaned and asks y/N, then writes a .clean copy of each."},
	{"6", "GPS map export: enter a file or folder (blank = last result) and a GeoJSON file name (blank = oexifx-gps.geojson). Open it in QGIS, geojson.io or Google Earth."},
	{"7", "Link files (OSINT): enter a folder or files. Groups files that share a camera serial, owner, document ID, e-mail, user name or place (within 250 m) and prints a capture timeline."},
	{"8", "Policy check (CI): enter a policy file (blank = built-in default rules) and the files to check. Shows pass or fail per file."},
	{"9", "Compare two files: enter file A and file B (e.g. original and clean copy). Shows metadata added, removed or changed."},
	{"10", "Extract thumbnail: enter a path. Saves the embedded preview as NAME.thumb.jpg (or .png)."},
	{"11", "Rule catalog: what each exposure means and why it matters."},
	{"12", "Export last result: choose txt, md, json, csv or html and an output file (blank = print to screen)."},
	{"13", "Run demo: a synthetic photo, design mock-up and contract full of metadata."},
	{"14", "Self-test: parsers, scrubbers and fuzzing checks."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "Most social networks strip metadata, but e-mail, chat apps that send \"files\", cloud links and websites usually do not. Scrub before sharing."},
	{"*", "Colour profiles (ICC) are kept by default so colours stay correct. Use --strip-icc on the command line to remove them too."},
	{"*", "--in-place replaces the original (atomic). Keep a backup if you may need the metadata later."},
}

func owlHelpCLI() { usage() }
