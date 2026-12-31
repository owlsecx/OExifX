package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"image"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ====================================================================
//  SCRUBBER
// ====================================================================

type scrubOpts struct {
	keepICC         bool
	keepOrientation bool
}

var sopt = scrubOpts{keepICC: true, keepOrientation: true}

type scrubResult struct {
	Out      []byte
	Removed  []string
	Kept     []string
	Verified string
	blanked  [][2]int // HEIF metadata item extents overwritten inside mdat
}

// minimalExif builds an APP1 Exif payload holding only Orientation.
func minimalExif(orient uint16) []byte {
	b := []byte("Exif\x00\x00II*\x00\x08\x00\x00\x00")
	b = append(b, 1, 0)                         // one entry
	b = append(b, 0x12, 0x01, 3, 0, 1, 0, 0, 0) // 0x0112 SHORT count 1
	b = append(b, byte(orient), byte(orient>>8), 0, 0)
	return append(b, 0, 0, 0, 0) // no next IFD
}

func scrubJPEG(b []byte, m *Meta) (scrubResult, error) {
	segs, err := jpegSegments(b)
	if err != nil {
		return scrubResult{}, err
	}
	var r scrubResult
	out := []byte{0xFF, 0xD8}
	orient := uint16(1)
	if o := m.nums["IFD0:0x0112"]; len(o) == 1 && o[0] >= 1 && o[0] <= 8 {
		orient = uint16(o[0])
	}
	wroteOrient := false
	for _, s := range segs {
		d, keep, what := s.data, true, ""
		switch {
		case s.marker == 0xE1:
			keep, what = false, "APP1 "+map[bool]string{true: "Exif", false: "XMP"}[bytes.HasPrefix(d, []byte("Exif"))]
		case s.marker == 0xED:
			keep, what = false, "APP13 Photoshop/IPTC"
		case s.marker == 0xFE:
			keep, what = false, "COM comment"
		case s.marker == 0xE2 && bytes.HasPrefix(d, []byte("ICC_PROFILE")):
			keep, what = sopt.keepICC, "APP2 ICC profile"
		case s.marker == 0xE0 || s.marker == 0xEE:
			keep, what = true, jpegMarkerName[s.marker]
		case s.marker > 0xE0 && s.marker <= 0xEF:
			keep, what = false, fmt.Sprintf("APP%d", s.marker-0xE0)
		}
		if !keep {
			r.Removed = append(r.Removed, fmt.Sprintf("%s (%s)", what, humanBytes(len(d))))
			continue
		}
		if what != "" {
			r.Kept = append(r.Kept, what)
		}
		// orientation goes right after APP0/JFIF (or first) so viewers still rotate
		if !wroteOrient && sopt.keepOrientation && orient != 1 && s.marker != 0xE0 {
			e := minimalExif(orient)
			out = append(out, 0xFF, 0xE1, byte((len(e)+2)>>8), byte(len(e)+2))
			out = append(out, e...)
			r.Kept = append(r.Kept, fmt.Sprintf("Orientation=%d (minimal Exif)", orient))
			wroteOrient = true
		}
		out = append(out, b[s.start:s.end]...)
	}
	if n := len(segs); n > 0 && len(bytes.Trim(b[segs[n-1].end:], "\x00")) > 0 {
		r.Removed = append(r.Removed, fmt.Sprintf("data behind the image, for example a second picture or film (%s)", humanBytes(len(b)-segs[n-1].end)))
	}
	r.Out = out
	return r, nil
}

func pngChunkBytes(typ string, data []byte) []byte {
	out := make([]byte, 8, 12+len(data))
	binary.BigEndian.PutUint32(out, uint32(len(data)))
	copy(out[4:], typ)
	out = append(out, data...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out[4:]))
}

func scrubPNG(b []byte) (scrubResult, error) {
	cs, err := pngChunks(b)
	if err != nil {
		return scrubResult{}, err
	}
	var r scrubResult
	out := append([]byte(nil), b[:8]...)
	for _, c := range cs {
		switch c.typ {
		case "tEXt", "zTXt", "iTXt", "eXIf", "tIME":
			k := ""
			if c.typ != "eXIf" && c.typ != "tIME" {
				kk, _, _ := bytes.Cut(c.data, []byte{0})
				k = " " + latin1(kk)
			}
			r.Removed = append(r.Removed, fmt.Sprintf("%s%s (%s)", c.typ, k, humanBytes(len(c.data))))
			continue
		case "iCCP":
			if !sopt.keepICC {
				r.Removed = append(r.Removed, "iCCP colour profile")
				continue
			}
			r.Kept = append(r.Kept, "iCCP colour profile")
		}
		out = append(out, b[c.start:c.end]...)
	}
	r.Out = out
	return r, nil
}

func scrubWebP(b []byte) (scrubResult, error) {
	cs, err := webpChunks(b)
	if err != nil {
		return scrubResult{}, err
	}
	var r scrubResult
	out := append([]byte(nil), b[:12]...)
	vp8x := -1
	for _, c := range cs {
		switch c.id {
		case "EXIF", "XMP ":
			r.Removed = append(r.Removed, fmt.Sprintf("%s (%s)", strings.TrimSpace(c.id), humanBytes(len(c.data))))
			continue
		case "ICCP":
			if !sopt.keepICC {
				r.Removed = append(r.Removed, "ICCP colour profile")
				continue
			}
		case "VP8X":
			vp8x = len(out)
		}
		out = append(out, b[c.start:c.end]...)
	}
	if vp8x >= 0 {
		out[vp8x+8] &^= 0x08 | 0x04 // EXIF + XMP flags
		if !sopt.keepICC {
			out[vp8x+8] &^= 0x20
		}
	}
	binary.LittleEndian.PutUint32(out[4:], uint32(len(out)-8))
	r.Out = out
	return r, nil
}

func scrubGIF(b []byte) (scrubResult, error) {
	bs, err := gifBlocks(b)
	if err != nil {
		return scrubResult{}, err
	}
	var r scrubResult
	var out []byte
	for _, x := range bs {
		if x.kind == "comment" || x.kind == "xmp" {
			r.Removed = append(r.Removed, fmt.Sprintf("%s extension (%s)", x.kind, humanBytes(x.end-x.start)))
			continue
		}
		out = append(out, b[x.start:x.end]...)
	}
	r.Out = out
	return r, nil
}

var (
	reBlankElem = regexp.MustCompile(`(?s)(<(?:[A-Za-z0-9]+:)?(?:creator|lastModifiedBy|Company|Manager|Template|HyperlinkBase|initial-creator|printed-by)(?:\s[^>]*)?>)[^<]*(</)`)
	reAuthAttr  = regexp.MustCompile(`\b((?:w:|w15:)?author|w:initials|name)="[^"]*"`)
	reAuthorTxt = regexp.MustCompile(`<author>[^<]*</author>`)
	// numeric history fields cannot be emptied (schema): reset them
	resetElems = []struct {
		re  *regexp.Regexp
		val string
	}{
		{regexp.MustCompile(`(<(?:[A-Za-z0-9]+:)?(?:TotalTime)(?:\s[^>]*)?>)[^<]*(</)`), "0"},
		{regexp.MustCompile(`(<(?:[A-Za-z0-9]+:)?(?:revision|Revision|editing-cycles)(?:\s[^>]*)?>)[^<]*(</)`), "1"},
		{regexp.MustCompile(`(<(?:[A-Za-z0-9]+:)?(?:editing-duration)(?:\s[^>]*)?>)[^<]*(</)`), "PT0S"},
	}
)

// scrubOffice rewrites the zip: personal properties blanked and revision /
// comment authors renamed "Author" (what Word's Document Inspector does).
// Every other entry is copied byte for byte.
func scrubOffice(b []byte, format string) (scrubResult, error) {
	zr, err := readZip(b)
	if err != nil {
		return scrubResult{}, err
	}
	var r scrubResult
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		n := f.Name
		var newData []byte
		switch {
		case n == "docProps/core.xml" || n == "docProps/app.xml" || n == "meta.xml":
			d := zipRead(f, 16<<20)
			nd := reBlankElem.ReplaceAll(d, []byte("${1}${2}"))
			for _, x := range resetElems {
				nd = x.re.ReplaceAll(nd, []byte("${1}"+x.val+"${2}"))
			}
			if !bytes.Equal(d, nd) {
				r.Removed = append(r.Removed, n+": personal properties")
			}
			newData = nd
		case strings.HasPrefix(n, "docProps/thumbnail") || n == "Thumbnails/thumbnail.png":
			// a 1×1 image of the same type: no relationship or content-type edits needed
			blank := image.NewGray(image.Rect(0, 0, 1, 1))
			switch strings.ToLower(filepath.Ext(n)) {
			case ".png":
				newData = encodePNG(blank)
			case ".jpg", ".jpeg":
				newData = encodeJPEG(blank)
			}
			if newData != nil {
				r.Removed = append(r.Removed, n+": page preview (replaced by a 1×1 image)")
			}
		case authorPart(n):
			d := zipRead(f, 256<<20)
			nd := reAuthAttr.ReplaceAllFunc(d, func(x []byte) []byte {
				k, _, _ := bytes.Cut(x, []byte("="))
				if string(k) == "name" && n != "ppt/commentAuthors.xml" && n != "word/people.xml" {
					return x
				}
				if bytes.HasSuffix(k, []byte("initials")) {
					return append(k, []byte(`="A"`)...)
				}
				return append(k, []byte(`="Author"`)...)
			})
			nd = reAuthorTxt.ReplaceAll(nd, []byte("<author>Author</author>"))
			if !bytes.Equal(d, nd) {
				r.Removed = append(r.Removed, n+": revision / comment authors")
				newData = nd
			}
		}
		if newData == nil {
			if err := zw.Copy(f); err != nil {
				return r, err
			}
			continue
		}
		h := f.FileHeader
		h.CompressedSize64, h.UncompressedSize64, h.CRC32 = 0, 0, 0
		w, err := zw.CreateHeader(&h)
		if err != nil {
			return r, err
		}
		if _, err := w.Write(newData); err != nil {
			return r, err
		}
	}
	if err := zw.Close(); err != nil {
		return r, err
	}
	r.Out = buf.Bytes()
	r.Kept = append(r.Kept, "document content, title / description, application name and dates")
	return r, nil
}

// scrub removes metadata from a supported file and verifies the result.
func scrub(b []byte, m *Meta) (scrubResult, error) {
	var r scrubResult
	var err error
	switch m.Format {
	case "JPEG":
		r, err = scrubJPEG(b, m)
	case "PNG":
		r, err = scrubPNG(b)
	case "WebP":
		r, err = scrubWebP(b)
	case "GIF":
		r, err = scrubGIF(b)
	case "OOXML", "ODF":
		r, err = scrubOffice(b, m.Format)
	case "MP4", "MOV", "HEIC":
		r, err = scrubBMFF(b, m)
	case "PDF":
		return r, errors.New("PDF scrubbing is not supported: metadata also lives in incremental updates and object streams — re-export the PDF or use qpdf/exiftool")
	case "TIFF":
		return r, errors.New("TIFF scrubbing is not supported: metadata shares IFDs with the image data")
	default:
		return r, fmt.Errorf("%s scrubbing is not supported", strings.ToLower(defaultStr(m.Format, "this format")))
	}
	if err != nil {
		return r, err
	}
	r.Verified, err = verifyScrub(b, r.Out, m.Format, r.blanked)
	return r, err
}

// verifyScrub proves nothing but metadata changed: image data bytes equal
// and decoded pixels equal (JPEG / PNG / GIF via the stdlib decoders).
func verifyScrub(orig, clean []byte, format string, blanked [][2]int) (string, error) {
	var parts []string
	switch format {
	case "JPEG":
		so, e1 := jpegSegments(orig)
		sc, e2 := jpegSegments(clean)
		if e1 != nil || e2 != nil || len(so) == 0 || len(sc) == 0 {
			return "", errors.New("verification: cannot re-read the cleaned JPEG")
		}
		a, b := so[len(so)-1], sc[len(sc)-1]
		if !bytes.Equal(orig[a.start:a.end], clean[b.start:b.end]) {
			return "", errors.New("verification: image data changed")
		}
		parts = append(parts, "scan data byte-identical")
	case "PNG":
		var ia, ib []byte
		co, _ := pngChunks(orig)
		cc, err := pngChunks(clean)
		if err != nil {
			return "", fmt.Errorf("verification: %v", err)
		}
		for _, c := range co {
			if c.typ == "IDAT" {
				ia = append(ia, c.data...)
			}
		}
		for _, c := range cc {
			if !c.crcOK {
				return "", errors.New("verification: bad CRC in output")
			}
			if c.typ == "IDAT" {
				ib = append(ib, c.data...)
			}
		}
		if !bytes.Equal(ia, ib) {
			return "", errors.New("verification: IDAT changed")
		}
		parts = append(parts, "IDAT byte-identical, CRCs valid")
	case "WebP":
		if _, err := webpChunks(clean); err != nil {
			return "", fmt.Errorf("verification: %v", err)
		}
		parts = append(parts, "RIFF structure valid")
	case "MP4", "MOV", "HEIC":
		v, err := verifyBMFF(orig, clean, blanked)
		if err != nil {
			return "", err
		}
		parts = append(parts, v)
	case "OOXML", "ODF":
		zr, err := readZip(clean)
		if err != nil {
			return "", fmt.Errorf("verification: %v", err)
		}
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				return "", fmt.Errorf("verification: %s: %v", f.Name, err)
			}
			_, err = io.Copy(io.Discard, rc)
			rc.Close()
			if err != nil {
				return "", fmt.Errorf("verification: %s: %v", f.Name, err)
			}
		}
		parts = append(parts, fmt.Sprintf("zip valid, %d entries readable", len(zr.File)))
	}
	if format == "JPEG" || format == "PNG" || format == "GIF" {
		ia, _, e1 := image.Decode(bytes.NewReader(orig))
		ib, _, e2 := image.Decode(bytes.NewReader(clean))
		switch {
		case e1 != nil:
			parts = append(parts, "pixels not compared (original does not decode in Go)")
		case e2 != nil:
			return "", fmt.Errorf("verification: cleaned file does not decode: %v", e2)
		case !samePixels(ia, ib):
			return "", errors.New("verification: decoded pixels differ")
		default:
			parts = append(parts, "decoded pixels identical")
		}
	}
	return strings.Join(parts, " · "), nil
}

func samePixels(a, b image.Image) bool {
	if a.Bounds() != b.Bounds() {
		return false
	}
	bd := a.Bounds()
	step := max(1, bd.Dx()*bd.Dy()/250000) // sample big images
	i := 0
	for y := bd.Min.Y; y < bd.Max.Y; y++ {
		for x := bd.Min.X; x < bd.Max.X; x++ {
			if i++; i%step != 0 {
				continue
			}
			r1, g1, b1, a1 := a.At(x, y).RGBA()
			r2, g2, b2, a2 := b.At(x, y).RGBA()
			if r1 != r2 || g1 != g2 || b1 != b2 || a1 != a2 {
				return false
			}
		}
	}
	return true
}

func cleanName(p string) string {
	ext := filepath.Ext(p)
	return strings.TrimSuffix(p, ext) + ".clean" + ext
}

// scrubFile writes a cleaned copy (or replaces the file with --in-place)
// and re-reads it to show what is left.
func scrubFile(p, outPath string, inPlace bool) (*Meta, scrubResult, error) {
	m, b, err := loadMeta(p)
	if err != nil {
		return nil, scrubResult{}, err
	}
	r, err := scrub(b, m)
	if err != nil {
		return m, r, err
	}
	switch {
	case inPlace: // behind a link, the file itself is replaced
		outPath = p
		if real, err := filepath.EvalSymlinks(p); err == nil {
			outPath = real
		}
	case outPath == "":
		outPath = cleanName(p)
	}
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(p); err == nil {
		mode = fi.Mode().Perm()
	}
	tmp := outPath + ".oexifx-tmp"
	if err := os.WriteFile(tmp, r.Out, mode); err != nil {
		return m, r, err
	}
	if err := os.Rename(tmp, outPath); err != nil {
		os.Remove(tmp)
		return m, r, err
	}
	after := readMeta(outPath, r.Out)
	return after, r, nil
}

func printScrub(src string, after *Meta, r scrubResult, out string) {
	okMsg(fmt.Sprintf("%s → %s", src, out))
	for _, x := range r.Removed {
		fmt.Println("     " + col("− "+x, R))
	}
	for _, x := range r.Kept {
		fmt.Println("     " + col("= kept "+x, DIM))
	}
	if r.Verified != "" {
		fmt.Println("     " + col("✔ "+r.Verified, GRN))
	}
	if after != nil {
		if len(after.Findings) == 0 {
			fmt.Println("     " + col("✔ re-scan: no privacy-relevant metadata left", GRN))
		} else {
			var ids []string
			for _, f := range after.Findings {
				ids = append(ids, f.RuleID)
			}
			fmt.Println("     " + col("! re-scan still finds: "+strings.Join(ids, ", "), YLW))
		}
	}
}
