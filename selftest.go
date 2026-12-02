package main

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"math"
	"math/rand"
	"strconv"
	"strings"
)

// demoJPEG builds a real, decodable JPEG with Exif (GPS: Eiffel Tower),
// a serial number, XMP with a user path, IPTC city and a cropped thumbnail.
func demoJPEG(bo binary.ByteOrder) []byte {
	img := image.NewRGBA(image.Rect(0, 0, 64, 48))
	for y := 0; y < 48; y++ {
		for x := 0; x < 64; x++ {
			img.Pix[(y*64+x)*4], img.Pix[(y*64+x)*4+1], img.Pix[(y*64+x)*4+2], img.Pix[(y*64+x)*4+3] = uint8(x*4), uint8(y*5), 120, 255
		}
	}
	main := encodeJPEG(img)
	thumb := encodeJPEG(image.NewRGBA(image.Rect(0, 0, 16, 16))) // square: the original before a crop
	ifd0 := []tiffEntry{
		{0x010F, 2, 8, ascii("OWLCam")}, {0x0110, 2, 9, ascii("Hoot X1")}, {0x0112, 3, 1, u16(bo, 6)},
		{0x0131, 2, 13, ascii("PhotoTool 3")}, {0x013B, 2, 10, ascii("Jane Roe")},
	}
	exif := []tiffEntry{
		{0x9003, 2, 20, ascii("2026:10:30 09:41:00")}, {0x9011, 2, 7, ascii("+01:00")},
		{0xA431, 2, 11, ascii("SN-4471902")},
	}
	gps := []tiffEntry{
		{0x0001, 2, 2, ascii("N")}, {0x0002, 5, 3, rats(bo, [2]uint32{48, 1}, [2]uint32{51, 1}, [2]uint32{2976, 100})},
		{0x0003, 2, 2, ascii("E")}, {0x0004, 5, 3, rats(bo, [2]uint32{2, 1}, [2]uint32{17, 1}, [2]uint32{4020, 100})},
		{0x0005, 1, 1, []byte{0}}, {0x0006, 5, 1, rats(bo, [2]uint32{330, 1})},
	}
	tiff := buildTIFF(bo, ifd0, exif, gps, thumb)
	xmpPkt := `<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">` +
		`<rdf:Description xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/" xmlns:dc="http://purl.org/dc/elements/1.1/" xmp:CreatorTool="PhotoTool 3" xmpMM:DocumentID="xmp.did:4f1a">` +
		`<dc:creator><rdf:Seq><rdf:li>Jane Roe</rdf:li></rdf:Seq></dc:creator><xmpMM:History><rdf:Seq><rdf:li xmlns:stEvt="http://ns.adobe.com/xap/1.0/sType/ResourceEvent#" stEvt:action="saved" stEvt:instanceID="xmp.iid:1"/>` +
		`<rdf:li xmlns:stEvt="http://ns.adobe.com/xap/1.0/sType/ResourceEvent#" stEvt:action="derived" stEvt:parameters="from C:\Users\jroe\Desktop\IMG_0042.CR2"/></rdf:Seq></xmpMM:History>` +
		`</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>`
	iptc := []byte{0x1C, 2, 90, 0, 5}
	iptc = append(iptc, "Paris"...)
	irb := append([]byte("Photoshop 3.0\x008BIM\x04\x04\x00\x00"), u32(binary.BigEndian, uint32(len(iptc)))...)
	irb = append(irb, iptc...)
	if len(iptc)%2 == 1 {
		irb = append(irb, 0)
	}
	seg := func(mk byte, d []byte) []byte {
		return append([]byte{0xFF, mk, byte((len(d) + 2) >> 8), byte(len(d) + 2)}, d...)
	}
	out := []byte{0xFF, 0xD8}
	out = append(out, seg(0xE1, append([]byte("Exif\x00\x00"), tiff...))...)
	out = append(out, seg(0xE1, append([]byte("http://ns.adobe.com/xap/1.0/\x00"), xmpPkt...))...)
	out = append(out, seg(0xED, irb)...)
	out = append(out, seg(0xFE, []byte("internal draft — do not publish"))...)
	return append(out, main[2:]...) // main JPEG without its SOI
}

func encodeJPEG(img image.Image) []byte {
	var b bytes.Buffer
	jpeg.Encode(&b, img, &jpeg.Options{Quality: 90})
	return b.Bytes()
}

func encodePNG(img image.Image) []byte {
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}

func demoPNG() []byte {
	img := image.NewNRGBA(image.Rect(0, 0, 8, 8))
	for i := range img.Pix {
		img.Pix[i] = uint8(i * 7)
	}
	raw := encodePNG(img)
	cs, _ := pngChunks(raw)
	out := append([]byte(nil), raw[:8]...)
	for _, c := range cs {
		out = append(out, raw[c.start:c.end]...)
		if c.typ == "IHDR" {
			out = append(out, pngChunkBytes("tEXt", []byte("Author\x00Jane Roe"))...)
			var z bytes.Buffer
			zw := zlib.NewWriter(&z)
			zw.Write([]byte("saved from /home/jroe/projects/secret-launch/mock.png"))
			zw.Close()
			out = append(out, pngChunkBytes("iTXt", append([]byte("Comment\x00\x01\x00en\x00\x00"), z.Bytes()...))...)
			out = append(out, pngChunkBytes("tIME", []byte{0x07, 0xEA, 10, 30, 9, 41, 0})...)
		}
	}
	return out
}

func demoDOCX() []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(n, s string) { w, _ := zw.Create(n); w.Write([]byte(s)) }
	add("[Content_Types].xml", `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>`)
	add("docProps/core.xml", `<?xml version="1.0"?><cp:coreProperties xmlns:cp="x" xmlns:dc="y"><dc:creator>Jane Roe</dc:creator><cp:lastModifiedBy>j.roe@example.com</cp:lastModifiedBy><cp:revision>14</cp:revision><dcterms:created>2026-10-01T08:00:00Z</dcterms:created></cp:coreProperties>`)
	add("docProps/app.xml", `<?xml version="1.0"?><Properties><Template>C:\Users\jroe\AppData\Roaming\Microsoft\Templates\Normal.dotm</Template><Company>Acme Corp</Company><Application>Microsoft Office Word</Application><TotalTime>412</TotalTime></Properties>`)
	add("word/document.xml", `<w:document><w:body><w:p><w:ins w:id="1" w:author="Legal Reviewer" w:date="2026-10-02T10:00:00Z"><w:r><w:t>new clause</w:t></w:r></w:ins></w:p></w:body></w:document>`)
	add("word/comments.xml", `<w:comments><w:comment w:id="0" w:author="John Smith" w:initials="JS"><w:p><w:r><w:t>remove before sending</w:t></w:r></w:p></w:comment></w:comments>`)
	zw.Close()
	return buf.Bytes()
}

func runDemo() []*Meta {
	var ms []*Meta
	for _, x := range []struct {
		name string
		data []byte
	}{{"demo-photo.jpg", demoJPEG(binary.LittleEndian)}, {"demo-mockup.png", demoPNG()}, {"demo-contract.docx", demoDOCX()}} {
		ms = append(ms, readMeta(x.name, x.data))
	}
	return ms
}

func runSelfTest() int {
	var rows [][]string
	fail, total := 0, 0
	check := func(name, expect, got string, ok bool) {
		total++
		res := col("PASS", GRN+B)
		if !ok {
			res = col("FAIL", R+B)
			fail++
		}
		rows = append(rows, []string{trunc(name, 36), trunc(expect, 26), trunc(got, 30), res})
	}
	has := func(m *Meta, id string) bool {
		for _, f := range m.Findings {
			if f.RuleID == id {
				return true
			}
		}
		return false
	}
	for _, bo := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		b := demoJPEG(bo)
		m := readMeta("t.jpg", b)
		lat, lon := 0.0, 0.0
		if m.GPS != nil {
			lat, lon = m.GPS.Lat, m.GPS.Lon
		}
		tag := "II"
		if bo == binary.BigEndian {
			tag = "MM"
		}
		check("JPEG/"+tag+": GPS decoded (Eiffel Tower)", "48.858267, 2.294500", fmt.Sprintf("%.6f, %.6f", lat, lon),
			math.Abs(lat-48.858267) < 1e-5 && math.Abs(lon-2.2945) < 1e-5 && m.GPS.Alt != nil && *m.GPS.Alt == 330)
		check("JPEG/"+tag+": serial, person, path, place", "4 rules", fmt.Sprint(has(m, "META-SERIAL"), has(m, "META-PERSON"), has(m, "META-PATH"), has(m, "META-PLACE")),
			has(m, "META-SERIAL") && has(m, "META-PERSON") && has(m, "META-PATH") && has(m, "META-PLACE"))
	}
	b := demoJPEG(binary.LittleEndian)
	m := readMeta("t.jpg", b)
	check("XMP history (2 events) + comment + crop", "HISTORY COMMENT MISMATCH", fmt.Sprint(m.get("xmpMM:History"), has(m, "META-COMMENT"), has(m, "META-THUMB-MISMATCH")),
		m.get("xmpMM:History") == "2 editing event(s)" && has(m, "META-COMMENT") && has(m, "META-THUMB-MISMATCH"))
	r, err := scrub(b, m)
	after := readMeta("c.jpg", r.Out)
	check("JPEG scrub: nothing left, pixels same", "0 findings", fmt.Sprint(len(after.Findings), err), err == nil && len(after.Findings) == 0 &&
		strings.Contains(r.Verified, "pixels identical"))
	o := after.nums["IFD0:0x0112"]
	check("JPEG scrub keeps orientation", "Orientation=6", fmt.Sprint(o), len(o) == 1 && o[0] == 6)

	p := demoPNG()
	pm := readMeta("t.png", p)
	check("PNG tEXt + compressed iTXt + tIME", "PERSON PATH TIME", fmt.Sprint(has(pm, "META-PERSON"), has(pm, "META-PATH"), has(pm, "META-TIME")),
		has(pm, "META-PERSON") && has(pm, "META-PATH") && has(pm, "META-TIME"))
	pr, err := scrub(p, pm)
	pa := readMeta("c.png", pr.Out)
	check("PNG scrub: CRCs valid, IDAT same", "0 findings", fmt.Sprint(len(pa.Findings), err), err == nil && len(pa.Findings) == 0 && len(pa.Warnings) == 0)

	d := demoDOCX()
	dm := readMeta("t.docx", d)
	check("DOCX: creator, email, template path, authors", "4 rules", fmt.Sprint(has(dm, "META-PERSON"), has(dm, "META-CONTACT"), has(dm, "META-PATH"), has(dm, "META-REVISION-AUTHORS")),
		has(dm, "META-PERSON") && has(dm, "META-CONTACT") && has(dm, "META-PATH") && has(dm, "META-REVISION-AUTHORS") && has(dm, "META-COMPANY"))
	dr, err := scrub(d, dm)
	da := readMeta("c.docx", dr.Out)
	leftover := ""
	for _, f := range da.Findings {
		if sevRank[f.Severity] >= sevRank[SevMedium] && f.RuleID != "META-REVISION-AUTHORS" {
			leftover += f.RuleID + " "
		}
	}
	check("DOCX scrub: people + company gone", "only generic 'Author'", leftover+da.get("RevisionAndCommentAuthors"),
		err == nil && leftover == "" && !strings.Contains(da.get("RevisionAndCommentAuthors"), "Smith") && strings.Contains(dr.Verified, "zip valid"))

	// WebP: VP8X + EXIF + XMP → scrub flags + RIFF size
	tiff := buildTIFF(binary.LittleEndian, []tiffEntry{{0x013B, 2, 4, ascii("Bob")}}, nil, nil, nil)
	wp := []byte("RIFF\x00\x00\x00\x00WEBP")
	ch := func(id string, d []byte) []byte {
		c := append([]byte(id), u32(binary.LittleEndian, uint32(len(d)))...)
		c = append(c, d...)
		if len(d)%2 == 1 {
			c = append(c, 0)
		}
		return c
	}
	wp = append(wp, ch("VP8X", []byte{0x0C, 0, 0, 0, 7, 0, 0, 7, 0, 0})...)
	wp = append(wp, ch("VP8L", []byte{0x2F, 7, 0xC0, 0xF7, 0, 0, 0})...)
	wp = append(wp, ch("EXIF", tiff)...)
	wp = append(wp, ch("XMP ", []byte(`<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Bob</dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>`))...)
	binary.LittleEndian.PutUint32(wp[4:], uint32(len(wp)-8))
	wm := readMeta("t.webp", wp)
	wr, err := scrub(wp, wm)
	wa := readMeta("c.webp", wr.Out)
	check("WebP EXIF+XMP scrub, flags + size", "flags 0x00, 0 tags", fmt.Sprintf("0x%02X %d", wr.Out[20], len(wa.Tags)),
		err == nil && has(wm, "META-PERSON") && len(wa.Tags) == 0 && wr.Out[20] == 0 && int(binary.LittleEndian.Uint32(wr.Out[4:])) == len(wr.Out)-8)

	// PDF Info dict (literal + UTF-16 hex) + incremental update
	pdf := []byte("%PDF-1.4\n1 0 obj\n<< /Author (Jane \\(J.\\) Roe) /Producer <FEFF004F0057004C> /CreationDate (D:20261030094100+01'00') >>\nendobj\ntrailer\n<< /Info 1 0 R >>\n%%EOF\n2 0 obj\n<<>>\nendobj\n%%EOF\n")
	fm := readMeta("t.pdf", pdf)
	check("PDF Info strings + revisions", "Jane (J.) Roe · OWL", fm.get("Author")+" · "+fm.get("Producer"),
		fm.get("Author") == "Jane (J.) Roe" && fm.get("Producer") == "OWL" && has(fm, "META-PDF-REVISIONS") && strings.HasPrefix(fm.get("CreationDate"), "2026-10-30 09:41:00 +01:00"))
	_, err = scrub(pdf, fm)
	check("PDF scrub refused with a reason", "error", fmt.Sprint(err != nil), err != nil)

	// robustness: random corruption must never panic or hang
	rng := rand.New(rand.NewSource(3))
	crashes := 0
	for i := 0; i < 400; i++ {
		src := [][]byte{b, p, d, wp, pdf}[i%5]
		c := append([]byte(nil), src...)
		for k := 0; k < 1+rng.Intn(12); k++ {
			c[rng.Intn(len(c))] = byte(rng.Intn(256))
		}
		if rng.Intn(4) == 0 {
			c = c[:rng.Intn(len(c))+1]
		}
		func() {
			defer func() {
				if recover() != nil {
					crashes++
				}
			}()
			mm := readMeta("fuzz", c)
			if mm.Scrubbable {
				scrub(c, mm)
			}
		}()
	}
	check("400 corrupted files: no crash", "0 panics", strconv.Itoa(crashes), crashes == 0)
	selfTestExtras(check, has)

	table([]string{"CASE", "EXPECT", "GOT", "RESULT"}, rows)
	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("self-test: %d/%d passed", total, total))
	} else {
		errMsg(fmt.Sprintf("self-test: %d/%d FAILED", fail, total))
	}
	return fail
}

// box builds one ISO-BMFF box.
func box(typ string, parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(8+len(body)))
	out = append(out, []byte(typ)...)
	return append(out, body...)
}

// demoMOV: an iPhone-style QuickTime file with udta ©xyz / ©mak and a
// meta/keys/ilst model entry; mdat holds stand-in media bytes.
func demoMOV() []byte {
	qt := func(typ, v string) []byte {
		return box(typ, binary.BigEndian.AppendUint16(nil, uint16(len(v))), []byte{0x15, 0xC7}, []byte(v))
	}
	data := func(v string) []byte { return box("data", []byte{0, 0, 0, 1, 0, 0, 0, 0}, []byte(v)) }
	mvhd := box("mvhd", []byte{0, 0, 0, 0}, binary.BigEndian.AppendUint32(nil, 3_844_663_260), binary.BigEndian.AppendUint32(nil, 3_844_663_260), make([]byte, 88))
	key := "com.apple.quicktime.model"
	keys := box("keys", []byte{0, 0, 0, 0}, binary.BigEndian.AppendUint32(nil, 1), binary.BigEndian.AppendUint32(nil, uint32(8+len(key))), []byte("mdta"), []byte(key))
	ilst := box("ilst", box(string([]byte{0, 0, 0, 1}), data("iPhone 15 Pro")))
	meta := box("meta", box("hdlr", make([]byte, 8), []byte("mdta"), make([]byte, 13)), keys, ilst)
	udta := box("udta", qt("\xa9xyz", "+48.8583+002.2945+035.000/"), qt("\xa9mak", "Apple"))
	moov := box("moov", mvhd, udta, meta)
	media := make([]byte, 4096)
	for i := range media {
		media[i] = byte(i * 31)
	}
	return append(append(box("ftyp", []byte("qt  \x00\x00\x00\x00qt  ")), moov...), box("mdat", media)...)
}

// demoHEIC: ftyp + meta(iinf with an Exif item, iloc pointing into mdat).
func demoHEIC() []byte {
	tiff := buildTIFF(binary.BigEndian, []tiffEntry{{0x010F, 2, 0, ascii("Apple")}, {0x013B, 2, 0, ascii("Jane Roe")}}, nil,
		[]tiffEntry{{0x0001, 2, 0, ascii("N")}, {0x0002, 5, 3, rats(binary.BigEndian, [2]uint32{48, 1}, [2]uint32{51, 1}, [2]uint32{2976, 100})},
			{0x0003, 2, 0, ascii("E")}, {0x0004, 5, 3, rats(binary.BigEndian, [2]uint32{2, 1}, [2]uint32{17, 1}, [2]uint32{4020, 100})}}, nil)
	exif := append([]byte{0, 0, 0, 6}, append([]byte("Exif\x00\x00"), tiff...)...)
	infe := box("infe", []byte{2, 0, 0, 0}, []byte{0, 1, 0, 0}, []byte("Exif"), []byte{0})
	iinf := box("iinf", []byte{0, 0, 0, 0}, []byte{0, 1}, infe)
	build := func(off int) []byte {
		// version 0, offset/length 4 bytes, no base offset: count, id, data_ref, extents, offset, length
		iloc := box("iloc", []byte{0, 0, 0, 0}, []byte{0x44, 0x00}, []byte{0, 1}, []byte{0, 1}, []byte{0, 0},
			[]byte{0, 1}, binary.BigEndian.AppendUint32(nil, uint32(off)), binary.BigEndian.AppendUint32(nil, uint32(len(exif))))
		meta := box("meta", []byte{0, 0, 0, 0}, box("hdlr", make([]byte, 8), []byte("pict"), make([]byte, 13)), iloc, iinf)
		return append(box("ftyp", []byte("heic\x00\x00\x00\x00mif1heic")), meta...)
	}
	head := build(0)
	pixels := bytes.Repeat([]byte{0xAB, 0xCD}, 512)
	off := len(head) + 8 + len(pixels)
	head = build(off)
	return append(head, box("mdat", pixels, exif)...)
}

// selfTestExtras covers video / HEIC, OSINT links, policies and compare.
func selfTestExtras(check func(name, expect, got string, ok bool), has func(*Meta, string) bool) {
	mov := demoMOV()
	m := readMeta("t.mov", mov)
	model := m.get("Model")
	check("MOV: ©xyz GPS, ©mak, keys/ilst model", "48.8583,2.2945 iPhone 15 Pro", fmt.Sprint(m.GPS, model),
		m.Format == "MOV" && m.GPS != nil && m.GPS.Lat == 48.8583 && model == "iPhone 15 Pro" && m.get("Make") == "Apple" &&
			strings.HasPrefix(m.get("CreateDate"), "2025-"))
	r, err := scrub(mov, m)
	after := readMeta("c.mov", r.Out)
	check("MOV scrub: same size, mdat intact, clean", "0 findings", fmt.Sprint(len(after.Findings), err),
		err == nil && len(r.Out) == len(mov) && len(after.Findings) == 0 && strings.Contains(r.Verified, "byte-identical"))
	h := demoHEIC()
	hm := readMeta("t.heic", h)
	check("HEIC: Exif item via iloc → GPS + person", "GPS PERSON", fmt.Sprint(hm.GPS, has(hm, "META-PERSON"), hm.Warnings),
		hm.Format == "HEIC" && hm.GPS != nil && math.Abs(hm.GPS.Lat-48.858267) < 1e-5 && has(hm, "META-PERSON"))
	hr, err := scrub(h, hm)
	ha := readMeta("c.heic", hr.Out)
	check("HEIC scrub: item blanked in place", "0 findings", fmt.Sprint(len(ha.Findings), err), err == nil && len(ha.Findings) == 0 && len(hr.Out) == len(h))

	// OSINT links: two photos share a body serial, two were taken ~40 m apart
	mk := func(path, serial string, lat float64, when string) *Meta {
		x := &Meta{Path: path, nums: map[string][]float64{}}
		x.add("Exif", "", "BodySerialNumber", serial)
		x.add("Exif", "", "DateTimeOriginal", when)
		x.add("IFD0", "", "Model", "X100V")
		x.GPS = &GPSFix{Lat: lat, Lon: 2.2945}
		return x
	}
	groups, tl := linkFiles([]*Meta{mk("a.jpg", "SN-1", 48.8583, "2026:10:30 09:00:00"), mk("b.jpg", "SN-1", 48.8586, "2026:10:30 10:00:00"),
		mk("c.jpg", "SN-9", 40.7, "2026:10:29 08:00:00")})
	kinds := map[string]int{}
	for _, g := range groups {
		kinds[g.Kind] = len(g.Files)
	}
	check("link: shared serial + place cluster", "serial 2, place 2, device 3", fmt.Sprint(kinds),
		kinds["serial"] == 2 && kinds["place"] == 2 && kinds["device"] == 3 && len(tl) == 3 && tl[0].File == "c.jpg")

	// policy: the demo photo fails the default policy; allow-value exempts an approved name
	demo := readMeta("demo.jpg", demoJPEG(binary.LittleEndian))
	p, _ := loadPolicy("default")
	vs := p.evaluate(demo)
	failGPS := false
	for _, v := range vs {
		if v.Rule == "META-GPS" && v.Level == "error" {
			failGPS = true
		}
	}
	check("policy default: GPS photo fails", "META-GPS error", fmt.Sprint(len(vs)), failGPS)
	p2, err := parsePolicy("deny META-PERSON\nallow-value Artist=^Jane Roe$\nallow-value dc:creator=^Jane Roe$\n", "t")
	vs2 := p2.evaluate(demo)
	check("policy allow-value exempts approved author", "0 violations", fmt.Sprint(len(vs2), err), err == nil && len(vs2) == 0)
	_, err = parsePolicy("deny META-NOPE\n", "t")
	check("policy rejects unknown rules", "error", fmt.Sprint(err != nil), err != nil)

	// compare original vs scrubbed
	sr, _ := scrub(demoJPEG(binary.LittleEndian), demo)
	cs, gone, added := compareMeta(demo, readMeta("clean.jpg", sr.Out))
	check("compare: scrub removed GPS / serial", "GPS, SERIAL gone", fmt.Sprint(len(cs), gone),
		len(cs) > 10 && slicesHas(gone, "META-GPS") && slicesHas(gone, "META-SERIAL") && len(added) == 0)
}
