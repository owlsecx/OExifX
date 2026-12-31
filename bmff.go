package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ====================================================================
//  ISO-BMFF: MP4 / MOV / M4A / 3GP / HEIC / AVIF
// ====================================================================

type bmffBox struct {
	typ        string
	start, end int // whole box
	body       int // payload start (after header / full-box fields handled by caller)
	path       string
}

// bmffContainers: boxes whose payload is a list of child boxes.
var bmffContainers = map[string]bool{"moov": true, "trak": true, "mdia": true, "minf": true, "stbl": true, "udta": true,
	"edts": true, "dinf": true, "mvex": true, "moof": true, "traf": true, "ilst": true, "iprp": true, "ipco": true,
	"meco": true, "tref": true, "sinf": true, "schi": true, "gmhd": true}

// walkBMFF visits every box (depth-first). meta is a FullBox in ISO files
// but a plain container in QuickTime; both layouts are detected.
func walkBMFF(b []byte, start, end int, path string, depth int, visit func(bx bmffBox) bool) error {
	for i := start; i+8 <= end; {
		size := int64(binary.BigEndian.Uint32(b[i:]))
		typ := latin1(b[i+4 : i+8]) // QuickTime "©xyz" atoms use byte 0xA9
		hdr := 8
		switch size {
		case 1:
			if i+16 > end {
				return fmt.Errorf("box %q at %d: large size truncated", typ, i)
			}
			size, hdr = int64(binary.BigEndian.Uint64(b[i+8:])), 16
		case 0:
			size = int64(end - i)
		}
		if size < int64(hdr) || int64(i)+size > int64(end) {
			return fmt.Errorf("box %q at %d overruns its parent", typ, i)
		}
		bx := bmffBox{typ: typ, start: i, end: i + int(size), body: i + hdr, path: path + "/" + typ}
		descend := visit(bx)
		if descend && depth < 16 {
			cs := bx.body
			switch {
			case typ == "meta":
				// FullBox (ISO / HEIF) when the 4 bytes after the header are version/flags = 0
				// and the next thing is a box ("hdlr" usually); QuickTime meta has no such field.
				if cs+12 <= bx.end && binary.BigEndian.Uint32(b[cs:]) == 0 && isFourCC(b[cs+8:cs+12]) {
					cs += 4
				}
				if err := walkBMFF(b, cs, bx.end, bx.path, depth+1, visit); err != nil {
					return err
				}
			case typ == "iinf" || typ == "iref" || typ == "dref":
				// FullBox + entry count, then boxes
				skip := 4 + 2
				if typ == "iinf" && cs+4 <= bx.end && b[cs] > 0 {
					skip = 4 + 4
				}
				if typ == "dref" {
					skip = 8
				}
				if cs+skip <= bx.end {
					walkBMFF(b, cs+skip, bx.end, bx.path, depth+1, visit)
				}
			case bmffContainers[typ] || strings.HasSuffix(path, "/ilst"): // ilst items hold 'data' boxes
				if err := walkBMFF(b, cs, bx.end, bx.path, depth+1, visit); err != nil {
					return err
				}
			}
		}
		i = bx.end
	}
	return nil
}

func isFourCC(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return len(b) == 4
}

// mac epoch: seconds since 1904-01-01
func macTime(secs uint64) string {
	if secs == 0 {
		return ""
	}
	t := time.Date(1904, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(secs) * time.Second)
	if t.Year() < 1971 || t.Year() > 2100 {
		return ""
	}
	return t.Format("2006-01-02 15:04:05 UTC")
}

var qtTags = map[string]string{"©xyz": "GPSCoordinates", "©mak": "Make", "©mod": "Model", "©swr": "Software", "©day": "CreationDate",
	"©nam": "Title", "©ART": "Artist", "©cmt": "Comment", "©too": "Encoder", "©aut": "Author", "©cpy": "Copyright",
	"©des": "Description", "©inf": "Information", "©req": "Requirements", "©fmt": "Format", "©wrt": "Writer",
	"©enc": "EncodedBy", "©alb": "Album", "©gen": "Genre", "©dir": "Director", "©prd": "Producer", "©src": "Source"}

var appleKeys = map[string]string{
	"com.apple.quicktime.location.ISO6709": "GPSCoordinates", "com.apple.quicktime.make": "Make",
	"com.apple.quicktime.model": "Model", "com.apple.quicktime.software": "Software",
	"com.apple.quicktime.creationdate": "CreationDate", "com.apple.quicktime.location.accuracy.horizontal": "GPSHPositioningError",
	"com.apple.quicktime.author": "Author", "com.apple.quicktime.artist": "Artist", "com.apple.quicktime.comment": "Comment",
	"com.apple.quicktime.description": "Description", "com.apple.quicktime.title": "Title",
	"com.apple.quicktime.content.identifier": "ContentIdentifier", "com.android.version": "Software",
	"com.android.capture.fps": "CaptureFPS", "com.android.manufacturer": "Make", "com.android.model": "Model",
	// plain keys written by ffmpeg -movflags use_metadata_tags and others
	"make": "Make", "model": "Model", "artist": "Artist", "author": "Author", "comment": "Comment", "title": "Title",
	"encoder": "Encoder", "location": "GPSCoordinates", "location-eng": "GPSCoordinates", "description": "Description",
	"copyright": "Copyright", "creation_time": "CreationDate", "date": "CreationDate",
}

var reISO6709 = regexp.MustCompile(`^([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)?`)

// iso6709 parses "+37.3317-122.0302+012.345/" (degrees, decimal form).
func iso6709(s string) *GPSFix {
	m := reISO6709.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return nil
	}
	lat, _ := strconv.ParseFloat(m[1], 64)
	lon, _ := strconv.ParseFloat(m[2], 64)
	if math.Abs(lat) > 90 || math.Abs(lon) > 180 || lat == 0 && lon == 0 {
		return nil
	}
	g := &GPSFix{Lat: lat, Lon: lon}
	if m[3] != "" {
		a, _ := strconv.ParseFloat(m[3], 64)
		g.Alt = &a
	}
	return g
}

// dataValue decodes an ilst 'data' atom payload (type indicator + locale).
func dataValue(d []byte) string {
	if len(d) < 8 {
		return ""
	}
	typ := binary.BigEndian.Uint32(d) & 0xFFFFFF
	v := d[8:]
	switch typ {
	case 1, 4: // UTF-8
		return strings.ToValidUTF8(string(v), "?")
	case 2, 5: // UTF-16
		return utf16be(v)
	case 21, 22: // big-endian signed / unsigned int
		var n uint64
		for _, c := range v {
			n = n<<8 | uint64(c)
		}
		return strconv.FormatUint(n, 10)
	case 23:
		if len(v) == 4 {
			return fmtNum(float64(math.Float32frombits(binary.BigEndian.Uint32(v))))
		}
	case 13, 14:
		return fmt.Sprintf("(%s image)", humanBytes(len(v)))
	}
	return fmt.Sprintf("(%s binary)", humanBytes(len(v)))
}

var xmpUUID = []byte{0xBE, 0x7A, 0xCF, 0xCB, 0x97, 0xA9, 0x42, 0xE8, 0x9C, 0x71, 0x99, 0x94, 0x91, 0xE3, 0xAF, 0xAC}

// heifItem collects what iinf / iloc say about one item.
type heifItem struct {
	id      int
	typ     string // Exif | mime | hvc1 | …
	ctype   string // content type for mime items
	method  int    // 0 file offset, 1 idat
	extents [][2]int
}

func parseBMFF(b []byte, m *Meta) {
	if len(b) >= 12 && string(b[4:8]) == "ftyp" {
		brand := strings.TrimSpace(string(b[8:12]))
		m.add("BMFF", "ftyp", "MajorBrand", brand)
	}
	var keys []string // QuickTime mdta key table (1-based in ilst)
	items := map[int]*heifItem{}
	var idat []byte
	mdat := 0
	err := walkBMFF(b, 0, len(b), "", 0, func(bx bmffBox) bool {
		p := bx.body
		d := b[p:bx.end]
		switch bx.typ {
		case "mdat":
			mdat += bx.end - bx.start
			return false
		case "mvhd", "tkhd", "mdhd":
			if len(d) >= 12 && bx.typ == "mvhd" {
				var c, mo uint64
				if d[0] == 1 && len(d) >= 20 {
					c, mo = binary.BigEndian.Uint64(d[4:]), binary.BigEndian.Uint64(d[12:])
				} else {
					c, mo = uint64(binary.BigEndian.Uint32(d[4:])), uint64(binary.BigEndian.Uint32(d[8:]))
				}
				m.add("BMFF", "mvhd", "CreateDate", macTime(c))
				m.add("BMFF", "mvhd", "ModifyDate", macTime(mo))
			}
			if bx.typ == "tkhd" && len(d) >= 84 && m.Width == 0 {
				off := 76
				if d[0] == 1 {
					off = 88
				}
				if off+8 <= len(d) {
					w, h := binary.BigEndian.Uint32(d[off:])>>16, binary.BigEndian.Uint32(d[off+4:])>>16
					if w > 0 && h > 0 {
						m.Width, m.Height = int(w), int(h)
					}
				}
			}
		case "keys":
			if len(d) >= 8 {
				n := int(binary.BigEndian.Uint32(d[4:]))
				q := 8
				for k := 0; k < n && q+8 <= len(d); k++ {
					sz := int(binary.BigEndian.Uint32(d[q:]))
					if sz < 8 || q+sz > len(d) {
						break
					}
					keys = append(keys, string(d[q+8:q+sz]))
					q += sz
				}
			}
		case "data":
			parent := bx.path[:strings.LastIndex(bx.path, "/")]
			name := parent[strings.LastIndex(parent, "/")+1:]
			label := qtTags[name]
			if len(name) == 4 && label == "" {
				if idx := int(binary.BigEndian.Uint32([]byte(name))); idx >= 1 && idx <= len(keys) {
					k := keys[idx-1]
					label = appleKeys[k]
					if label == "" {
						label = k
					}
				} else {
					label = strings.TrimPrefix(name, "©")
				}
			}
			v := dataValue(d)
			m.add("QuickTime", name, label, v)
			if label == "GPSCoordinates" && m.GPS == nil {
				m.GPS = iso6709(v)
			}
		case "uuid":
			if len(d) >= 16 && bytes.Equal(d[:16], xmpUUID) {
				m.addXMP(d[16:])
			}
		case "XMP_":
			m.addXMP(d)
		case "infe":
			parseBMFFItems(bx, b, items)
		case "iloc":
			parseIloc(d, items)
		case "idat":
			idat = d
		case "ispe":
			if len(d) >= 12 && m.Width == 0 {
				m.Width, m.Height = int(binary.BigEndian.Uint32(d[4:])), int(binary.BigEndian.Uint32(d[8:]))
			}
		default:
			// classic QuickTime udta text atoms: ©xxx = len(2) lang(2) text
			if strings.HasPrefix(bx.typ, "©") && strings.Contains(bx.path, "/udta/") && !strings.Contains(bx.path, "/ilst/") && len(d) >= 4 {
				n := int(binary.BigEndian.Uint16(d))
				if 4+n <= len(d) && n > 0 && d[4] != 0 {
					v := strings.ToValidUTF8(string(d[4:4+n]), "?")
					label := qtTags[bx.typ]
					if label == "" {
						label = bx.typ
					}
					m.add("QuickTime", bx.typ, label, v)
					if label == "GPSCoordinates" && m.GPS == nil {
						m.GPS = iso6709(v)
					}
					return false
				}
			}
		}
		if bx.typ != "mdat" && bx.typ != "free" && bx.typ != "skip" && (bx.path == "/"+bx.typ || bx.typ == "udta" || bx.typ == "meta") {
			m.Blocks = append(m.Blocks, fmt.Sprintf("%s %s", strings.TrimPrefix(bx.path, "/"), humanBytes(bx.end-bx.start)))
		}
		return true
	})
	if err != nil {
		m.warn("%v", err)
	}
	if mdat > 0 {
		m.Blocks = append(m.Blocks, "mdat "+humanBytes(mdat))
	}
	// HEIF items: Exif and XMP
	for _, it := range items {
		data := itemData(b, idat, it)
		if data == nil {
			continue
		}
		switch {
		case it.typ == "Exif" && len(data) > 4:
			off := int(binary.BigEndian.Uint32(data))
			if 4+off < len(data) {
				t := data[4+off:]
				if bytes.HasPrefix(t, []byte("Exif\x00\x00")) {
					t = t[6:]
				}
				if err := parseTIFF(t, m); err != nil {
					m.warn("HEIF Exif: %v", err)
				}
			}
		case it.typ == "mime" && strings.Contains(it.ctype, "rdf+xml"):
			m.addXMP(data)
		}
	}
	m.Scrubbable = err == nil
}

// parseIloc reads ItemLocationBox versions 0–2.
func parseIloc(d []byte, items map[int]*heifItem) {
	if len(d) < 8 {
		return
	}
	ver := d[0]
	offSz, lenSz := int(d[4]>>4), int(d[4]&0xF)
	baseSz, idxSz := int(d[5]>>4), 0
	if ver == 1 || ver == 2 {
		idxSz = int(d[5] & 0xF)
	}
	q := 6
	rd := func(n int) (int, bool) {
		if n == 0 {
			return 0, true
		}
		if q+n > len(d) || n > 8 {
			return 0, false
		}
		var v uint64
		for _, c := range d[q : q+n] {
			v = v<<8 | uint64(c)
		}
		q += n
		return int(v), true
	}
	var count int
	var ok bool
	if ver < 2 {
		count, ok = rd(2)
	} else {
		count, ok = rd(4)
	}
	for i := 0; ok && i < count && i < 10000; i++ {
		var id, method, base, ext int
		if ver < 2 {
			id, ok = rd(2)
		} else {
			id, ok = rd(4)
		}
		if ver == 1 || ver == 2 {
			var cm int
			cm, ok = rd(2)
			method = cm & 0xF
		}
		rd(2) // data_reference_index
		base, _ = rd(baseSz)
		ext, ok = rd(2)
		it := items[id]
		if it == nil && ok { // iloc may precede iinf: merge by item id later
			it = &heifItem{id: id}
			items[id] = it
		}
		for e := 0; ok && e < ext; e++ {
			if idxSz > 0 {
				rd(idxSz)
			}
			o, ok1 := rd(offSz)
			l, ok2 := rd(lenSz)
			ok = ok1 && ok2
			if it != nil {
				it.method = method
				it.extents = append(it.extents, [2]int{base + o, l})
			}
		}
	}
}

func itemData(b, idat []byte, it *heifItem) []byte {
	src := b
	if it.method == 1 {
		src = idat
	} else if it.method != 0 {
		return nil
	}
	var out []byte
	for _, e := range it.extents {
		o, l := e[0], e[1]
		if l == 0 {
			l = len(src) - o
		}
		if o < 0 || l < 0 || o+l > len(src) || len(out)+l > 64<<20 {
			return nil
		}
		out = append(out, src[o:o+l]...)
	}
	return out
}

// scrubBMFF neutralises metadata in place so no box moves: chunk offsets
// (stco / co64) and HEIF item locations stay valid. udta / meta / XMP uuid
// boxes become 'free' boxes full of zeros, movie / track / media creation
// times are zeroed, and HEIF Exif / XMP items are overwritten with an empty
// TIFF / blank XMP of the same length.
func scrubBMFF(b []byte, m *Meta) (scrubResult, error) {
	out := append([]byte(nil), b...)
	var r scrubResult
	items := map[int]*heifItem{}
	var idatOff int
	isHEIF := false
	if len(b) >= 12 {
		switch string(b[8:12]) {
		case "heic", "heix", "mif1", "msf1", "avif", "heim", "heis", "hevc":
			isHEIF = true
		}
	}
	err := walkBMFF(b, 0, len(b), "", 0, func(bx bmffBox) bool {
		d := b[bx.body:bx.end]
		freeIt := func(what string) bool {
			copy(out[bx.start+4:bx.start+8], "free")
			for i := bx.body; i < bx.end; i++ {
				out[i] = 0
			}
			r.Removed = append(r.Removed, fmt.Sprintf("%s (%s)", what, humanBytes(bx.end-bx.start)))
			return false
		}
		switch {
		case bx.typ == "mdat":
			return false
		case bx.typ == "udta":
			return freeIt(strings.TrimPrefix(bx.path, "/") + " user data")
		case bx.typ == "meta" && !isHEIF:
			return freeIt(strings.TrimPrefix(bx.path, "/") + " metadata")
		case bx.typ == "uuid" && len(d) >= 16 && bytes.Equal(d[:16], xmpUUID):
			return freeIt("XMP uuid box")
		case bx.typ == "XMP_":
			return freeIt("XMP_ box")
		case bx.typ == "mvhd" || bx.typ == "tkhd" || bx.typ == "mdhd":
			if len(d) >= 12 {
				n := 8
				if d[0] == 1 {
					n = 16
				}
				if 4+n <= len(d) {
					for i := 0; i < n; i++ {
						out[bx.body+4+i] = 0
					}
					if bx.typ == "mvhd" {
						r.Removed = append(r.Removed, "creation / modification times (mvhd, tkhd, mdhd)")
					}
				}
			}
		case bx.typ == "infe" || bx.typ == "iloc":
			parseBMFFItems(bx, b, items)
		case bx.typ == "idat":
			idatOff = bx.body
		}
		return true
	})
	if err != nil {
		return r, err
	}
	for _, it := range items {
		if !(it.typ == "Exif" || it.typ == "mime" && strings.Contains(it.ctype, "rdf+xml")) {
			continue
		}
		base := 0
		if it.method == 1 {
			base = idatOff
		}
		for ei, e := range it.extents {
			o, l := base+e[0], e[1]
			if o < 0 || l <= 0 || o+l > len(out) {
				continue
			}
			r.blanked = append(r.blanked, [2]int{o, l})
			for i := o; i < o+l; i++ {
				out[i] = ' '
			}
			if it.typ == "mime" && ei == 0 {
				// a valid empty XMP packet, padded with spaces to the same length
				head := `<?xpacket begin="` + "\ufeff" + `" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"/></x:xmpmeta>`
				tail := `<?xpacket end="w"?>`
				if len(head)+len(tail) <= l {
					copy(out[o:], head)
					copy(out[o+l-len(tail):], tail)
				}
			}
			if it.typ == "Exif" && ei == 0 {
				// exif_tiff_header_offset = 0, then an empty little-endian TIFF
				empty := append([]byte{0, 0, 0, 0}, []byte("II*\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00")...)
				for i := 0; i < l; i++ {
					out[o+i] = 0
				}
				copy(out[o:], empty[:min(len(empty), l)])
			}
		}
		r.Removed = append(r.Removed, fmt.Sprintf("HEIF %s item #%d", it.typ, it.id))
	}
	r.Kept = append(r.Kept, "all boxes in place (renamed to 'free'), so media offsets stay valid")
	r.Out = out
	return r, nil
}

// parseBMFFItems feeds one infe / iloc box into the item table.
func parseBMFFItems(bx bmffBox, b []byte, items map[int]*heifItem) {
	d := b[bx.body:bx.end]
	if bx.typ == "iloc" {
		parseIloc(d, items)
		return
	}
	if len(d) >= 4 && d[0] >= 2 {
		q, id := 4, 0
		if d[0] == 2 && q+2 <= len(d) {
			id = int(binary.BigEndian.Uint16(d[q:]))
			q += 2
		} else if q+4 <= len(d) {
			id = int(binary.BigEndian.Uint32(d[q:]))
			q += 4
		}
		q += 2
		if q+4 <= len(d) {
			it := &heifItem{id: id, typ: string(d[q : q+4])}
			_, rest, _ := bytes.Cut(d[q+4:], []byte{0})
			ct, _, _ := bytes.Cut(rest, []byte{0})
			it.ctype = string(ct)
			if old := items[id]; old != nil {
				it.extents, it.method = old.extents, old.method
			}
			items[id] = it
		}
	}
}

// verifyBMFF: same size, same top-level box layout, byte-identical mdat.
// blanked are metadata item extents that may legitimately differ.
func verifyBMFF(orig, clean []byte, blanked [][2]int) (string, error) {
	if len(blanked) > 0 && len(orig) == len(clean) {
		o := append([]byte(nil), orig...)
		for _, x := range blanked {
			copy(o[x[0]:x[0]+x[1]], clean[x[0]:x[0]+x[1]])
		}
		orig = o
	}
	top := func(b []byte) ([][3]int, error) {
		var out [][3]int
		err := walkBMFF(b, 0, len(b), "", 0, func(bx bmffBox) bool {
			mdat := 0
			if bx.typ == "mdat" {
				mdat = 1
			}
			out = append(out, [3]int{bx.start, bx.end, mdat})
			return false
		})
		return out, err
	}
	ta, err := top(orig)
	if err != nil {
		return "", err
	}
	tb, err := top(clean)
	if err != nil {
		return "", fmt.Errorf("verification: %v", err)
	}
	if len(orig) != len(clean) || len(ta) != len(tb) {
		return "", errors.New("verification: container layout changed")
	}
	n := 0
	for i := range ta {
		if ta[i] != tb[i] {
			return "", errors.New("verification: container layout changed")
		}
		if ta[i][2] == 1 {
			n++
			if !bytes.Equal(orig[ta[i][0]:ta[i][1]], clean[ta[i][0]:ta[i][1]]) {
				return "", errors.New("verification: media data changed")
			}
		}
	}
	extra := ""
	if len(blanked) > 0 {
		extra = fmt.Sprintf(" outside %d blanked metadata item(s)", len(blanked))
	}
	return fmt.Sprintf("size and box layout unchanged, %d mdat payload(s) byte-identical%s", n, extra), nil
}
