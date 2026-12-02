package main

import (
	"bytes"
	"encoding/binary"
	"sort"
)

// ====================================================================
//  DEMO + SELF-TEST (synthetic files built with real structures)
// ====================================================================

// tiffBuilder writes a little-endian or big-endian TIFF with IFD0, Exif
// and GPS sub-IFDs and an optional IFD1 thumbnail.
type tiffEntry struct {
	tag, typ uint16
	cnt      uint32
	data     []byte
}

func buildTIFF(bo binary.ByteOrder, ifd0, exif, gps []tiffEntry, thumb []byte) []byte {
	hdr := []byte("II*\x00")
	if bo == binary.BigEndian {
		hdr = []byte("MM\x00*")
	}
	var buf bytes.Buffer
	buf.Write(hdr)
	buf.Write(make([]byte, 4))
	sizeOf := func(es []tiffEntry) int { return 2 + 12*len(es) + 4 }
	// layout: IFD0, Exif, GPS, IFD1, then data
	if exif != nil {
		ifd0 = append(ifd0, tiffEntry{0x8769, 4, 1, nil})
	}
	if gps != nil {
		ifd0 = append(ifd0, tiffEntry{0x8825, 4, 1, nil})
	}
	var ifd1 []tiffEntry
	if thumb != nil {
		ifd1 = []tiffEntry{{0x0103, 3, 1, u16(bo, 6)}, {0x0201, 4, 1, nil}, {0x0202, 4, 1, u32(bo, uint32(len(thumb)))}}
	}
	sort.Slice(ifd0, func(i, j int) bool { return ifd0[i].tag < ifd0[j].tag })
	p0 := 8
	pe := p0 + sizeOf(ifd0)
	pg := pe
	if exif != nil {
		pg += sizeOf(exif)
	}
	p1 := pg
	if gps != nil {
		p1 += sizeOf(gps)
	}
	dataPos := p1
	if ifd1 != nil {
		dataPos += sizeOf(ifd1)
	}
	var data bytes.Buffer
	put := func(es []tiffEntry, next int) []byte {
		var o bytes.Buffer
		binary.Write(&o, bo, uint16(len(es)))
		for _, e := range es {
			if e.typ == 2 {
				e.cnt = uint32(len(e.data))
			}
			binary.Write(&o, bo, e.tag)
			binary.Write(&o, bo, e.typ)
			binary.Write(&o, bo, e.cnt)
			d := e.data
			switch e.tag {
			case 0x8769:
				d = u32(bo, uint32(pe))
			case 0x8825:
				d = u32(bo, uint32(pg))
			case 0x0201:
				d = u32(bo, uint32(dataPos+data.Len()))
				data.Write(thumb)
			}
			if len(d) <= 4 {
				o.Write(append(append([]byte(nil), d...), make([]byte, 4-len(d))...))
			} else {
				binary.Write(&o, bo, uint32(dataPos+data.Len()))
				data.Write(d)
				if data.Len()%2 == 1 {
					data.WriteByte(0)
				}
			}
		}
		binary.Write(&o, bo, uint32(next))
		return o.Bytes()
	}
	next0 := 0
	if ifd1 != nil {
		next0 = p1
	}
	buf.Write(put(ifd0, next0))
	if exif != nil {
		buf.Write(put(exif, 0))
	}
	if gps != nil {
		buf.Write(put(gps, 0))
	}
	if ifd1 != nil {
		buf.Write(put(ifd1, 0))
	}
	buf.Write(data.Bytes())
	out := buf.Bytes()
	bo.PutUint32(out[4:], uint32(p0))
	return out
}

func u16(bo binary.ByteOrder, v uint16) []byte { b := make([]byte, 2); bo.PutUint16(b, v); return b }

func u32(bo binary.ByteOrder, v uint32) []byte { b := make([]byte, 4); bo.PutUint32(b, v); return b }

func ascii(s string) []byte { return append([]byte(s), 0) }

func rats(bo binary.ByteOrder, vs ...[2]uint32) []byte {
	var o []byte
	for _, v := range vs {
		o = append(o, u32(bo, v[0])...)
		o = append(o, u32(bo, v[1])...)
	}
	return o
}
