package main

import (
	"encoding/binary"
	"fmt"
	"strings"
)

var iptcNames = map[byte]string{5: "ObjectName", 25: "Keywords", 55: "DateCreated", 60: "TimeCreated", 80: "By-line",
	85: "By-lineTitle", 90: "City", 92: "Sub-location", 95: "Province-State", 101: "Country", 103: "OriginalTransmissionReference",
	105: "Headline", 110: "Credit", 115: "Source", 116: "CopyrightNotice", 118: "Contact", 120: "Caption-Abstract",
	122: "Writer-Editor", 62: "DigitalCreationDate", 65: "OriginatingProgram", 70: "ProgramVersion"}

func parseIPTC(d []byte, m *Meta) {
	for i := 0; i+5 <= len(d); {
		if d[i] != 0x1C {
			i++
			continue
		}
		rec, ds, n := d[i+1], d[i+2], int(binary.BigEndian.Uint16(d[i+3:]))
		if n&0x8000 != 0 || i+5+n > len(d) {
			break
		}
		if rec == 2 {
			name := iptcNames[ds]
			if name == "" {
				name = fmt.Sprintf("2:%d", ds)
			}
			if ds != 0 {
				m.add("IPTC", fmt.Sprintf("2:%d", ds), name, strings.ToValidUTF8(string(d[i+5:i+5+n]), "?"))
			}
		}
		i += 5 + n
	}
}

// parsePhotoshopIRB walks 8BIM resources (APP13) for IPTC (0x0404) and XMP.
func parsePhotoshopIRB(d []byte, m *Meta) {
	for i := 0; i+12 <= len(d); {
		if string(d[i:i+4]) != "8BIM" {
			break
		}
		id := binary.BigEndian.Uint16(d[i+4:])
		nl := int(d[i+6])
		p := i + 7 + nl
		if (nl+1)%2 == 1 {
			p++
		}
		if p+4 > len(d) {
			break
		}
		sz := int(binary.BigEndian.Uint32(d[p:]))
		p += 4
		if sz < 0 || p+sz > len(d) {
			break
		}
		switch id {
		case 0x0404:
			parseIPTC(d[p:p+sz], m)
		case 0x0424:
			m.addXMP(d[p : p+sz])
		}
		i = p + sz
		if sz%2 == 1 {
			i++
		}
	}
}
