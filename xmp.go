package main

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"regexp"
	"strings"
)

// ====================================================================
//  XMP + IPTC
// ====================================================================

var xmpPrefix = map[string]string{
	"http://purl.org/dc/elements/1.1/": "dc", "http://ns.adobe.com/xap/1.0/": "xmp",
	"http://ns.adobe.com/xap/1.0/mm/": "xmpMM", "http://ns.adobe.com/photoshop/1.0/": "photoshop",
	"http://ns.adobe.com/exif/1.0/": "exif", "http://ns.adobe.com/tiff/1.0/": "tiff",
	"http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/": "Iptc4xmpCore", "http://ns.adobe.com/exif/1.0/aux/": "aux",
	"http://ns.adobe.com/xap/1.0/sType/ResourceEvent#": "stEvt", "http://ns.adobe.com/pdf/1.3/": "pdf",
	"http://ns.adobe.com/camera-raw-settings/1.0/": "crs", "http://ns.adobe.com/xap/1.0/rights/": "xmpRights",
	"http://ns.google.com/photos/1.0/panorama/": "GPano", "http://ns.adobe.com/xap/1.0/sType/ResourceRef#": "stRef",
	"http://ns.adobe.com/lightroom/1.0/": "lr", "http://ns.microsoft.com/photo/1.0/": "MicrosoftPhoto",
	"http://ns.adobe.com/exif/1.0/exifEX/": "exifEX", "http://www.w3.org/1999/02/22-rdf-syntax-ns#": "rdf",
	"adobe:ns:meta/": "x", "http://ns.adobe.com/xmp/1.0/DynamicMedia/": "xmpDM",
	"http://iptc.org/std/Iptc4xmpExt/2008-02-29/": "Iptc4xmpExt",
}

func xmpName(n xml.Name) string {
	p, ok := xmpPrefix[n.Space]
	if !ok {
		p = n.Space
		if i := strings.LastIndexAny(p, "/#"); i >= 0 && i < len(p)-1 {
			p = p[i+1:]
		}
	}
	if p == "" {
		return n.Local
	}
	return p + ":" + n.Local
}

// addXMP flattens an XMP packet into properties: attributes of rdf:Description
// and leaf element text (rdf:li values are attributed to their property).
func (m *Meta) addXMP(packet []byte) {
	if i := bytes.Index(packet, []byte("<x:xmpmeta")); i > 0 {
		packet = packet[i:]
	} else if i := bytes.Index(packet, []byte("<rdf:RDF")); i > 0 {
		packet = packet[i:]
	}
	if j := bytes.LastIndex(packet, []byte("</x:xmpmeta>")); j > 0 {
		packet = packet[:j+len("</x:xmpmeta>")]
	}
	dec := xml.NewDecoder(bytes.NewReader(packet))
	dec.Strict = false
	var stack []string
	history := 0
	count := 0
	for count < 3000 {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := xmpName(t.Name)
			stack = append(stack, n)
			if n == "stEvt:action" { // one per editing event, as attribute or element
				history++
			}
			for _, a := range t.Attr {
				an := xmpName(a.Name)
				if strings.HasPrefix(an, "xmlns") || an == "rdf:about" || an == "rdf:parseType" || a.Name.Space == "xmlns" ||
					strings.HasPrefix(an, "x:") || an == "xml:lang" {
					continue
				}
				m.add("XMP", "", an, a.Value)
				count++
				if an == "stEvt:action" {
					history++
				}
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			v := strings.TrimSpace(string(t))
			if v == "" || len(stack) == 0 {
				continue
			}
			prop := ""
			for i := len(stack) - 1; i >= 0; i-- {
				if !strings.HasPrefix(stack[i], "rdf:") {
					prop = stack[i]
					break
				}
			}
			if prop != "" && !strings.HasPrefix(prop, "x:") {
				m.add("XMP", "", prop, v)
				count++
			}
		}
	}
	if history > 0 {
		m.add("XMP", "", "xmpMM:History", fmt.Sprintf("%d editing event(s)", history))
	}
}

// ---- OOXML / ODF ----

var (
	reXMLAuthor = regexp.MustCompile(`\b(?:w:author|author|w15:author)="([^"]+)"`)
	reXMLElem   = regexp.MustCompile(`(?s)<([A-Za-z0-9]+:)?(creator|lastModifiedBy|Company|Manager|Template|Application|AppVersion|TotalTime|Revision|revision|initial-creator|generator|editing-duration|editing-cycles|creation-date|created|modified|lastPrinted|HyperlinkBase|print-date|printed-by|title|subject|keywords|description|category)(?:\s[^>]*)?>([^<]*)</`)
	reAuthorEl  = regexp.MustCompile(`<author>([^<]+)</author>`)
	reCmtAuthor = regexp.MustCompile(`<p:cmAuthor[^>]*\bname="([^"]+)"`)
)

func xmlUnescape(s string) string {
	r := strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'")
	return r.Replace(s)
}
