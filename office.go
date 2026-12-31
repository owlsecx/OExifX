package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

func readZip(b []byte) (*zip.Reader, error) { return zip.NewReader(bytes.NewReader(b), int64(len(b))) }

func zipRead(f *zip.File, limit int64) []byte {
	rc, err := f.Open()
	if err != nil {
		return nil
	}
	defer rc.Close()
	d, _ := io.ReadAll(io.LimitReader(rc, limit))
	return d
}

// authorParts are document parts whose author attributes name real people.
func authorPart(n string) bool {
	return n == "word/document.xml" || n == "word/comments.xml" || n == "word/people.xml" ||
		strings.HasPrefix(n, "xl/comments") || strings.HasPrefix(n, "xl/threadedComments") ||
		n == "ppt/commentAuthors.xml" || n == "xl/persons/person.xml" || n == "word/commentsExtended.xml"
}

func parseOffice(b []byte, m *Meta) {
	zr, err := readZip(b)
	if err != nil {
		m.warn("zip: %v", err)
		return
	}
	authors := map[string]int{}
	for _, f := range zr.File {
		n := f.Name
		switch {
		case n == "docProps/core.xml" || n == "docProps/app.xml" || n == "meta.xml" || n == "docProps/custom.xml":
			d := zipRead(f, 4<<20)
			for _, mm := range reXMLElem.FindAllSubmatch(d, -1) {
				k := string(mm[2])
				m.add("Office", n, k, xmlUnescape(string(mm[3])))
			}
			if n == "docProps/custom.xml" {
				m.add("Office", n, "CustomProperties", fmt.Sprintf("%d propert(ies)", bytes.Count(d, []byte("<property "))))
			}
		case strings.HasPrefix(n, "docProps/thumbnail") || n == "Thumbnails/thumbnail.png":
			m.add("Office", n, "Thumbnail", humanBytes(int(f.UncompressedSize64)))
			m.thumb = zipRead(f, 8<<20)
		case authorPart(n):
			d := zipRead(f, 64<<20)
			for _, mm := range reXMLAuthor.FindAllSubmatch(d, -1) {
				authors[xmlUnescape(string(mm[1]))]++
			}
			for _, mm := range reAuthorEl.FindAllSubmatch(d, -1) {
				authors[xmlUnescape(string(mm[1]))]++
			}
			for _, mm := range reCmtAuthor.FindAllSubmatch(d, -1) {
				authors[xmlUnescape(string(mm[1]))]++
			}
		case n == "content.xml" && m.Format == "ODF":
			d := zipRead(f, 64<<20)
			for _, mm := range regexp.MustCompile(`<dc:creator>([^<]+)</dc:creator>`).FindAllSubmatch(d, -1) {
				authors[xmlUnescape(string(mm[1]))]++
			}
		}
	}
	var names []string
	for a, c := range authors {
		names = append(names, fmt.Sprintf("%s (%d)", a, c))
	}
	sort.Strings(names)
	if len(names) > 0 {
		m.add("Office", "revisions", "RevisionAndCommentAuthors", strings.Join(names, ", "))
	}
	m.Blocks = append(m.Blocks, fmt.Sprintf("%d zip entries", len(zr.File)))
	m.Scrubbable = true
}
