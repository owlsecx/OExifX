package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ====================================================================
//  BATCH + OUTPUT
// ====================================================================

var mediaExt = set(".jpg", ".jpeg", ".jpe", ".png", ".webp", ".gif", ".tif", ".tiff", ".pdf", ".docx", ".xlsx", ".pptx",
	".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp", ".odg", ".heic", ".heif", ".dng", ".avif",
	".mp4", ".m4v", ".mov", ".m4a", ".3gp", ".qt")

// collect lists the files; skipClean leaves out the copies --scrub made before.
func collect(paths []string, skipClean bool) ([]string, []string) {
	var files, warns []string
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			warns = append(warns, err.Error())
			continue
		}
		if !fi.IsDir() {
			files = append(files, p)
			continue
		}
		filepath.WalkDir(p, func(q string, d fs.DirEntry, err error) error {
			if err != nil {
				warns = append(warns, err.Error())
				return nil
			}
			if d.IsDir() && q != p && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			if d.Type().IsRegular() && in(mediaExt, filepath.Ext(q)) && !(skipClean && strings.Contains(filepath.Base(q), ".clean.")) {
				files = append(files, q)
			}
			return nil
		})
	}
	return files, warns
}

const maxFile = 2 << 30 // videos are read whole; 2 GB cap

func loadMeta(p string) (*Meta, []byte, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return nil, nil, err
	}
	if fi.Size() > maxFile {
		return nil, nil, fmt.Errorf("%s: larger than %s — skipped", p, humanBytes(maxFile))
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, nil, err
	}
	return readMeta(p, b), b, nil
}
