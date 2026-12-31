<h1 align="center">🦉 OExifX</h1>

<p align="center"><b>Metadata Reader &amp; Scrubber</b><br/>
EXIF · GPS · XMP · IPTC · PDF · Office · HEIC/MP4 · Scrub · Grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OExifX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Inspect and scrub only files you own or have permission
> to handle. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OExifX is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OExifX is an offline metadata reader and scrubber written in Go. It parses the
metadata hiding inside images, documents and media — EXIF, GPS, XMP, IPTC, ICC, PDF
and Office / OpenDocument properties, and the ISO-BMFF boxes in HEIC, MP4 and MOV —
and flags what leaks your privacy: GPS coordinates, device serials, owner names,
software and user paths. It can **scrub** a cleaned copy without re-encoding (and
verify the pixels are untouched), link files by shared serials, owners, document ids
and capture locations for OSINT, enforce a publishing policy in CI, and diff the
metadata of two files. Every file is graded and reports export as `txt`, Markdown,
JSON or CSV.

---

## 💭 Why I built this

Every photo and document you share carries a hidden second payload: where it was
taken, on what device, by whom, and sometimes the full path on the author's disk. I
kept reaching for three different tools — one to read EXIF, one to strip it, one to
check a folder before publishing — and none of them understood HEIC, Office *and*
PDF offline. I wanted a single static binary that reads all of it, tells me exactly
what would leak, and writes a clean copy without ever touching the pixels. That is
OExifX.

— Khaled.s.Haddad

---

## ✨ Features

- **Broad format support** — JPEG, PNG, WebP, GIF, TIFF, HEIC, MP4 / MOV, PDF, and
  DOCX / XLSX / PPTX / ODT / ODS / ODP
- **Metadata parsing** — EXIF, GPS, XMP, IPTC, ICC, Photoshop IRB, PDF info and
  Office / OpenDocument core properties
- **Privacy findings** — GPS fixes, device serials, owner / author names, software
  and user paths, graded A+ to F with exposure scoring
- **Scrubbing** — write a cleaned copy (or in place) **without re-encoding**, with a
  pixel-identical verification pass; optional ICC and orientation handling
- **OSINT linking** — correlate files by shared serials, owners, document ids,
  emails, user names and capture locations (≤ 250 m), plus a capture timeline
- **Publishing policy** — deny / warn / allow rules and max-severity gates for CI,
  with GitHub `::error` annotations
- **Compare** — show exactly what metadata changed between two files
- **GeoJSON export** and embedded-thumbnail extraction
- **Reports** as `txt`, `md`, `json`, `csv` or `html`
- **Interactive menu** with an in-app help page, a demo and a self-test
- Standard library only — no third-party modules, a single static binary
- **Second pictures and films** that phones store behind a JPEG are read and scrubbed too
- A file that is no known format gets no grade, and the policy gate fails when it cannot look

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OExifX` from the
[v2.0.0 release](https://github.com/owlsecx/OExifX/releases/tag/v2.0.0):

```bash
chmod +x OExifX
./OExifX
```

**From source:**

```bash
git clone https://github.com/owlsecx/OExifX.git
cd OExifX
go build -o OExifX .
./OExifX
# or install it into your Go bin directory:
go install github.com/owlsecx/OExifX@latest
```

---

## 🚀 Usage

Run `OExifX` with no arguments for the interactive menu, or give it files or folders:

```bash
# read the privacy findings in a photo
OExifX photo.jpg

# list every tag, not just findings
OExifX photo.heic --all

# scrub a cleaned copy (no re-encode, verified)
OExifX photo.jpg --scrub

# scrub a whole folder in place
OExifX ./to-publish --scrub --in-place

# export every GPS fix as GeoJSON
OExifX ./trip --geojson trip.geojson

# link a folder of files by serials, owners and places
OExifX ./evidence --link

# gate a folder in CI against a policy
OExifX ./assets --policy default --format github

# see what changed between two files
OExifX --compare before.jpg after.jpg

# see it work on synthetic files
OExifX --demo

# one self-contained page
OExifX ./trip --output trip.html
```

Run `OExifX --help` for every flag. Exit codes: `0` clean, `1` error, `3` HIGH exposure.

---

## 🗂️ Project layout

```
main.go        command-line entry point, flag handling and the run pipeline
ui.go          terminal colours, banner, prompts and tables
report.go      finding model, rule catalogue, grading and txt/md/json/csv export
meta.go        the core metadata model, GPS fixes and tag access
exif.go        TIFF / EXIF parsing (IFDs, GPS, user comments)
exifwrite.go   minimal TIFF/EXIF builder for scrubbed output
xmp.go         XMP packet parsing
iptc.go        IPTC and Photoshop IRB parsing
jpeg.go        JPEG segment parsing and format detection
png.go         PNG chunk and text parsing
webp.go        WebP (RIFF) parsing
gif.go         GIF block parsing
pdf.go         PDF info-dictionary parsing
office.go      DOCX / XLSX / PPTX / ODF property parsing
bmff.go        ISO-BMFF (HEIC / MP4 / MOV) parsing and scrubbing
analyze.go     privacy analysis, exposure scoring and boilerplate filtering
scrub.go       per-format scrubbing and pixel-identical verification
link.go        OSINT linking and capture timeline
policy.go      publishing-policy rules and evaluation
compare.go     metadata diff between two files
collect.go     folder walking and metadata loading
tui.go         interactive menu and screens
help.go        in-app help pages
selftest.go    synthetic sample builders, demo and self-tests
html.go         parts of the HTML page
report_html.go  HTML report and output formats
```

---

## 🔍 Transparency

OExifX is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It never contacts the network and uses only the Go standard library; it reads the
files you give it and writes a cleaned copy or a report only when you ask. Scrubbing
verifies the pixels are unchanged before replacing anything. Verify it yourself —
read `scrub.go` and `analyze.go`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OExifX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
