package main

import (
	"fmt"
	"sort"
	"strings"
)

// ====================================================================
//  COMPARE two files' metadata
// ====================================================================

type metaChange struct {
	Key  string `json:"key"`
	Kind string `json:"kind"`
	Old  string `json:"old"`
	New  string `json:"new"`
}

func compareMeta(a, b *Meta) ([]metaChange, []string, []string) {
	key := func(t Tag) string { return t.Group + ":" + t.Name }
	ma, mb := map[string][]string{}, map[string][]string{}
	for _, t := range a.Tags {
		ma[key(t)] = append(ma[key(t)], t.Value)
	}
	for _, t := range b.Tags {
		mb[key(t)] = append(mb[key(t)], t.Value)
	}
	keys := map[string]bool{}
	for k := range ma {
		keys[k] = true
	}
	for k := range mb {
		keys[k] = true
	}
	var ks []string
	for k := range keys {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	var out []metaChange
	for _, k := range ks {
		va, vb := strings.Join(ma[k], " | "), strings.Join(mb[k], " | ")
		switch {
		case ma[k] == nil:
			out = append(out, metaChange{k, "added", "", vb})
		case mb[k] == nil:
			out = append(out, metaChange{k, "removed", va, ""})
		case va != vb:
			out = append(out, metaChange{k, "changed", va, vb})
		}
	}
	fa, fb := map[string]bool{}, map[string]bool{}
	for _, f := range a.Findings {
		fa[f.RuleID] = true
	}
	for _, f := range b.Findings {
		fb[f.RuleID] = true
	}
	var gone, added []string
	for _, r := range ruleCatalog {
		switch {
		case fa[r.ID] && !fb[r.ID]:
			gone = append(gone, r.ID)
		case fb[r.ID] && !fa[r.ID]:
			added = append(added, r.ID)
		}
	}
	return out, gone, added
}

func printCompare(a, b *Meta, cs []metaChange, gone, added []string) {
	ga, gb := a.Grade, b.Grade
	kv("A", fmt.Sprintf("%s · %s · %d tags · grade %s", a.Path, a.Format, len(a.Tags), gradeColor(ga)))
	kv("B", fmt.Sprintf("%s · %s · %d tags · grade %s", b.Path, b.Format, len(b.Tags), gradeColor(gb)))
	c := map[string]int{}
	for _, x := range cs {
		c[x.Kind]++
	}
	kv("Tags", fmt.Sprintf("%s · %s · %s", col(fmt.Sprintf("removed %d", c["removed"]), R), col(fmt.Sprintf("added %d", c["added"]), GRN), col(fmt.Sprintf("changed %d", c["changed"]), YLW)))
	if len(gone) > 0 {
		kv("Exposures gone", col(strings.Join(gone, ", "), GRN))
	}
	if len(added) > 0 {
		kv("New exposures", col(strings.Join(added, ", "), R+B))
	}
	fmt.Println()
	if len(cs) == 0 {
		okMsg("Metadata is identical.")
		return
	}
	var rows [][]string
	for _, x := range cs {
		mark := map[string]string{"added": col("+", GRN+B), "removed": col("-", R+B), "changed": col("~", YLW+B)}[x.Kind]
		rows = append(rows, []string{mark, trunc(x.Key, 34), trunc(strings.ReplaceAll(x.Old, "\n", " "), 34), trunc(strings.ReplaceAll(x.New, "\n", " "), 34)})
	}
	table([]string{"", "TAG", "A", "B"}, rows)
}
