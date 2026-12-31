package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// ====================================================================
//  POLICY (CI gate)
// ====================================================================

type policyRule struct {
	action string // deny | warn | allow
	rule   string // META-… or *
}

type policy struct {
	rules       []policyRule
	maxSev      string
	allowValues map[string]*regexp.Regexp // tag → allowed value pattern
	source      string
}

const defaultPolicyText = `# OExifX default publishing policy
deny META-GPS
deny META-SERIAL
deny META-PATH
deny META-THUMB-MISMATCH
deny META-CONTACT
deny META-REVISION-AUTHORS
warn META-PERSON
warn META-PLACE
warn META-HISTORY
warn META-THUMB
allow META-SOFTWARE
allow META-TIME
allow META-DEVICE
max-severity MEDIUM
`

func parsePolicy(text, source string) (*policy, error) {
	p := &policy{maxSev: SevCritical, allowValues: map[string]*regexp.Regexp{}, source: source}
	for n, ln := range strings.Split(text, "\n") {
		if i := strings.Index(ln, "#"); i >= 0 {
			ln = ln[:i]
		}
		f := strings.Fields(ln)
		if len(f) == 0 {
			continue
		}
		bad := func(msg string) error { return fmt.Errorf("%s line %d: %s", source, n+1, msg) }
		switch strings.ToLower(f[0]) {
		case "deny", "warn", "allow":
			if len(f) != 2 {
				return nil, bad(f[0] + " needs one rule id (META-… or *)")
			}
			r := strings.ToUpper(f[1])
			if _, ok := ruleByID[r]; !ok && r != "*" {
				return nil, bad("unknown rule " + f[1])
			}
			p.rules = append(p.rules, policyRule{strings.ToLower(f[0]), r})
		case "max-severity":
			if len(f) != 2 || sevRank[strings.ToUpper(f[1])] == 0 {
				return nil, bad("max-severity needs INFO|LOW|MEDIUM|HIGH|CRITICAL")
			}
			p.maxSev = strings.ToUpper(f[1])
		case "allow-value":
			k, v, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ln), f[0])), "=")
			if !ok {
				return nil, bad("allow-value needs TAG=REGEX")
			}
			re, err := regexp.Compile(strings.TrimSpace(v))
			if err != nil {
				return nil, bad(err.Error())
			}
			p.allowValues[strings.ToLower(strings.TrimSpace(k))] = re
		default:
			return nil, bad("unknown directive " + f[0])
		}
	}
	return p, nil
}

func loadPolicy(arg string) (*policy, error) {
	if arg == "default" {
		return parsePolicy(defaultPolicyText, "default policy")
	}
	data, err := os.ReadFile(arg)
	if err != nil {
		return nil, err
	}
	return parsePolicy(string(data), arg)
}

type violation struct {
	File    string `json:"file"`
	Rule    string `json:"rule"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// action returns the last matching rule's action (later lines win).
func (p *policy) action(rule string) string {
	a := ""
	for _, r := range p.rules {
		if r.rule == rule || r.rule == "*" {
			a = r.action
		}
	}
	return a
}

// evaluate a file: denied rules and anything above max-severity fail;
// "warn" rules are reported but do not fail. allow-value exempts findings
// whose evidence only consists of allowed TAG=value pairs.
func (p *policy) evaluate(m *Meta) []violation {
	var out []violation
	if m.Unknown {
		return []violation{{m.Path, "UNREADABLE", "error", "not a format this tool reads: nothing was checked"}}
	}
	for _, f := range m.all {
		if p.exempt(m, f) {
			continue
		}
		act := p.action(f.RuleID)
		switch {
		case act == "allow":
		case act == "deny":
			out = append(out, violation{m.Path, f.RuleID, "error", f.Title + ": " + f.Evidence})
		case act == "warn":
			out = append(out, violation{m.Path, f.RuleID, "warning", f.Title + ": " + f.Evidence})
		case sevRank[f.Severity] > sevRank[p.maxSev]:
			out = append(out, violation{m.Path, f.RuleID, "error", fmt.Sprintf("%s (%s > max-severity %s): %s", f.Title, f.Severity, p.maxSev, f.Evidence)})
		}
	}
	return out
}

// exempt: every piece of evidence is a TAG=value the policy allows.
func (p *policy) exempt(m *Meta, f Finding) bool {
	if len(p.allowValues) == 0 || len(f.parts) == 0 {
		return false
	}
	for _, part := range f.parts {
		allowed := false
		for _, t := range m.Tags {
			re := p.allowValues[strings.ToLower(t.Name)]
			if part == t.Name+"="+trunc(strings.ReplaceAll(t.Value, "\n", " "), 60) {
				if re == nil || !re.MatchString(t.Value) {
					return false
				}
				allowed = true
			}
		}
		if !allowed {
			return false
		}
	}
	return true
}

func printViolations(vs []violation, files int, format string) {
	switch format {
	case "github":
		for _, v := range vs {
			fmt.Printf("::%s file=%s,title=%s::%s\n", v.Level, v.File, v.Rule, strings.ReplaceAll(strings.ReplaceAll(v.Message, "%", "%25"), "\n", " "))
		}
		return
	case "plain":
		for _, v := range vs {
			fmt.Printf("%s: %s: %s: %s\n", v.File, v.Level, v.Rule, v.Message)
		}
		return
	}
	errs := 0
	for _, v := range vs {
		if v.Level == "error" {
			errs++
		}
	}
	if errs == 0 {
		okMsg(fmt.Sprintf("POLICY PASS — %d file(s), %d warning(s)", files, len(vs)))
	} else {
		errMsg(fmt.Sprintf("POLICY FAIL — %d violation(s), %d warning(s) in %d file(s)", errs, len(vs)-errs, files))
	}
	var rows [][]string
	for _, v := range vs {
		lv := col("WARN", YLW)
		if v.Level == "error" {
			lv = col("FAIL", R+B)
		}
		rows = append(rows, []string{lv, trunc(v.File, 36), v.Rule, trunc(v.Message, 60)})
	}
	if len(rows) > 0 {
		fmt.Println()
		table([]string{"", "FILE", "RULE", "WHY"}, rows)
	}
}
