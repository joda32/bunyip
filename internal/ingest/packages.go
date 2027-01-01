package ingest

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"

	"bunyip/internal/matcher"
)

// PackageDep is one observed package dependency to assess against osv_packages.
type PackageDep struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version,omitempty"`
}

// PackageReport is the output of `bunyip ingest --from packages|sbom`.
type PackageReport struct {
	Summary  PackageSummary          `json:"summary"`
	Packages []matcher.PackageResult `json:"packages"`
}

type PackageSummary struct {
	PackagesChecked    int `json:"packages_checked"`
	VulnerablePackages int `json:"vulnerable_packages"`
	VersionMatches     int `json:"version_matches"`
	Undetermined       int `json:"undetermined"`
	KnownExploited     int `json:"known_exploited"`
}

// ParsePackages parses common dependency manifests, CycloneDX JSON SBOMs, or
// generic JSONL dependency lists into PackageDep items.
func ParsePackages(r io.Reader) ([]PackageDep, error) {
	data, err := io.ReadAll(io.LimitReader(r, 32<<20))
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, nil
	}

	var deps []PackageDep
	switch {
	case strings.HasPrefix(trimmed, "{"):
		// Could be JSON object (CycloneDX, package.json, package-lock.json, composer.lock)
		// OR JSONL (one {"ecosystem":...} per line).
		var obj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
			deps = parsePackageJSONObject(obj)
		} else {
			deps, err = parsePackageJSONL(trimmed)
			if err != nil {
				return nil, err
			}
		}
	case strings.HasPrefix(trimmed, "["):
		var arr []PackageDep
		if err := json.Unmarshal([]byte(trimmed), &arr); err != nil {
			return nil, fmt.Errorf("invalid packages json array: %w", err)
		}
		deps = arr
	case strings.Contains(trimmed, "module ") && strings.Contains(trimmed, "go "):
		deps = parseGoMod(trimmed)
	default:
		deps = parseRequirementsTxt(trimmed)
	}

	// Deduplicate deterministically.
	seen := map[[3]string]bool{}
	var out []PackageDep
	for _, d := range deps {
		d.Ecosystem = strings.ToLower(strings.TrimSpace(d.Ecosystem))
		d.Package = strings.ToLower(strings.TrimSpace(d.Package))
		d.Version = strings.TrimSpace(d.Version)
		if d.Ecosystem == "" || d.Package == "" {
			continue
		}
		k := [3]string{d.Ecosystem, d.Package, d.Version}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		return out[i].Version < out[j].Version
	})
	return out, nil
}

func parsePackageJSONObject(obj map[string]json.RawMessage) []PackageDep {
	// 1. Single generic JSON object {"ecosystem":"npm","package":"lodash","version":"4.17.20"}
	if _, hasEco := obj["ecosystem"]; hasEco {
		if _, hasPkg := obj["package"]; hasPkg {
			var d PackageDep
			raw, _ := json.Marshal(obj)
			if json.Unmarshal(raw, &d) == nil {
				return []PackageDep{d}
			}
		}
	}
	// 2. CycloneDX JSON SBOM
	if rawFmt, ok := obj["bomFormat"]; ok && strings.Contains(string(rawFmt), "CycloneDX") {
		var comps []struct {
			Purl    string `json:"purl"`
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(obj["components"], &comps) == nil {
			var out []PackageDep
			for _, c := range comps {
				if eco, pkg, ver, ok := parsePurl(c.Purl); ok {
					if ver == "" {
						ver = c.Version
					}
					out = append(out, PackageDep{Ecosystem: eco, Package: pkg, Version: ver})
				}
			}
			return out
		}
	}
	// 3. composer.lock (has packages[] with name + version, no bomFormat)
	if rawPkgs, ok := obj["packages"]; ok && strings.HasPrefix(strings.TrimSpace(string(rawPkgs)), "[") {
		var pkgs []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(rawPkgs, &pkgs) == nil {
			var out []PackageDep
			for _, p := range pkgs {
				out = append(out, PackageDep{Ecosystem: "packagist", Package: p.Name, Version: p.Version})
			}
			return out
		}
	}
	// 4. package-lock.json v2/v3 ("packages": {"node_modules/foo": {"version": "..."}})
	if rawPkgs, ok := obj["packages"]; ok && strings.HasPrefix(strings.TrimSpace(string(rawPkgs)), "{") {
		var pkgs map[string]struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(rawPkgs, &pkgs) == nil {
			var out []PackageDep
			for k, p := range pkgs {
				if !strings.Contains(k, "node_modules/") {
					continue
				}
				name := k[strings.LastIndex(k, "node_modules/")+len("node_modules/"):]
				if name != "" {
					out = append(out, PackageDep{Ecosystem: "npm", Package: name, Version: p.Version})
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	// 5. package.json ("dependencies" / "devDependencies")
	var out []PackageDep
	for _, field := range []string{"dependencies", "devDependencies"} {
		if raw, ok := obj[field]; ok {
			var m map[string]string
			if json.Unmarshal(raw, &m) == nil {
				for name, ver := range m {
					out = append(out, PackageDep{Ecosystem: "npm", Package: name, Version: ver})
				}
			}
		}
	}
	return out
}

func parsePackageJSONL(text string) ([]PackageDep, error) {
	var out []PackageDep
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] != '{' {
			continue
		}
		var d PackageDep
		if err := json.Unmarshal([]byte(line), &d); err != nil {
			return nil, fmt.Errorf("invalid package jsonl line: %w", err)
		}
		out = append(out, d)
	}
	return out, sc.Err()
}

func parseRequirementsTxt(text string) []PackageDep {
	var out []PackageDep
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if i := strings.Index(line, " #"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if name, ver, ok := strings.Cut(line, "=="); ok {
			out = append(out, PackageDep{Ecosystem: "pypi", Package: strings.TrimSpace(name), Version: strings.TrimSpace(ver)})
		}
	}
	return out
}

func parseGoMod(text string) []PackageDep {
	var out []PackageDep
	inBlock := false
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "require (") {
			inBlock = true
			continue
		}
		if inBlock && line == ")" {
			inBlock = false
			continue
		}
		if strings.HasPrefix(line, "require ") {
			fields := strings.Fields(strings.TrimPrefix(line, "require "))
			if len(fields) >= 2 {
				out = append(out, PackageDep{Ecosystem: "go", Package: fields[0], Version: fields[1]})
			}
			continue
		}
		if inBlock {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				out = append(out, PackageDep{Ecosystem: "go", Package: fields[0], Version: fields[1]})
			}
		}
	}
	return out
}

func parsePurl(raw string) (eco, pkg, ver string, ok bool) {
	if !strings.HasPrefix(raw, "pkg:") {
		return "", "", "", false
	}
	rest := strings.TrimPrefix(raw, "pkg:")
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	typ, tail, found := strings.Cut(rest, "/")
	if !found || tail == "" {
		return "", "", "", false
	}
	if p, v, hasVer := strings.Cut(tail, "@"); hasVer {
		tail, ver = p, v
	}
	if dec, err := url.PathUnescape(tail); err == nil {
		tail = dec
	}
	switch strings.ToLower(typ) {
	case "npm":
		eco, pkg = "npm", tail
	case "pypi":
		eco, pkg = "pypi", tail
	case "composer":
		eco, pkg = "packagist", tail
	case "golang":
		eco, pkg = "go", tail
	case "maven":
		eco, pkg = "maven", strings.Replace(tail, "/", ":", 1)
	default:
		return "", "", "", false
	}
	return eco, pkg, ver, true
}

// AnalysePackages assesses a list of PackageDeps against osv_packages.
func AnalysePackages(ctx context.Context, deps []PackageDep, engine *matcher.Engine) (*PackageReport, error) {
	rep := &PackageReport{Packages: []matcher.PackageResult{}}
	rep.Summary.PackagesChecked = len(deps)
	for _, d := range deps {
		res, err := engine.QueryPackage(ctx, d.Ecosystem, d.Package, d.Version)
		if err != nil {
			return nil, err
		}
		if len(res.Vulnerabilities) == 0 {
			continue
		}
		rep.Summary.VulnerablePackages++
		rep.Summary.VersionMatches += res.MatchCount
		rep.Summary.Undetermined += res.UnknownCount
		for _, v := range res.Vulnerabilities {
			if v.VersionStatus == "MATCH" && v.KnownExploited {
				rep.Summary.KnownExploited++
			}
		}
		rep.Packages = append(rep.Packages, *res)
	}
	return rep, nil
}
