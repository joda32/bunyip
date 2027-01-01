package build

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
)

const (
	githubPoCSource    = "github-poc"
	githubPoCMaxPerCVE = 3
)

type ghPoCRepo struct {
	FullName    string `json:"full_name"`
	HTMLURL     string `json:"html_url"`
	Description string `json:"description"`
	Fork        bool   `json:"fork"`
	Stars       int    `json:"stargazers_count"`
	Forks       int    `json:"forks_count"`
	PushedAt    string `json:"pushed_at"`
}

type ghPoCMeta struct {
	Repo        string `json:"repo,omitempty"`
	Stars       int    `json:"stars"`
	Forks       int    `json:"forks,omitempty"`
	Description string `json:"description,omitempty"`
	PushedAt    string `json:"pushed_at,omitempty"`
}

// LoadGitHubPoCs streams a nomi-sec/PoC-in-GitHub zip archive and extracts up
// to githubPoCMaxPerCVE curated, non-fork PoC repositories per CVE, ranked by
// stars. Only repository URLs and metadata are stored — never exploit code.
func LoadGitHubPoCs(zipPath string) ([]ExploitRow, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", zipPath, err)
	}
	defer zr.Close()

	var rows []ExploitRow
	seen := map[[2]string]bool{}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := path.Base(f.Name)
		if !strings.HasSuffix(base, ".json") {
			continue
		}
		cve := normCVE(strings.TrimSuffix(base, ".json"))
		if cve == "" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", zipPath, f.Name, err)
		}
		data, err := io.ReadAll(io.LimitReader(rc, 8<<20))
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", zipPath, f.Name, err)
		}
		var repos []ghPoCRepo
		if err := json.Unmarshal(data, &repos); err != nil {
			continue // tolerate malformed individual upstream files
		}
		year := cveYear(cve)
		var kept []ghPoCRepo
		for _, r := range repos {
			if r.Fork || strings.TrimSpace(r.HTMLURL) == "" {
				continue
			}
			desc := strings.TrimSpace(r.Description)
			// Filter zero-star empty spam repos on older CVEs while preserving
			// fresh 2023+ PoCs that have a description.
			if r.Stars < 1 && (year < 2023 || desc == "") {
				continue
			}
			kept = append(kept, r)
		}
		if len(kept) == 0 {
			continue
		}
		sort.Slice(kept, func(i, j int) bool {
			if kept[i].Stars != kept[j].Stars {
				return kept[i].Stars > kept[j].Stars
			}
			if kept[i].Forks != kept[j].Forks {
				return kept[i].Forks > kept[j].Forks
			}
			return kept[i].FullName < kept[j].FullName
		})
		if len(kept) > githubPoCMaxPerCVE {
			kept = kept[:githubPoCMaxPerCVE]
		}
		for _, r := range kept {
			ref := strings.TrimSpace(r.HTMLURL)
			key := [2]string{cve, ref}
			if seen[key] {
				continue
			}
			seen[key] = true
			desc := strings.TrimSpace(r.Description)
			if len(desc) > 240 {
				desc = desc[:237] + "..."
			}
			meta := marshalMeta(ghPoCMeta{
				Repo:        strings.TrimSpace(r.FullName),
				Stars:       r.Stars,
				Forks:       r.Forks,
				Description: desc,
				PushedAt:    strings.TrimSpace(r.PushedAt),
			})
			rows = append(rows, ExploitRow{
				CVEID:         cve,
				Source:        githubPoCSource,
				Reference:     ref,
				ReferenceType: "poc",
				Verified:      false,
				MetadataJSON:  meta,
			})
		}
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%s: no GitHub PoC references parsed", zipPath)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].CVEID != rows[j].CVEID {
			return rows[i].CVEID < rows[j].CVEID
		}
		return rows[i].Reference < rows[j].Reference
	})
	return rows, nil
}

func cveYear(cve string) int {
	if len(cve) < 8 || !strings.HasPrefix(cve, "CVE-") {
		return 0
	}
	y, _ := strconv.Atoi(cve[4:8])
	return y
}
