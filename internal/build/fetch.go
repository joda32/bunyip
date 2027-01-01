package build

import (
	"compress/gzip"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Network fetch — the only part of the builder that touches the network.
// Only HTTPS on allow-listed hosts is fetched, downloads are size-capped, and
// NVD feeds are verified against the sha256 in their .meta (computed over the
// uncompressed JSON) before being accepted into the cache. Ported from the
// Python updater's fetch.py.

const (
	nvdFeedBase      = "https://nvd.nist.gov/feeds/json/cve/2.0/"
	kevURL           = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	kevFile          = "known_exploited_vulnerabilities.json"
	firstFeedYear    = 2002
	maxDownloadBytes = 2 << 30
	fetchRetries     = 4

	// Connection-phase timeouts bound how long a dead or hung connection can
	// block, without capping the total duration of a large, slow-but-steady
	// download. Progress is bounded instead by stallTimeout: an attempt is
	// aborted only when no bytes arrive for this long (NVD throttles its feeds
	// hard, so a whole-request timeout would abort healthy downloads).
	dialTimeout           = 30 * time.Second
	tlsHandshakeTimeout   = 30 * time.Second
	responseHeaderTimeout = 60 * time.Second
	stallTimeout          = 90 * time.Second
)

// Meta is a feed's .meta sidecar.
type Meta struct {
	LastModified string // RFC 3339 as published
	Size         int64  // uncompressed bytes
	SHA256       string // of the uncompressed JSON, lower-case hex
}

// Fetcher downloads source data. The zero value is not usable; call
// NewFetcher. Fields are exported so tests can retarget it at a local server.
type Fetcher struct {
	FeedBase      string
	KEVURL        string
	OSVBase       string
	WappBase      string
	EPSSURL       string
	MSFURL        string
	EDBURL        string
	NucleiURL     string
	GitHubPoCURL  string
	EOLURL        string
	CVEListAPIURL string
	Allowed       map[string]bool
	Client        *http.Client
	UserAgent     string
	RetryBackoff  func(attempt int) time.Duration
	// StallTimeout aborts an attempt when no bytes arrive for this long; a
	// download that keeps making progress is never cut off. Zero uses the
	// stallTimeout default.
	StallTimeout time.Duration
	Log          func(string, ...any)
}

// NewFetcher returns a fetcher configured for the real NVD and CISA hosts.
func NewFetcher(ua string, log func(string, ...any)) *Fetcher {
	if log == nil {
		log = func(string, ...any) {}
	}
	// No overall Client.Timeout: it would cap the whole request including the
	// body read and abort large, slow NVD downloads. Connection setup is
	// bounded by the transport timeouts; download progress by StallTimeout.
	// HTTP/2 is disabled (empty TLSNextProto) because NVD's feed host returns
	// h2 stream INTERNAL_ERRORs under load; HTTP/1.1 downloads cleanly.
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       90 * time.Second,
	}
	return &Fetcher{
		FeedBase: nvdFeedBase,
		KEVURL:   kevURL,
		Allowed: map[string]bool{
			"nvd.nist.gov": true, "www.cisa.gov": true, "osv-vulnerabilities.storage.googleapis.com": true,
			"raw.githubusercontent.com": true, "epss.cyentia.com": true, "epss.empiricalsecurity.com": true,
			"gitlab.com": true, "endoflife.date": true, "codeload.github.com": true,
			"api.github.com": true, "github.com": true, "objects.githubusercontent.com": true,
			"release-assets.githubusercontent.com": true,
		},
		Client:       &http.Client{Transport: tr},
		UserAgent:    ua,
		RetryBackoff: func(attempt int) time.Duration { return time.Duration(1<<attempt) * time.Second },
		StallTimeout: stallTimeout,
		Log:          log,
	}
}

func (f *Fetcher) checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("bad url %q: %w", raw, err)
	}
	if u.Scheme != "https" || !f.Allowed[u.Hostname()] {
		return fmt.Errorf("refusing to fetch %q: only HTTPS on allow-listed hosts", raw)
	}
	return nil
}

// download fetches url to dest atomically, with retries and a size cap.
func (f *Fetcher) download(raw, dest string) error {
	if err := f.checkURL(raw); err != nil {
		return err
	}
	part := dest + ".part"
	var lastErr error
	for attempt := 1; attempt <= fetchRetries; attempt++ {
		err := f.try(raw, part)
		if err == nil {
			return os.Rename(part, dest)
		}
		os.Remove(part)
		if isFatal(err) {
			return err
		}
		lastErr = err
		if attempt == fetchRetries {
			break
		}
		wait := f.RetryBackoff(attempt)
		f.Log("  retry %d/%d for %s in %s: %v", attempt, fetchRetries-1, raw, wait, err)
		time.Sleep(wait)
	}
	return fmt.Errorf("%s: %w", raw, lastErr)
}

// isFatal reports policy violations that must not be retried.
func isFatal(err error) bool {
	m := err.Error()
	return strings.Contains(m, "refusing to fetch") || strings.Contains(m, "exceeds")
}

func (f *Fetcher) try(raw, part string) error {
	stall := f.StallTimeout
	if stall <= 0 {
		stall = stallTimeout
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", f.UserAgent)
	if req.URL.Hostname() == "api.github.com" {
		req.Header.Set("Accept", "application/vnd.github+json")
		if tok := firstNonEmpty(os.Getenv("GH_TOKEN"), os.Getenv("GITHUB_TOKEN")); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	resp, err := f.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := f.checkURL(resp.Request.URL.String()); err != nil { // covers redirects
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	out, err := os.Create(part)
	if err != nil {
		return err
	}
	defer out.Close()
	// Abort the request if no bytes arrive for `stall`; each read resets it, so
	// a slow-but-steady download runs to completion however long it takes.
	watchdog := time.AfterFunc(stall, cancel)
	defer watchdog.Stop()
	body := &progressReader{r: io.LimitReader(resp.Body, maxDownloadBytes+1), onRead: func() { watchdog.Reset(stall) }}
	n, err := io.Copy(out, body)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("stalled: no data for %s", stall)
		}
		return err
	}
	if n > maxDownloadBytes {
		return fmt.Errorf("%s: exceeds %d bytes", raw, maxDownloadBytes)
	}
	return out.Close()
}

// progressReader calls onRead whenever bytes are read, used to feed a
// stall watchdog so an idle (not merely slow) download is aborted.
type progressReader struct {
	r      io.Reader
	onRead func()
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.onRead()
	}
	return n, err
}

// ParseMeta parses a .meta sidecar.
func ParseMeta(text string) (Meta, error) {
	fields := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
			fields[k] = v
		}
	}
	size, err := strconv.ParseInt(fields["size"], 10, 64)
	if fields["lastModifiedDate"] == "" || fields["sha256"] == "" || err != nil {
		return Meta{}, fmt.Errorf("malformed .meta file")
	}
	return Meta{LastModified: fields["lastModifiedDate"], Size: size, SHA256: strings.ToLower(fields["sha256"])}, nil
}

// verifyFeed checks a gzipped feed's decompressed size and sha256 against its
// .meta (NVD computes the hash over the uncompressed JSON).
func verifyFeed(gzPath string, meta Meta) error {
	f, err := os.Open(gzPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("%s: %w", gzPath, err)
	}
	defer gz.Close()
	h := sha256.New()
	n, err := io.Copy(h, gz)
	if err != nil {
		return fmt.Errorf("%s: %w", gzPath, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); n != meta.Size || got != meta.SHA256 {
		return fmt.Errorf("%s: checksum/size mismatch with .meta (got %d bytes sha256 %s, want %d %s)",
			gzPath, n, got, meta.Size, meta.SHA256)
	}
	return nil
}

// FeedNames returns the yearly feed names (2002..year) plus "modified".
func FeedNames(year int) []string {
	var names []string
	for y := firstFeedYear; y <= year; y++ {
		names = append(names, strconv.Itoa(y))
	}
	return append(names, "modified")
}

// SyncNVD brings cached NVD feeds up to date, re-downloading a feed only when
// its published .meta sha256 differs from the cached copy.
func (f *Fetcher) SyncNVD(cache string, names []string) ([]Feed, error) {
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return nil, err
	}
	var feeds []Feed
	for _, name := range names {
		base := "nvdcve-2.0-" + name
		metaPath := cache + "/" + base + ".meta"
		gzPath := cache + "/" + base + ".json.gz"
		freshMeta := metaPath + ".new"
		if err := f.download(f.FeedBase+base+".meta", freshMeta); err != nil {
			return nil, err
		}
		freshText, _ := os.ReadFile(freshMeta)
		fresh, err := ParseMeta(string(freshText))
		if err != nil {
			os.Remove(freshMeta)
			return nil, err
		}
		cached := Meta{}
		if t, err := os.ReadFile(metaPath); err == nil {
			cached, _ = ParseMeta(string(t))
		}
		if cached.SHA256 == fresh.SHA256 && fileExists(gzPath) {
			os.Remove(freshMeta)
			f.Log("  %s: unchanged", base)
		} else {
			f.Log("  %s: downloading", base)
			if err := f.download(f.FeedBase+base+".json.gz", gzPath); err != nil {
				os.Remove(freshMeta)
				return nil, err
			}
			if err := verifyFeed(gzPath, fresh); err != nil {
				os.Remove(gzPath)
				os.Remove(freshMeta)
				return nil, err
			}
			os.Rename(freshMeta, metaPath)
		}
		feeds = append(feeds, Feed{Name: name, GzPath: gzPath, LastModified: fresh.LastModified})
	}
	return feeds, nil
}

// SyncKEV downloads the KEV catalogue (CISA publishes no checksum; the loader
// validates its structure).
func (f *Fetcher) SyncKEV(cache string) (string, error) {
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return "", err
	}
	dest := cache + "/" + kevFile
	f.Log("  %s: downloading", kevFile)
	if err := f.download(f.KEVURL, dest); err != nil {
		return "", err
	}
	return dest, nil
}

// LocalFeeds uses already-downloaded feeds, verifying each against its .meta
// exactly as after a download (ported from local_feeds).
func LocalFeeds(dir string) ([]Feed, error) {
	metas, _ := filepath.Glob(filepath.Join(dir, "nvdcve-2.0-*.meta"))
	var feeds []Feed
	for _, metaPath := range metas {
		base := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(metaPath), "nvdcve-2.0-"), ".meta")
		gzPath := dir + "/nvdcve-2.0-" + base + ".json.gz"
		if !fileExists(gzPath) {
			return nil, fmt.Errorf("%s has no matching %s", metaPath, gzPath)
		}
		t, err := os.ReadFile(metaPath)
		if err != nil {
			return nil, err
		}
		meta, err := ParseMeta(string(t))
		if err != nil {
			return nil, err
		}
		if err := verifyFeed(gzPath, meta); err != nil {
			return nil, err
		}
		feeds = append(feeds, Feed{Name: base, GzPath: gzPath, LastModified: meta.LastModified})
	}
	return feeds, nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

const osvBase = "https://osv-vulnerabilities.storage.googleapis.com/"

// SyncOSV brings a cached OSV ecosystem export up to date, re-downloading only
// when the bucket's published MD5 (x-goog-hash) changes, and verifying every
// download against it. Returns the local zip path.
func (f *Fetcher) SyncOSV(cache, ecosystem string) (string, error) {
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return "", err
	}
	base := f.osvBase()
	rawURL := base + url.PathEscape(ecosystem) + "/all.zip"
	zipPath := filepath.Join(cache, "osv-"+ecosystem+"-all.zip")
	metaPath := filepath.Join(cache, "osv-"+ecosystem+"-all.meta.json")

	md5b64, err := f.osvMD5(rawURL)
	if err != nil {
		return "", err
	}
	if md5b64 == "" {
		return "", fmt.Errorf("%s: no MD5 published; refusing unverifiable download", rawURL)
	}
	var cached struct {
		MD5 string `json:"md5"`
	}
	if t, err := os.ReadFile(metaPath); err == nil {
		_ = jsonUnmarshal(t, &cached)
	}
	if cached.MD5 == md5b64 && fileExists(zipPath) {
		f.Log("  OSV %s: unchanged", ecosystem)
		return zipPath, nil
	}
	f.Log("  OSV %s: downloading", ecosystem)
	if err := f.download(rawURL, zipPath); err != nil {
		return "", err
	}
	got, err := md5Base64(zipPath)
	if err != nil {
		return "", err
	}
	if got != md5b64 {
		os.Remove(zipPath)
		return "", fmt.Errorf("%s: MD5 mismatch with published x-goog-hash", rawURL)
	}
	os.WriteFile(metaPath, []byte(`{"md5":`+jsonString(md5b64)+`}`), 0o644)
	return zipPath, nil
}

func (f *Fetcher) osvBase() string {
	if f.OSVBase != "" {
		return f.OSVBase
	}
	return osvBase
}

// osvMD5 issues a HEAD and returns the base64 MD5 from the x-goog-hash header.
func (f *Fetcher) osvMD5(raw string) (string, error) {
	if err := f.checkURL(raw); err != nil {
		return "", err
	}
	req, err := http.NewRequest(http.MethodHead, raw, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", f.UserAgent)
	if req.URL.Hostname() == "api.github.com" {
		req.Header.Set("Accept", "application/vnd.github+json")
		if tok := firstNonEmpty(os.Getenv("GH_TOKEN"), os.Getenv("GITHUB_TOKEN")); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	resp, err := f.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if err := f.checkURL(resp.Request.URL.String()); err != nil {
		return "", err
	}
	for _, h := range resp.Header.Values("x-goog-hash") {
		for _, part := range strings.Split(h, ",") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "md5=") {
				return part[len("md5="):], nil
			}
		}
	}
	return "", nil
}

// LocalOSV returns the cached export zip for an ecosystem, or "" if absent.
func LocalOSV(dir, ecosystem string) string {
	p := filepath.Join(dir, "osv-"+ecosystem+"-all.zip")
	if fileExists(p) {
		return p
	}
	return ""
}

func md5Base64(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

func jsonString(s string) string {
	b, _ := jsonMarshal(s)
	return string(b)
}

func jsonMarshal(v any) ([]byte, error)   { return json.Marshal(v) }
func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

const wappBase = "https://raw.githubusercontent.com/enthec/webappanalyzer/main/src/technologies/"

// SyncWebappanalyzer downloads the webappanalyzer technology fingerprint
// files (GPL-3.0) into cache/webappanalyzer and returns that directory. The
// corpus is split into "_.json" and "a.json".."z.json"; GitHub raw publishes
// no checksum, so the size cap is the only integrity bound.
func (f *Fetcher) SyncWebappanalyzer(cache string) (string, error) {
	dir := filepath.Join(cache, "webappanalyzer")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	base := f.WappBase
	if base == "" {
		base = wappBase
	}
	f.Log("  webappanalyzer: downloading fingerprints")
	names := []string{"_"}
	for c := 'a'; c <= 'z'; c++ {
		names = append(names, string(c))
	}
	for _, n := range names {
		if err := f.download(base+n+".json", filepath.Join(dir, n+".json")); err != nil {
			return "", err
		}
	}
	return dir, nil
}

const epssFile = "epss_scores-current.csv.gz"
const epssURL = "https://epss.cyentia.com/" + epssFile

// SyncEPSS downloads the current FIRST EPSS snapshot (gzipped CSV) into cache
// and returns its path. FIRST publishes no sidecar checksum, so the gzip/CSV
// parse at load time is the integrity check; the download is always refreshed
// because the "current" file changes daily.
func (f *Fetcher) SyncEPSS(cache string) (string, error) {
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return "", err
	}
	url := f.EPSSURL
	if url == "" {
		url = epssURL
	}
	dest := filepath.Join(cache, epssFile)
	f.Log("  EPSS: downloading current snapshot")
	if err := f.download(url, dest); err != nil {
		return "", err
	}
	return dest, nil
}

// LocalEPSS returns the EPSS snapshot path in dir if present, else "".
func LocalEPSS(dir string) string {
	p := filepath.Join(dir, epssFile)
	if fileExists(p) {
		return p
	}
	return ""
}

const (
	msfFile       = "modules_metadata_base.json"
	msfURL        = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/" + msfFile
	edbFile       = "files_exploits.csv"
	edbURL        = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/" + edbFile
	nucleiFile    = "nuclei-templates-main.zip"
	nucleiURL     = "https://codeload.github.com/projectdiscovery/nuclei-templates/zip/refs/heads/main"
	nucleiOldFile = "nuclei-cves.json"
	ghPoCFile     = "poc-in-github-master.zip"
	ghPoCURL      = "https://codeload.github.com/nomi-sec/PoC-in-GitHub/zip/refs/heads/master"
	eolFile       = "endoflife-products-full.json"
	eolURL        = "https://endoflife.date/api/v1/products/full"
	cvelistAPIURL = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"
	cvelistFile   = "cvelistV5-midnight.zip.zip"
	cvelistMeta   = "cvelistV5-midnight.meta.json"
)

// SyncMetasploit downloads Metasploit's module metadata (BSD-3-Clause) into
// cache and returns its path. It changes daily, so it is always refreshed; the
// JSON parse at load time is the integrity check.
func (f *Fetcher) SyncMetasploit(cache string) (string, error) {
	return f.syncFile(cache, msfFile, firstNonEmpty(f.MSFURL, msfURL), "Metasploit module metadata")
}

// SyncExploitDB downloads the Exploit-DB index (GPL-2.0) into cache and returns
// its path. The derived references are loaded at build time and not shipped.
func (f *Fetcher) SyncExploitDB(cache string) (string, error) {
	return f.syncFile(cache, edbFile, firstNonEmpty(f.EDBURL, edbURL), "Exploit-DB index")
}

// SyncNuclei downloads ProjectDiscovery's nuclei-templates repository zip (MIT)
// into cache so the builder can extract CVE template tags, HTTP methods, and
// endpoint paths. Only references and metadata are stored — never payloads.
func (f *Fetcher) SyncNuclei(cache string) (string, error) {
	return f.syncFile(cache, nucleiFile, firstNonEmpty(f.NucleiURL, nucleiURL), "Nuclei CVE templates archive")
}

// SyncGitHubPoCs downloads the nomi-sec/PoC-in-GitHub master zip into cache.
func (f *Fetcher) SyncGitHubPoCs(cache string) (string, error) {
	return f.syncFile(cache, ghPoCFile, firstNonEmpty(f.GitHubPoCURL, ghPoCURL), "PoC-in-GitHub archive")
}

// SyncProductEOL downloads the endoflife.date full product catalog JSON.
func (f *Fetcher) SyncProductEOL(cache string) (string, error) {
	return f.syncFile(cache, eolFile, firstNonEmpty(f.EOLURL, eolURL), "endoflife.date product catalog")
}

// SyncCVEListV5 resolves the latest CVEProject/cvelistV5 midnight release zip
// via the GitHub Releases API and caches it by asset name (so repeated runs on
// the same day skip re-downloading ~700 MB).
func (f *Fetcher) SyncCVEListV5(cache string) (zipPath, releaseTag string, err error) {
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return "", "", err
	}
	apiURL := firstNonEmpty(f.CVEListAPIURL, cvelistAPIURL)
	relFile := filepath.Join(cache, "cvelistV5-release.json")
	if err := f.download(apiURL, relFile); err != nil {
		return "", "", err
	}
	data, err := os.ReadFile(relFile)
	if err != nil {
		return "", "", err
	}
	var rel struct {
		TagName string `json:"tag_name"`
		Assets  []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := jsonUnmarshal(data, &rel); err != nil {
		return "", "", fmt.Errorf("cvelistV5 release json: %w", err)
	}
	var assetName, assetURL string
	for _, a := range rel.Assets {
		if strings.HasSuffix(a.Name, "_all_CVEs_at_midnight.zip.zip") {
			assetName, assetURL = a.Name, a.BrowserDownloadURL
			break
		}
	}
	if assetURL == "" {
		return "", "", fmt.Errorf("cvelistV5 latest release %q has no *_all_CVEs_at_midnight.zip.zip asset", rel.TagName)
	}
	dest := filepath.Join(cache, cvelistFile)
	metaPath := filepath.Join(cache, cvelistMeta)
	var cached struct {
		Asset string `json:"asset"`
		Tag   string `json:"tag"`
	}
	if b, err := os.ReadFile(metaPath); err == nil {
		_ = jsonUnmarshal(b, &cached)
	}
	if cached.Asset == assetName && fileExists(dest) {
		f.Log("  CVEListV5 %s: unchanged (%s)", assetName, rel.TagName)
		return dest, rel.TagName, nil
	}
	f.Log("  CVEListV5 %s: downloading", assetName)
	if err := f.download(assetURL, dest); err != nil {
		return "", "", err
	}
	metaBytes, _ := jsonMarshal(map[string]string{"asset": assetName, "tag": rel.TagName})
	_ = os.WriteFile(metaPath, metaBytes, 0o644)
	return dest, rel.TagName, nil
}

func (f *Fetcher) syncFile(cache, name, url, what string) (string, error) {
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return "", err
	}
	dest := filepath.Join(cache, name)
	f.Log("  %s: downloading", what)
	if err := f.download(url, dest); err != nil {
		return "", err
	}
	return dest, nil
}

// LocalMetasploit / LocalExploitDB / LocalNuclei / LocalGitHubPoCs /
// LocalProductEOL / LocalCVEListV5 return the cached source path in dir if
// present, else "" (each source is optional on the offline path).
func LocalMetasploit(dir string) string { return localIfExists(filepath.Join(dir, msfFile)) }
func LocalExploitDB(dir string) string  { return localIfExists(filepath.Join(dir, edbFile)) }
func LocalNuclei(dir string) string {
	if p := localIfExists(filepath.Join(dir, nucleiFile)); p != "" {
		return p
	}
	return localIfExists(filepath.Join(dir, nucleiOldFile))
}
func LocalGitHubPoCs(dir string) string { return localIfExists(filepath.Join(dir, ghPoCFile)) }
func LocalProductEOL(dir string) string { return localIfExists(filepath.Join(dir, eolFile)) }
func LocalCVEListV5(dir string) string  { return localIfExists(filepath.Join(dir, cvelistFile)) }

func localIfExists(p string) string {
	if fileExists(p) {
		return p
	}
	return ""
}

// VerifyLocalOSV checks an offline OSV export against its .meta.json MD5,
// matching the Python local_osv (integrity on the offline path too).
func VerifyLocalOSV(dir, ecosystem string) (string, error) {
	zipPath := filepath.Join(dir, "osv-"+ecosystem+"-all.zip")
	if !fileExists(zipPath) {
		return "", nil // not present: this distro is simply skipped
	}
	metaPath := filepath.Join(dir, "osv-"+ecosystem+"-all.meta.json")
	data, err := os.ReadFile(metaPath)
	if err != nil {
		return "", fmt.Errorf("%s has no %s with its MD5", zipPath, metaPath)
	}
	var meta struct {
		MD5 string `json:"md5"`
	}
	if err := jsonUnmarshal(data, &meta); err != nil {
		return "", err
	}
	got, err := md5Base64(zipPath)
	if err != nil {
		return "", err
	}
	if got != meta.MD5 {
		return "", fmt.Errorf("%s: MD5 mismatch with %s", zipPath, metaPath)
	}
	return zipPath, nil
}
