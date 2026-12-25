package main

import (
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type cand struct {
	CC, Server string
	Port       int
	Proto      string
	Speed      int64
	Cfg        string
}

type poolEntry struct {
	CC              string `json:"cc"`
	Server          string `json:"server"`
	Port            int    `json:"port"`
	Proto           string `json:"proto"`
	Speed           int64  `json:"speed"`
	Cfg             string `json:"cfg"`
	FailCount       int    `json:"fail_count"`
	FirstSeen       int64  `json:"first_seen"`
	LastSeen        int64  `json:"last_seen"`
	LastAlive       int64  `json:"last_alive"`
	VerifiedAt      int64  `json:"verified_at,omitempty"`
	VerifiedCountry string `json:"verified_country,omitempty"`
	VerifiedHosting bool   `json:"verified_hosting,omitempty"`
	VerifiedProxy   bool   `json:"verified_proxy,omitempty"`
	VerifiedOK      bool   `json:"verified_ok,omitempty"`
	FraudScore      *int   `json:"fraud_score,omitempty"`
	FraudAt         int64  `json:"fraud_at,omitempty"`
}

func (p poolEntry) toCand() cand {
	return cand{
		CC:     p.CC,
		Server: p.Server,
		Port:   p.Port,
		Proto:  p.Proto,
		Speed:  p.Speed,
		Cfg:    p.Cfg,
	}
}

type state struct {
	Name, Server string
	Port         int
	Alive        bool
	Delay        int
}

type ipAPIResp struct {
	Status      string `json:"status"`
	CountryCode string `json:"countryCode"`
	Hosting     bool   `json:"hosting"`
	Proxy       bool   `json:"proxy"`
	Query       string `json:"query"`
}

type reloadHTTPError struct {
	status int
	body   string
}

func (e *reloadHTTPError) Error() string {
	return fmt.Sprintf("status %d %s", e.status, e.body)
}

const (
	defaultFeedSource  = "https://www.vpngate.net/api/iphone/"
	defaultFeedMirrors = "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv"
	defaultIPAPIURL    = "http://ip-api.com/batch"
	maxPoolFails       = 2
	ipAPIBatchSize     = 100
)

var (
	src      = env("FEED_SOURCE", defaultFeedSource)
	mirrors  = env("FEED_MIRRORS", defaultFeedMirrors)
	ipAPIURL = env("IP_API_URL", defaultIPAPIURL)
	dir      = env("LIST_DIR", "/tmp/lists")
	seedDir  = env("SEED_DIR", "/etc/app/seeds")
	ctl      = env("CORE_API", "http://127.0.0.1:19090")
	interval = envInt("REFRESH_SECONDS", 2700)
	maxN     = envInt("MAX_PER_COUNTRY", 6)
	country  []string
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return d
}

func candKey(server string, port int) string {
	return net.JoinHostPort(server, strconv.Itoa(port))
}

func countries() []string {
	b, err := os.ReadFile(filepath.Join(seedDir, "countries.txt"))
	if err != nil {
		log.Println("countries list missing:", err)
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			out = append(out, strings.ToUpper(l))
		}
	}
	return out
}

func feedSources() []string {
	var urls []string
	seen := map[string]bool{}
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" || strings.EqualFold(u, "none") || strings.EqualFold(u, "off") || seen[u] {
			return
		}
		seen[u] = true
		urls = append(urls, u)
	}
	add(src)
	for _, u := range strings.Split(mirrors, ",") {
		add(u)
	}
	return urls
}

func parseOpenVPNCand(cc string, speed int64, b64Cfg string) (cand, bool) {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if cc == "" {
		return cand{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64Cfg))
	if err != nil {
		return cand{}, false
	}
	cfg := string(raw)
	c := cand{CC: cc, Speed: speed, Cfg: cfg}
	for _, l := range strings.Split(cfg, "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && f[0] == "remote" {
			c.Server = f[1]
			c.Port, _ = strconv.Atoi(f[2])
		}
		if len(f) >= 2 && f[0] == "proto" {
			p := strings.ToLower(f[1])
			p = strings.TrimSuffix(p, "4")
			p = strings.TrimSuffix(p, "6")
			c.Proto = p
		}
	}
	if c.Server == "" || c.Port == 0 || net.ParseIP(c.Server) == nil {
		return cand{}, false
	}
	if strings.HasPrefix(c.Server, "219.100.37.") {
		return cand{}, false // VPN Gate public NAT relay (SoftEther), not residential
	}
	if c.Proto == "" {
		c.Proto = "udp"
	}
	return c, true
}

func parseCSVFeed(body []byte) ([]cand, error) {
	s := string(body)
	if i := strings.Index(s, "\n"); i >= 0 && strings.HasPrefix(s, "*") {
		s = s[i+1:]
	}
	rd := csv.NewReader(strings.NewReader(s))
	rd.FieldsPerRecord = -1
	rd.LazyQuotes = true
	rows, err := rd.ReadAll()
	if err != nil {
		return nil, err
	}
	var out []cand
	for _, r := range rows {
		if len(r) < 15 || strings.HasPrefix(r[0], "#") || strings.HasPrefix(r[0], "*") {
			continue
		}
		spd, _ := strconv.ParseInt(strings.TrimSpace(r[4]), 10, 64)
		if c, ok := parseOpenVPNCand(r[6], spd, r[14]); ok {
			out = append(out, c)
		}
	}
	return out, nil
}

func parseJSONFeed(body []byte) ([]cand, error) {
	var payload struct {
		Servers []struct {
			CountryCode         string `json:"country_code"`
			SpeedBPS            int64  `json:"speed_bps"`
			OpenVPNConfigBase64 string `json:"openvpn_config_base64"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	var out []cand
	for _, s := range payload.Servers {
		if c, ok := parseOpenVPNCand(s.CountryCode, s.SpeedBPS, s.OpenVPNConfigBase64); ok {
			out = append(out, c)
		}
	}
	return out, nil
}

func fetchURL(url string) ([]cand, error) {
	cl := &http.Client{Timeout: 60 * time.Second}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 20<<20))
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return parseJSONFeed(trimmed)
	}
	return parseCSVFeed(body)
}

func fetchAll() ([]cand, int) {
	urls := feedSources()
	type res struct {
		url   string
		cands []cand
		err   error
	}
	results := make([]res, len(urls))
	var wg sync.WaitGroup
	for i, u := range urls {
		wg.Add(1)
		go func(idx int, url string) {
			defer wg.Done()
			cs, err := fetchURL(url)
			results[idx] = res{url: url, cands: cs, err: err}
		}(i, u)
	}
	wg.Wait()

	merged := map[string]cand{}
	okSources := 0
	for _, r := range results {
		if r.err != nil {
			log.Printf("source failed (%s): %v", r.url, r.err)
			continue
		}
		okSources++
		log.Printf("source ok (%s): %d candidates", r.url, len(r.cands))
		for _, c := range r.cands {
			k := candKey(c.Server, c.Port)
			if prev, exists := merged[k]; exists {
				// Prefer TCP over UDP; otherwise keep higher speed.
				if prev.Proto != "tcp" && c.Proto == "tcp" {
					merged[k] = c
				} else if prev.Proto == c.Proto && c.Speed > prev.Speed {
					merged[k] = c
				}
			} else {
				merged[k] = c
			}
		}
	}
	out := make([]cand, 0, len(merged))
	for _, c := range merged {
		out = append(out, c)
	}
	return out, okSources
}

func poolPath() string {
	return filepath.Join(dir, "pool.json")
}

func loadPool() map[string]poolEntry {
	out := map[string]poolEntry{}
	b, err := os.ReadFile(poolPath())
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("pool read error: %v", err)
		}
		return out
	}
	var list []poolEntry
	if err := json.Unmarshal(b, &list); err != nil {
		log.Printf("pool parse error (starting fresh): %v", err)
		return out
	}
	for _, e := range list {
		if e.Server == "" || e.Port == 0 || e.CC == "" || e.Cfg == "" {
			continue
		}
		e.CC = strings.ToUpper(e.CC)
		out[candKey(e.Server, e.Port)] = e
	}
	return out
}

func savePool(pool map[string]poolEntry) error {
	list := make([]poolEntry, 0, len(pool))
	for _, e := range pool {
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].CC != list[j].CC {
			return list[i].CC < list[j].CC
		}
		if list[i].Speed != list[j].Speed {
			return list[i].Speed > list[j].Speed
		}
		if list[i].Server != list[j].Server {
			return list[i].Server < list[j].Server
		}
		return list[i].Port < list[j].Port
	})
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(poolPath(), string(b)+"\n")
}

func reachable(c cand) bool {
	if c.Proto != "tcp" {
		return true // UDP cannot be probed cheaply; health-check decides
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(c.Server, strconv.Itoa(c.Port)), 5*time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func queryIPAPI(ips []string) map[string]ipAPIResp {
	results := map[string]ipAPIResp{}
	if len(ips) == 0 {
		return results
	}
	uniq := map[string]bool{}
	var todo []string
	for _, ip := range ips {
		if ip != "" && !uniq[ip] {
			uniq[ip] = true
			todo = append(todo, ip)
		}
	}
	sort.Strings(todo)

	cl := &http.Client{Timeout: 15 * time.Second}
	endpoint := ipAPIURL
	if strings.Contains(endpoint, "?") {
		endpoint += "&fields=status,countryCode,hosting,proxy,query"
	} else {
		endpoint += "?fields=status,countryCode,hosting,proxy,query"
	}

	for start := 0; start < len(todo); start += ipAPIBatchSize {
		end := start + ipAPIBatchSize
		if end > len(todo) {
			end = len(todo)
		}
		batch := todo[start:end]
		payload, err := json.Marshal(batch)
		if err != nil {
			log.Printf("ip-api marshal failed: %v", err)
			continue
		}
		req, err := http.NewRequest("POST", endpoint, bytes.NewReader(payload))
		if err != nil {
			log.Printf("ip-api request build failed: %v", err)
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := cl.Do(req)
		if err != nil {
			log.Printf("ip-api batch [%d:%d] failed: %v", start, end, err)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if readErr != nil {
			log.Printf("ip-api batch [%d:%d] read failed: %v", start, end, readErr)
			continue
		}
		if resp.StatusCode != 200 {
			log.Printf("ip-api batch [%d:%d] status %d", start, end, resp.StatusCode)
			if resp.StatusCode == 429 && end < len(todo) {
				if ttl, err := strconv.Atoi(resp.Header.Get("X-Ttl")); err == nil && ttl > 0 && ttl <= 65 {
					time.Sleep(time.Duration(ttl+1) * time.Second)
				} else {
					break
				}
			}
			continue
		}
		var items []ipAPIResp
		if err := json.Unmarshal(body, &items); err != nil {
			log.Printf("ip-api batch [%d:%d] decode failed: %v", start, end, err)
			continue
		}
		for _, item := range items {
			if item.Query != "" {
				results[item.Query] = item
			}
		}
		if end < len(todo) {
			// Respect ip-api free tier limit (15 req/min).
			sleepDur := 4500 * time.Millisecond
			if rl, err := strconv.Atoi(resp.Header.Get("X-Rl")); err == nil && rl == 0 {
				if ttl, err := strconv.Atoi(resp.Header.Get("X-Ttl")); err == nil && ttl > 0 && ttl <= 65 {
					sleepDur = time.Duration(ttl+1) * time.Second
				}
			}
			time.Sleep(sleepDur)
		}
	}
	return results
}

func queryIPQuery(ip string) (int, bool) {
	req, err := http.NewRequest("GET", "https://api.ipquery.io/"+ip, nil)
	if err != nil {
		return 0, false
	}
	req.Header.Set("User-Agent", "curl/8.0")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, false
	}
	var r struct {
		Risk struct {
			RiskScore int `json:"risk_score"`
		} `json:"risk"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return 0, false
	}
	return r.Risk.RiskScore, true
}

func fraudTier(score *int) int {
	if score == nil {
		return 5
	}
	switch {
	case *score <= 10:
		return 1
	case *score <= 20:
		return 2
	case *score <= 35:
		return 3
	case *score <= 50:
		return 4
	default:
		return 6
	}
}

func isResidential(info map[string]ipAPIResp, ip, cc string) (ok bool, proxy bool) {
	r, found := info[ip]
	if !found || r.Status != "success" {
		return false, false
	}
	if !strings.EqualFold(r.CountryCode, cc) {
		return false, false
	}
	if r.Hosting {
		return false, false
	}
	return true, r.Proxy
}

func block(cfg, tag string) string {
	a := strings.Index(cfg, "<"+tag+">")
	b := strings.Index(cfg, "</"+tag+">")
	if a < 0 || b < 0 || b < a {
		return ""
	}
	return strings.TrimSpace(cfg[a+len(tag)+2 : b])
}

func indent(s string) string {
	var sb strings.Builder
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			sb.WriteString("      " + l + "\n")
		}
	}
	return sb.String()
}

func render(c cand, name string) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "  - name: %s\n    type: openvpn\n    server: %s\n    port: %d\n    proto: %s\n    cipher: AES-128-CBC\n    auth: SHA1\n    username: vpn\n    password: vpn\n", name, c.Server, c.Port, c.Proto)
	for _, t := range []string{"ca", "cert", "key"} {
		fmt.Fprintf(&b, "    %s: |\n%s", t, indent(block(c.Cfg, t)))
	}
	return b.String()
}

// current provider state from core API
func providerState(cc string) []state {
	cl := &http.Client{Timeout: 10 * time.Second}
	resp, err := cl.Get(ctl + "/providers/proxies/" + strings.ToLower(cc))
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var p struct {
		Proxies []struct {
			Name    string `json:"name"`
			Alive   bool   `json:"alive"`
			History []struct {
				Delay int `json:"delay"`
			} `json:"history"`
		} `json:"proxies"`
	}
	if json.NewDecoder(resp.Body).Decode(&p) != nil {
		return nil
	}
	var out []state
	for _, x := range p.Proxies {
		d := 0
		if n := len(x.History); n > 0 {
			d = x.History[n-1].Delay
		}
		out = append(out, state{Name: x.Name, Alive: x.Alive, Delay: d})
	}
	return out
}

// parse existing list file into entries keyed by name
func readList(path string) (map[string]string, []string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil
	}
	m := map[string]string{}
	var order []string
	var cur string
	var buf strings.Builder
	flush := func() {
		if cur != "" {
			m[cur] = buf.String()
			order = append(order, cur)
		}
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "  - name: ") {
			flush()
			cur = strings.TrimSpace(strings.TrimPrefix(l, "  - name: "))
			buf.Reset()
		}
		if cur != "" {
			buf.WriteString(l + "\n")
		}
	}
	flush()
	return m, order
}

func serverOf(entry string) string {
	for _, l := range strings.Split(entry, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "server: ") {
			return strings.TrimPrefix(l, "server: ")
		}
	}
	return ""
}

func writeAtomic(path, content string) error {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(content), 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func reload(cc string) error {
	cl := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequest("PUT", ctl+"/providers/proxies/"+strings.ToLower(cc), nil)
	if err != nil {
		return err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return &reloadHTTPError{status: resp.StatusCode, body: strings.TrimSpace(string(b))}
	}
	return nil
}

func refreshOnce() {
	wantCC := map[string]bool{}
	for _, cc := range country {
		wantCC[cc] = true
	}

	pool := loadPool()
	freshList, okSources := fetchAll()
	if len(freshList) == 0 && len(pool) == 0 {
		log.Printf("refresh skipped: all sources failed or empty and pool is empty")
		return
	}

	srcTotalByCC := map[string]int{}
	srcTCPByCC := map[string]int{}
	freshTCP := map[string]cand{}
	for _, c := range freshList {
		if !wantCC[c.CC] {
			continue
		}
		srcTotalByCC[c.CC]++
		if c.Proto == "tcp" {
			srcTCPByCC[c.CC]++
			freshTCP[candKey(c.Server, c.Port)] = c
		}
	}

	// Build unified TCP probe set: existing pool entries (for target countries) + fresh TCP candidates.
	type probeItem struct {
		key    string
		c      cand
		inPool bool
	}
	probeMap := map[string]probeItem{}
	for k, e := range pool {
		if !wantCC[e.CC] {
			continue
		}
		c := e.toCand()
		if fc, ok := freshTCP[k]; ok {
			c.Speed = fc.Speed
			c.Cfg = fc.Cfg
			c.CC = fc.CC
		}
		if c.Proto == "tcp" {
			probeMap[k] = probeItem{key: k, c: c, inPool: true}
		}
	}
	for k, fc := range freshTCP {
		if _, exists := probeMap[k]; !exists {
			probeMap[k] = probeItem{key: k, c: fc, inPool: false}
		}
	}

	// Probe TCP liveness concurrently.
	aliveProbe := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	for _, item := range probeMap {
		wg.Add(1)
		sem <- struct{}{}
		go func(it probeItem) {
			defer wg.Done()
			ok := reachable(it.c)
			<-sem
			mu.Lock()
			aliveProbe[it.key] = ok
			mu.Unlock()
		}(item)
	}
	wg.Wait()

	anyAlive := false
	for _, ok := range aliveProbe {
		if ok {
			anyAlive = true
			break
		}
	}

	// Update pool state with consecutive-2-failure eviction.
	// Guard against wiping pool if all remote sources failed AND zero TCP probes succeeded (local outage).
	now := time.Now().Unix()
	newPool := map[string]poolEntry{}
	evicted := 0
	for k, e := range pool {
		if !wantCC[e.CC] {
			newPool[k] = e
			continue
		}
		if okSources == 0 && !anyAlive {
			newPool[k] = e
			continue
		}
		if fc, ok := freshTCP[k]; ok {
			e.Speed = fc.Speed
			e.Cfg = fc.Cfg
			e.CC = fc.CC
			e.LastSeen = now
		}
		if aliveProbe[k] {
			e.FailCount = 0
			e.LastAlive = now
			newPool[k] = e
		} else {
			e.FailCount++
			if e.FailCount < maxPoolFails {
				newPool[k] = e
			} else {
				evicted++
			}
		}
	}
	for k, fc := range freshTCP {
		if _, exists := pool[k]; exists {
			continue
		}
		if aliveProbe[k] {
			newPool[k] = poolEntry{
				CC:        fc.CC,
				Server:    fc.Server,
				Port:      fc.Port,
				Proto:     fc.Proto,
				Speed:     fc.Speed,
				Cfg:       fc.Cfg,
				FailCount: 0,
				FirstSeen: now,
				LastSeen:  now,
				LastAlive: now,
			}
		}
	}

	if err := savePool(newPool); err != nil {
		log.Printf("pool save failed: %v", err)
	} else {
		log.Printf("pool updated: total=%d evicted=%d", len(newPool), evicted)
	}

	// Group pool entries and TCP-alive candidates per country, and collect IPs for residential check.
	poolTotalByCC := map[string]int{}
	aliveByCC := map[string][]cand{}
	var ipsToCheck []string
	for k, e := range newPool {
		if !wantCC[e.CC] {
			continue
		}
		poolTotalByCC[e.CC]++
		if e.Proto == "tcp" && aliveProbe[k] {
			c := e.toCand()
			aliveByCC[e.CC] = append(aliveByCC[e.CC], c)
			ipsToCheck = append(ipsToCheck, c.Server)
		}
	}

	// Verify residential purity via ip-api.com batch, with 24h cache in pool.json.
	ipInfo := map[string]ipAPIResp{}
	var uncached []string
	cached := 0
	byServer := map[string][]string{}
	for k, e := range newPool {
		byServer[e.Server] = append(byServer[e.Server], k)
	}
	seenIP := map[string]bool{}
	for _, ip := range ipsToCheck {
		if seenIP[ip] {
			continue
		}
		seenIP[ip] = true
		hit := false
		for _, k := range byServer[ip] {
			e := newPool[k]
			if e.VerifiedAt > 0 && now-e.VerifiedAt < 86400 {
				ipInfo[ip] = ipAPIResp{Status: map[bool]string{true: "success", false: "fail"}[e.VerifiedOK], CountryCode: e.VerifiedCountry, Hosting: e.VerifiedHosting, Proxy: e.VerifiedProxy, Query: ip}
				hit = true
				break
			}
		}
		if hit {
			cached++
		} else {
			uncached = append(uncached, ip)
		}
	}
	for ip, r := range queryIPAPI(uncached) {
		ipInfo[ip] = r
		for _, k := range byServer[ip] {
			e := newPool[k]
			e.VerifiedAt = now
			e.VerifiedCountry = r.CountryCode
			e.VerifiedHosting = r.Hosting
			e.VerifiedProxy = r.Proxy
			e.VerifiedOK = r.Status == "success"
			newPool[k] = e
		}
	}
	log.Printf("ip-api cache: hit=%d queried=%d", cached, len(uncached))
	if err := savePool(newPool); err != nil {
		log.Printf("pool save after verify failed: %v", err)
	}

	// Fraud score (ipquery.io) with 24h cache; unscored stays unscored (never evicted for missing score).
	fraudByIP := map[string]*int{}
	{
		var need []string
		seen := map[string]bool{}
		for _, ip := range ipsToCheck {
			if seen[ip] {
				continue
			}
			seen[ip] = true
			hit := false
			for _, k := range byServer[ip] {
				e := newPool[k]
				if e.FraudScore != nil && now-e.FraudAt < 86400 {
					fraudByIP[ip] = e.FraudScore
					hit = true
					break
				}
			}
			if !hit {
				need = append(need, ip)
			}
		}
		queried := 0
		for _, ip := range need {
			if queried >= 40 {
				break
			}
			if queried > 0 {
				time.Sleep(1600 * time.Millisecond)
			}
			queried++
			if score, ok := queryIPQuery(ip); ok {
				sc := score
				fraudByIP[ip] = &sc
				for _, k := range byServer[ip] {
					e := newPool[k]
					e.FraudScore = &sc
					e.FraudAt = now
					newPool[k] = e
				}
			}
		}
		log.Printf("ipquery fraud: scored=%d queried=%d pending=%d", len(fraudByIP), queried, len(need)-queried)
		if err := savePool(newPool); err != nil {
			log.Printf("pool save after fraud failed: %v", err)
		}
	}

	for _, cc := range country {
		path := filepath.Join(dir, strings.ToLower(cc)+".yaml")
		old, order := readList(path)
		st := providerState(cc)
		alive := map[string]bool{}
		for _, s := range st {
			if s.Alive {
				alive[s.Name] = true
			}
		}

		// Filter TCP-alive pool candidates by ip-api residential check (fail-closed).
		type verifiedCand struct {
			c     cand
			proxy bool
		}
		var vc []verifiedCand
		for _, c := range aliveByCC[cc] {
			if ok, isProxy := isResidential(ipInfo, c.Server, cc); ok {
				vc = append(vc, verifiedCand{c: c, proxy: isProxy})
			}
		}
		// Prefer non-proxy residential IPs first, then higher speed.
		sort.Slice(vc, func(i, j int) bool {
			ti, tj := fraudTier(fraudByIP[vc[i].c.Server]), fraudTier(fraudByIP[vc[j].c.Server])
			if ti != tj {
				return ti < tj
			}
			si, sj := fraudByIP[vc[i].c.Server], fraudByIP[vc[j].c.Server]
			if si != nil && sj != nil && *si != *sj {
				return *si < *sj
			}
			if vc[i].proxy != vc[j].proxy {
				return !vc[i].proxy
			}
			return vc[i].c.Speed > vc[j].c.Speed
		})

		var entries []string
		used := map[string]bool{}
		// 1. keep currently healthy entries first (existing healthy nodes are never evicted by ip-api)
		for _, n := range order {
			if alive[n] && len(entries) < maxN {
				entries = append(entries, old[n])
				used[serverOf(old[n])] = true
			}
		}
		kept := len(entries)
		// 2. add TCP-alive, residential-verified candidates
		added := 0
		for _, item := range vc {
			if len(entries) >= maxN {
				break
			}
			if used[item.c.Server] {
				continue
			}
			entries = append(entries, render(item.c, fmt.Sprintf("%s-N%d-%s", cc, added+1, item.c.Server)))
			used[item.c.Server] = true
			added++
		}

		srcTotal := srcTotalByCC[cc]
		srcTCP := srcTCPByCC[cc]
		pTotal := poolTotalByCC[cc]
		pAlive := len(aliveByCC[cc])
		verCount := len(vc)

		// 3. if still nothing new and nothing healthy, keep old entries (never wipe)
		if len(entries) == 0 {
			log.Printf("%s: sources=%d(tcp=%d) pool=%d(alive=%d) verified=%d kept_healthy=%d added=0 final=%d (never-wipe: kept existing)",
				cc, srcTotal, srcTCP, pTotal, pAlive, verCount, kept, len(order))
			continue
		}
		if kept == len(order) && added == 0 {
			log.Printf("%s: sources=%d(tcp=%d) pool=%d(alive=%d) verified=%d kept_healthy=%d added=0 final=%d (unchanged)",
				cc, srcTotal, srcTCP, pTotal, pAlive, verCount, kept, len(entries))
			continue
		}
		for i := range entries {
			if !strings.HasSuffix(entries[i], "\n") {
				entries[i] += "\n"
			}
		}
		content := "proxies:\n" + strings.Join(entries, "")
		prev, prevErr := os.ReadFile(path)
		if err := writeAtomic(path, content); err != nil {
			log.Printf("%s: write failed: %v", cc, err)
			continue
		}
		reloadStatus := "reloaded"
		if err := reload(cc); err != nil {
			var httpErr *reloadHTTPError
			if errors.As(err, &httpErr) && prevErr == nil {
				log.Printf("%s: reload rejected (%v), restoring previous list", cc, err)
				_ = writeAtomic(path, string(prev))
				_ = reload(cc)
				log.Printf("%s: sources=%d(tcp=%d) pool=%d(alive=%d) verified=%d kept_healthy=%d added=0 final=%d (restored)",
					cc, srcTotal, srcTCP, pTotal, pAlive, verCount, kept, len(order))
				continue
			}
			reloadStatus = fmt.Sprintf("reload_err=%v", err)
		}
		log.Printf("%s: sources=%d(tcp=%d) pool=%d(alive=%d) verified=%d kept_healthy=%d added=%d final=%d (%s)",
			cc, srcTotal, srcTCP, pTotal, pAlive, verCount, kept, added, len(entries), reloadStatus)
	}
}

func main() {
	log.SetFlags(log.Ltime)
	country = countries()
	os.MkdirAll(dir, 0755)
	for _, cc := range country {
		p := filepath.Join(dir, strings.ToLower(cc)+".yaml")
		if _, err := os.Stat(p); err != nil {
			if b, err := os.ReadFile(filepath.Join(seedDir, strings.ToLower(cc)+".yaml")); err == nil {
				os.WriteFile(p, b, 0644)
			}
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "--once" {
		refreshOnce()
		return
	}
	// wait for core API
	for i := 0; i < 60; i++ {
		if resp, err := http.Get(ctl + "/version"); err == nil {
			resp.Body.Close()
			break
		}
		time.Sleep(time.Second)
	}
	time.Sleep(time.Duration(envInt("FIRST_REFRESH_DELAY", 300)) * time.Second)
	for {
		refreshOnce()
		time.Sleep(time.Duration(interval) * time.Second)
	}
}
