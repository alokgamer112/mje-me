package main

import (
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

var cdnNets []*net.IPNet

func init() {
	for _, c := range []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	} {
		if _, n, err := net.ParseCIDR(c); err == nil {
			cdnNets = append(cdnNets, n)
		}
	}
}

func isCDN(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range cdnNets {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

func short(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

func fetchHash(host, ip string) (string, int) {
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).Dial(network, net.JoinHostPort(ip, "443"))
		},
	}
	c := &http.Client{Timeout: 8 * time.Second, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", "https://"+ip+"/", nil)
	req.Host = host
	req.Header.Set("User-Agent", uas[0])
	resp, err := c.Do(req)
	if err != nil {
		return "", 0
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32768))
	return fmt.Sprintf("%x", md5.Sum(b)), resp.StatusCode
}

func crtSubs(domain string) []string {
	c := &http.Client{Timeout: 20 * time.Second}
	resp, err := c.Get("https://crt.sh/?q=%25." + domain + "&output=json")
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var rows []struct {
		Name string `json:"name_value"`
	}
	if json.NewDecoder(resp.Body).Decode(&rows) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range rows {
		for _, n := range strings.Split(r.Name, "\n") {
			n = strings.TrimPrefix(strings.TrimSpace(n), "*.")
			if n != "" && !seen[n] && strings.HasSuffix(n, domain) {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}

type cand struct {
	ip   string
	via  string
	same bool
}

func findOrigin(target string, emit func(string)) {
	host := hostOf(target)
	parts := strings.Split(host, ".")
	domain := host
	if len(parts) > 2 {
		domain = strings.Join(parts[len(parts)-2:], ".")
	}
	emit(cyan + "domain: " + reset + domain)

	emit(grey + "baseline from cdn...")
	baseHash, baseCode := fetchHash(host, host)
	emit(fmt.Sprintf("  baseline %s / %d", short(baseHash), baseCode))

	emit(grey + "certificate transparency pull...")
	subs := crtSubs(domain)
	emit(fmt.Sprintf("  %d subdomains", len(subs)))

	var cands []cand
	seen := map[string]bool{}
	add := func(ip, via string) {
		if ip == "" || seen[ip] || isCDN(ip) {
			return
		}
		seen[ip] = true
		cands = append(cands, cand{ip: ip, via: via})
	}
	for _, s := range subs {
		if ips, err := net.LookupHost(s); err == nil {
			for _, ip := range ips {
				add(ip, "crt:"+s)
			}
		}
	}
	if txt, err := net.LookupTXT(domain); err == nil {
		for _, t := range txt {
			for _, f := range strings.Fields(t) {
				if strings.HasPrefix(f, "ip4:") {
					add(strings.TrimPrefix(f, "ip4:"), "spf")
				}
			}
		}
	}
	if mx, err := net.LookupMX(domain); err == nil {
		for _, m := range mx {
			if ips, err := net.LookupHost(strings.TrimSuffix(m.Host, ".")); err == nil {
				for _, ip := range ips {
					add(ip, "mx")
				}
			}
		}
	}
	if ips, err := net.LookupHost(domain); err == nil {
		for _, ip := range ips {
			add(ip, "a-record")
		}
	}

	emit(fmt.Sprintf("  %d non-cdn candidates, verifying", len(cands)))
	if len(cands) == 0 {
		emit(red + "no candidates found" + reset)
		return
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 20)
	for i := range cands {
		wg.Add(1)
		go func(c *cand) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			h, _ := fetchHash(host, c.ip)
			mu.Lock()
			c.same = baseHash != "" && h == baseHash
			mu.Unlock()
		}(&cands[i])
	}
	wg.Wait()

	sort.SliceStable(cands, func(i, j int) bool { return cands[i].same && !cands[j].same })
	emit("")
	for _, c := range cands {
		if c.same {
			emit(green + "  CONFIRMED  " + c.ip + "  " + dim + c.via + reset)
		} else {
			emit(grey + "  candidate  " + c.ip + "  " + c.via + reset)
		}
	}
	emit("")
	emit(yellow + "attack: --origin-ip <ip> --host-header " + host + reset)
}
