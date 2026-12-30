package main

import (
	"context"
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

var scanPorts = []int{21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995,
	3000, 3306, 3389, 5000, 5432, 6379, 8000, 8080, 8443, 9200, 11211, 19132, 25565, 27017}

var probePaths = []string{"/", "/login", "/search", "/api", "/api/v1", "/graphql",
	"/cart", "/account", "/upload", "/wp-login.php", "/admin", "/api/search", "/user"}

func hostOf(t string) string {
	h := t
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.Index(h, ":"); i >= 0 {
		h = h[:i]
	}
	return h
}

func sec(emit func(string), name string) {
	emit("")
	emit(purple + "── " + name + " " + strings.Repeat("─", 46) + reset)
}

type sig struct {
	name    string
	headers []string
	body    []string
}

var wafSigs = []sig{
	{"Cloudflare", []string{"cf-ray", "cf-cache-status"}, []string{"just a moment", "cloudflare"}},
	{"Akamai", []string{"akamai-grn", "x-akamai-transformed"}, []string{"akamai"}},
	{"Imperva", []string{"x-iinfo", "x-cdn"}, []string{"incap_ses", "imperva"}},
	{"Sucuri", []string{"x-sucuri-id", "x-sucuri-cache"}, []string{"sucuri"}},
	{"CloudFront", []string{"x-amz-cf-id", "x-amz-cf-pop"}, []string{"cloudfront"}},
	{"Fastly", []string{"x-served-by", "x-fastly-request-id"}, []string{"fastly"}},
}

var stackSigs = []sig{
	{"nginx", []string{"server"}, []string{"nginx"}},
	{"openresty", []string{"server"}, []string{"openresty"}},
	{"Apache", []string{"server"}, []string{"apache"}},
	{"LiteSpeed", []string{"server"}, []string{"litespeed"}},
	{"IIS", []string{"server"}, []string{"microsoft-iis"}},
	{"Express/Node", []string{"x-powered-by"}, []string{"express"}},
	{"PHP", []string{"x-powered-by"}, []string{"php"}},
	{"ASP.NET", []string{"x-aspnet-version", "x-powered-by"}, []string{"asp.net"}},
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func fingerprint(resp *http.Response, body []byte, emit func(string)) {
	var waf, stack []string
	low := strings.ToLower(string(body))
	for _, s := range wafSigs {
		hit := false
		for _, h := range s.headers {
			if resp.Header.Get(h) != "" {
				hit = true
			}
		}
		if !hit {
			for _, b := range s.body {
				if strings.Contains(low, b) {
					hit = true
				}
			}
		}
		if hit {
			waf = append(waf, s.name)
		}
	}
	for _, s := range stackSigs {
		for _, h := range s.headers {
			v := strings.ToLower(resp.Header.Get(h))
			for _, b := range s.body {
				if strings.Contains(v, b) {
					stack = append(stack, s.name)
				}
			}
		}
	}
	if len(waf) > 0 {
		emit("  " + red + "waf          " + strings.Join(uniq(waf), ", ") + reset)
	} else {
		emit("  " + green + "waf          none detected" + reset)
	}
	if len(stack) > 0 {
		emit("  stack        " + strings.Join(uniq(stack), ", "))
	}
}

func recon(ctx context.Context, target string, emit func(string)) {
	host := hostOf(target)
	emit(cyan + "target: " + reset + host)
	emit(grey + "recon running..." + reset)

	ips, err := net.LookupHost(host)
	if err != nil {
		emit(red + "dns failed: " + err.Error() + reset)
		return
	}
	sec(emit, "DNS / IP")
	for _, ip := range ips {
		emit("  " + ip)
	}
	ip := ips[0]

	sec(emit, "GEO / ASN")
	c := &http.Client{Timeout: 8 * time.Second}
	if resp, err := c.Get("http://ip-api.com/json/" + ip + "?fields=status,country,regionName,city,isp,org,as,reverse,timezone"); err == nil {
		defer resp.Body.Close()
		var g map[string]any
		if json.NewDecoder(resp.Body).Decode(&g) == nil {
			for _, k := range []string{"country", "regionName", "city", "timezone", "isp", "org", "as", "reverse"} {
				if v, ok := g[k]; ok && v != "" {
					emit(fmt.Sprintf("  %-12s %v", k, v))
				}
			}
		}
	}

	sec(emit, "RECORDS")
	if cn, err := net.LookupCNAME(host); err == nil && cn != host+"." {
		emit("  cname        " + cn)
	}
	if mx, err := net.LookupMX(host); err == nil {
		for _, m := range mx {
			emit("  mx           " + m.Host)
		}
	}
	if ns, err := net.LookupNS(host); err == nil {
		for _, n := range ns {
			emit("  ns           " + n.Host)
		}
	}
	if txt, err := net.LookupTXT(host); err == nil {
		for _, t := range txt {
			emit("  txt          " + t)
		}
	}
	if pt, err := net.LookupAddr(ip); err == nil {
		emit("  ptr          " + strings.Join(pt, " "))
	}

	sec(emit, "PORTS")
	var mu sync.Mutex
	var wg sync.WaitGroup
	var open []int
	sem := make(chan struct{}, 40)
	for _, p := range scanPorts {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, fmt.Sprint(p)), 1500*time.Millisecond); err == nil {
				c.Close()
				mu.Lock()
				open = append(open, p)
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	sort.Ints(open)
	if len(open) == 0 {
		emit("  " + grey + "no common ports open" + reset)
	} else {
		parts := make([]string, len(open))
		for i, p := range open {
			parts[i] = fmt.Sprint(p)
		}
		emit("  " + green + strings.Join(parts, " ") + reset)
	}

	sec(emit, "TLS")
	if tc, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", net.JoinHostPort(ip, "443"), &tls.Config{InsecureSkipVerify: true}); err == nil {
		if cs := tc.ConnectionState().PeerCertificates; len(cs) > 0 {
			emit("  cn           " + cs[0].Subject.CommonName)
			emit("  issuer       " + cs[0].Issuer.CommonName)
			emit("  expires      " + cs[0].NotAfter.Format(time.RFC3339))
			emit("  san          " + strings.Join(cs[0].DNSNames, " "))
		}
		tc.Close()
	} else {
		emit("  " + grey + "no TLS on 443" + reset)
	}

	sec(emit, "HTTP / WAF / STACK")
	hc := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if resp, err := hc.Get("https://" + host); err == nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
		resp.Body.Close()
		emit("  status       " + resp.Status)
		for _, h := range []string{"Server", "Content-Type", "X-Powered-By", "Via", "Cf-Ray"} {
			if v := resp.Header.Get(h); v != "" {
				emit("  " + strings.ToLower(h) + " " + v)
			}
		}
		fingerprint(resp, body, emit)
	} else {
		emit("  " + grey + "request failed" + reset)
	}

	sec(emit, "EXPENSIVE ENDPOINTS")
	type timed struct {
		p    string
		d    time.Duration
		code int
	}
	var res []timed
	var mu2 sync.Mutex
	var wg2 sync.WaitGroup
	for _, p := range probePaths {
		wg2.Add(1)
		go func(p string) {
			defer wg2.Done()
			t0 := time.Now()
			req, _ := http.NewRequest("GET", "https://"+host+p, nil)
			req.Header.Set("User-Agent", uas[0])
			r, err := hc.Do(req)
			if err != nil {
				return
			}
			io.CopyN(io.Discard, r.Body, 2048)
			r.Body.Close()
			mu2.Lock()
			res = append(res, timed{p, time.Since(t0), r.StatusCode})
			mu2.Unlock()
		}(p)
	}
	wg2.Wait()
	sort.Slice(res, func(i, j int) bool { return res[i].d > res[j].d })
	for i, r := range res {
		if i >= 6 {
			break
		}
		emit(fmt.Sprintf("  %-22s %6dms  %d", r.p, r.d.Milliseconds(), r.code))
	}
	if len(res) > 0 {
		emit("  " + yellow + "heaviest: " + res[0].p + reset)
	}

	sec(emit, "MINECRAFT")
	done := false
	for _, p := range []int{25565, 19132} {
		if msg, err := mcStatus(host, p); err == nil {
			emit(msg)
			done = true
			break
		}
	}
	if !done {
		emit("  " + grey + "none on 25565 / 19132" + reset)
	}

	sec(emit, "DONE")
	emit(grey + "R re-run · ESC back · WAF dikhe to ORIGIN FIND chalao" + reset)
	_ = ctx
}

func mcStatus(host string, port int) (string, error) {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprint(port)), 4*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(mcHandshake(host, port)); err != nil {
		return "", err
	}
	n, err := readVarInt(c)
	if err != nil || n <= 0 || n > 1<<17 {
		return "", fmt.Errorf("bad response")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c, buf); err != nil {
		return "", err
	}
	var st struct {
		Version struct{ Name string }
		Players struct{ Online, Max int }
		Desc    json.RawMessage `json:"description"`
	}
	if err := json.Unmarshal(buf[3:], &st); err != nil {
		return "", err
	}
	return fmt.Sprintf("  version      %s\n  players      %d/%d\n  motd         %s",
		st.Version.Name, st.Players.Online, st.Players.Max, strings.Trim(string(st.Desc), `"`)), nil
}
