package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed dash.html
var dashHTML string

const defaultWeb = ":8080"

var webUp atomic.Bool

func newToken() string {
	b := make([]byte, 5)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

type startReq struct {
	Target     string  `json:"target"`
	Mode       string  `json:"mode"`
	Port       int     `json:"port"`
	Threads    int     `json:"threads"`
	Duration   string  `json:"duration"`
	Timeout    string  `json:"timeout"`
	Rate       float64 `json:"rate"`
	MaxMbps    float64 `json:"maxMbps"`
	Paths      string  `json:"paths"`
	Proxies    string  `json:"proxies"`
	Body       string  `json:"body"`
	OriginIP   string  `json:"originIp"`
	HostHeader string  `json:"hostHeader"`
	Adaptive   bool    `json:"adaptive"`
	HTTP2      bool    `json:"http2"`
	Insecure   bool    `json:"insecure"`
	NoKeep     bool    `json:"noKeep"`
	AutoProxy  bool    `json:"autoProxy"`
}

func serveWeb(addr, token string) {
	if !webUp.CompareAndSwap(false, true) {
		return
	}
	defer webUp.Store(false)
	mux := http.NewServeMux()
	var mu sync.Mutex
	var cur *Runner
	var rec []string
	var recRun bool

	auth := func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("t") != token {
			http.Error(w, "bad token", 403)
			return false
		}
		return true
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, dashHTML)
	})

	mux.HandleFunc("/api/start", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		var q startReq
		if json.NewDecoder(r.Body).Decode(&q) != nil || q.Target == "" {
			http.Error(w, "bad request", 400)
			return
		}
		if q.Threads < 1 {
			q.Threads = 500
		}
		if q.Mode == "" {
			q.Mode = "http"
		}
		j := Job{Targets: []string{q.Target}, Mode: q.Mode, Port: q.Port,
			Threads: q.Threads, MaxThreads: q.Threads * 4, Duration: time.Hour,
			Timeout: 3 * time.Second, Hold: 60 * time.Second, Ramp: 5,
			ReadLimit: 8192, BanThresh: 5, XFF: true, Headers: map[string][]string{},
			Paths: lines(q.Paths), Proxies: lines(q.Proxies), Body: q.Body,
			OriginIP: q.OriginIP, HostHeader: q.HostHeader, Adaptive: q.Adaptive,
			HTTP2: q.HTTP2, Insecure: q.Insecure, NoKeep: q.NoKeep, AutoProxy: q.AutoProxy,
			Rate: q.Rate, MaxMbps: q.MaxMbps}
		if d, err := time.ParseDuration(q.Duration); err == nil && d > 0 {
			j.Duration = d
		}
		if d, err := time.ParseDuration(q.Timeout); err == nil && d > 0 {
			j.Timeout = d
		}
		if j.Port == 0 {
			if m, ok := modeIndex[j.Mode]; ok {
				j.Port = modeList[m].port
			} else {
				j.Port = 80
			}
		}
		mu.Lock()
		if cur != nil {
			cur.Stop()
		}
		cur = NewRunner(j)
		mu.Unlock()
		cur.Start()
		fmt.Fprint(w, "ok")
	})

	mux.HandleFunc("/api/stop", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		mu.Lock()
		if cur != nil {
			cur.Stop()
			cur = nil
		}
		mu.Unlock()
		fmt.Fprint(w, "ok")
	})

	mux.HandleFunc("/api/recon", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		var q struct {
			Target string `json:"target"`
			Kind   string `json:"kind"`
		}
		if json.NewDecoder(r.Body).Decode(&q) != nil || q.Target == "" {
			http.Error(w, "bad request", 400)
			return
		}
		mu.Lock()
		if recRun {
			mu.Unlock()
			fmt.Fprint(w, "busy")
			return
		}
		recRun = true
		rec = nil
		mu.Unlock()
		emit := func(s string) {
			mu.Lock()
			rec = append(rec, s)
			if len(rec) > 400 {
				rec = rec[len(rec)-400:]
			}
			mu.Unlock()
		}
		go func() {
			if q.Kind == "origin" {
				findOrigin(q.Target, emit)
			} else {
				recon(context.Background(), q.Target, emit)
			}
			mu.Lock()
			recRun = false
			mu.Unlock()
		}()
		fmt.Fprint(w, "ok")
	})

	mux.HandleFunc("/api/stream", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		f, ok := w.(http.Flusher)
		if !ok {
			return
		}
		for {
			mu.Lock()
			var s Snapshot
			var run []string
			if cur != nil {
				s = cur.Snap()
				run = cur.Logs()
			}
			body := map[string]any{"stats": s, "rec": rec, "log": run}
			mu.Unlock()
			b, _ := json.Marshal(body)
			fmt.Fprintf(w, "data: %s\n\n", b)
			f.Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(time.Second):
			}
		}
	})

	fmt.Printf("dashboard: http://%s/?t=%s\n", addr, token)
	if err := http.ListenAndServe(addr, mux); err != nil {
		fmt.Println("serve error:", err)
	}
}
