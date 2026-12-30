package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

type key int

const (
	kUp    key = -2
	kDown  key = -3
	kEnter key = -4
	kEsc   key = -5
	kBack  key = -6
	kCtrlC key = -7
)

type item struct {
	label string
	get   func() string
	set   func(string)
	act   func()
}

type ui struct {
	w, h    int
	sel     int
	off     int
	editing bool
	buf     []rune
	job     Job
	items   []*item
	state   int
	runner  *Runner
	info    []string
	imu     sync.Mutex
	scroll  int
	msg     string
	frame   int
}

const (
	stMenu = iota
	stRun
	stInfo
)

func stty(args ...string) error {
	c := exec.Command("stty", args...)
	c.Stdin = os.Stdin
	return c.Run()
}

func rawMode() func() {
	ok := stty("-F", "/dev/tty", "raw", "-echo") == nil
	if !ok {
		if stty("raw", "-echo") != nil {
			return func() {}
		}
	}
	if stty("-F", "/dev/tty", "opost", "onlcr") != nil {
		stty("opost", "onlcr")
	}
	return func() { stty("-F", "/dev/tty", "sane") }
}

var (
	tsMu   sync.Mutex
	tsW    = 100
	tsH    = 36
	tsSeen time.Time
)

func termSize() (int, int) {
	tsMu.Lock()
	if time.Since(tsSeen) < time.Second {
		w, h := tsW, tsH
		tsMu.Unlock()
		return w, h
	}
	tsMu.Unlock()
	w, h := 100, 36
	c := exec.Command("stty", "size")
	c.Stdin = os.Stdin
	if out, err := c.Output(); err == nil {
		var hh, ww int
		if _, e := fmt.Sscanf(string(out), "%d %d", &hh, &ww); e == nil && ww >= 40 && hh >= 10 {
			w, h = ww, hh
		}
	}
	tsMu.Lock()
	tsW, tsH, tsSeen = w, h, time.Now()
	tsMu.Unlock()
	return w, h
}

func readKey() key {
	var b [1]byte
	if _, err := os.Stdin.Read(b[:]); err != nil {
		return 0
	}
	switch b[0] {
	case 13, 10:
		return kEnter
	case 127, 8:
		return kBack
	case 3:
		return kCtrlC
	case 27:
		var s [2]byte
		os.Stdin.Read(s[:1])
		if s[0] == '[' {
			os.Stdin.Read(s[1:])
			if s[1] == 'A' {
				return kUp
			}
			if s[1] == 'B' {
				return kDown
			}
		}
		return kEsc
	}
	return key(b[0])
}

func onoff(b bool) string {
	if b {
		return green + "on" + reset
	}
	return grey + "off" + reset
}

func readFile(p string) []string {
	if p == "" {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

func newUI() *ui {
	u := &ui{w: 100, h: 36, job: Job{
		Mode: "http", Port: 80, Threads: 800, MaxThreads: 3200,
		Timeout: 3 * time.Second, Duration: 60 * time.Second, Hold: 60 * time.Second,
		Ramp: 5, ReadLimit: 8192, BanThresh: 5, XFF: true,
		Headers: map[string][]string{},
	}}
	num := func(p *int) func(string) {
		return func(s string) {
			var n int
			if _, err := fmt.Sscanf(s, "%d", &n); err == nil && n > 0 {
				*p = n
			}
		}
	}
	dur := func(p *time.Duration) func(string) {
		return func(s string) {
			if d, err := time.ParseDuration(s); err == nil && d > 0 {
				*p = d
			}
		}
	}
	flt := func(p *float64) func(string) {
		return func(s string) {
			var f float64
			if _, err := fmt.Sscanf(s, "%g", &f); err == nil && f >= 0 {
				*p = f
			}
		}
	}
	u.items = []*item{
		{"Target URL", u.target, func(s string) { u.job.Targets = []string{s} }, nil},
		{"Add targets file", func() string { return fmt.Sprint(len(u.job.Targets)) }, func(s string) {
			u.job.Targets = append(u.job.Targets, readFile(s)...)
		}, nil},
		{"Mode", func() string {
			for _, m := range modeList {
				if m.key == u.job.Mode {
					return m.name
				}
			}
			return u.job.Mode
		}, func(string) {
			cur := 0
			for i, m := range modeList {
				if m.key == u.job.Mode {
					cur = i
				}
			}
			cur = (cur + 1) % len(modeList)
			u.job.Mode = modeList[cur].key
			u.job.Port = modeList[cur].port
		}, nil},
		{"Port", func() string { return fmt.Sprint(u.job.Port) }, num(&u.job.Port), nil},
		{"Threads", func() string { return fmt.Sprint(u.job.Threads) }, num(&u.job.Threads), nil},
		{"Duration", func() string { return u.job.Duration.String() }, dur(&u.job.Duration), nil},
		{"Hold (slow/rudy)", func() string { return u.job.Hold.String() }, dur(&u.job.Hold), nil},
		{"Rate req/s (0=off)", func() string { return fmt.Sprint(u.job.Rate) }, flt(&u.job.Rate), nil},
		{"Max Mbps (0=off)", func() string { return fmt.Sprint(u.job.MaxMbps) }, flt(&u.job.MaxMbps), nil},
		{"Timeout", func() string { return u.job.Timeout.String() }, dur(&u.job.Timeout), nil},
		{"Paths file", func() string { return fmt.Sprintf("%d loaded", len(u.job.Paths)) }, func(s string) {
			u.job.Paths = readFile(s)
		}, nil},
		{"Body", func() string { return u.job.Body }, func(s string) { u.job.Body = s }, nil},
		{"Proxies file", func() string { return fmt.Sprintf("%d loaded", len(u.job.Proxies)) }, func(s string) {
			u.job.Proxies = readFile(s)
		}, nil},
		{"Auto proxies", func() string { return onoff(u.job.AutoProxy) }, func(string) { u.job.AutoProxy = !u.job.AutoProxy }, nil},
		{"Origin IP (bypass)", func() string { return u.job.OriginIP }, func(s string) { u.job.OriginIP = s }, nil},
		{"Host header", func() string { return u.job.HostHeader }, func(s string) { u.job.HostHeader = s }, nil},
		{"Adaptive workers", func() string { return onoff(u.job.Adaptive) }, func(string) { u.job.Adaptive = !u.job.Adaptive }, nil},
		{"HTTP/2", func() string { return onoff(u.job.HTTP2) }, func(string) { u.job.HTTP2 = !u.job.HTTP2 }, nil},
		{"Keep-alive", func() string { return onoff(!u.job.NoKeep) }, func(string) { u.job.NoKeep = !u.job.NoKeep }, nil},
		{"Insecure TLS", func() string { return onoff(u.job.Insecure) }, func(string) { u.job.Insecure = !u.job.Insecure }, nil},
		{"[ START ATTACK ]", nil, nil, func() { u.start() }},
		{"[ HOST RECON ]", nil, nil, func() {
			u.screen(func(e func(string)) { recon(context.Background(), u.target(), e) })
		}},
		{"[ ORIGIN FIND ]", nil, nil, func() {
			u.screen(func(e func(string)) { findOrigin(u.target(), e) })
		}},
		{"[ MINECRAFT STATUS ]", nil, nil, func() { u.mcScreen() }},
		{"[ WEB DASHBOARD ]", nil, nil, func() { u.webDash() }},
		{"[ QUIT ]", nil, nil, func() { u.quit() }},
	}
	u.msg = grey + "target set karo -> mode chuno -> START ATTACK" + reset
	return u
}

func (u *ui) webDash() {
	if webUp.Load() {
		u.msg = yellow + "web already running" + reset
		return
	}
	token := newToken()
	host := publicIP()
	if host == "" {
		host = "localhost"
	}
	u.msg = green + "web: http://" + host + defaultWeb + "/?t=" + token + reset
	go serveWeb(defaultWeb, token)
}

func (u *ui) target() string {
	if len(u.job.Targets) == 0 {
		return ""
	}
	return u.job.Targets[0]
}

func (u *ui) quit() {
	fmt.Print("\033[?25h\033[?1049l")
	os.Exit(0)
}

func (u *ui) start() {
	if u.target() == "" {
		u.msg = red + "target required" + reset
		return
	}
	for i, t := range u.job.Targets {
		if !strings.Contains(t, "://") {
			u.job.Targets[i] = "http://" + t
		}
	}
	if u.job.OriginIP != "" && u.job.HostHeader == "" {
		u.job.HostHeader = hostOf(u.job.Targets[0])
	}
	u.runner = NewRunner(u.job)
	u.runner.Start()
	u.state = stRun
}

func (u *ui) screen(fn func(func(string))) {
	u.imu.Lock()
	u.info = []string{""}
	u.imu.Unlock()
	u.scroll = 0
	u.state = stInfo
	emit := func(s string) {
		u.imu.Lock()
		u.info = append(u.info, s)
		u.imu.Unlock()
	}
	if u.target() == "" {
		emit(red + "set a target first" + reset)
		return
	}
	go fn(emit)
}

func (u *ui) mcScreen() {
	u.screen(func(emit func(string)) {
		h := hostOf(u.target())
		for _, p := range []int{25565, 19132} {
			emit(purple + "── port " + fmt.Sprint(p) + reset)
			if msg, err := mcStatus(h, p); err == nil {
				emit(msg)
			} else {
				emit(grey + "  " + err.Error() + reset)
			}
		}
	})
}

func (u *ui) fill(b *strings.Builder) {
	for strings.Count(b.String(), "\n") < u.h-2 {
		b.WriteString(clr + "\n")
	}
}

func (u *ui) render() {
	u.w, u.h = termSize()
	var b strings.Builder
	b.WriteString("\033[H")
	spin := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}[u.frame%10]
	u.frame++
	brand := bold + purple + "HEXACLOUD " + version + reset + grey + "  ·  stress · recon · origin" + reset
	if u.state == stMenu {
		if u.h >= 30 {
			for _, l := range strings.Split(strings.TrimLeft(logo, "\n"), "\n") {
				b.WriteString(cyan + l + reset + clr + "\n")
			}
		}
		b.WriteString(brand + clr + "\n")
	} else {
		b.WriteString(purple + spin + " " + brand + grey + "  ·  esc back" + reset + clr + "\n")
	}
	switch u.state {
	case stMenu:
		u.renderMenu(&b)
	case stRun:
		u.renderRun(&b)
	case stInfo:
		u.renderInfo(&b)
	}
	b.WriteString("\033[J")
	out := strings.ReplaceAll(b.String(), "\r\n", "\n")
	fmt.Print(strings.ReplaceAll(out, "\n", "\r\n"))
}

func (u *ui) renderMenu(b *strings.Builder) {
	cols := 1
	if u.w >= 68 && len(u.items) > 10 {
		cols = 2
	}
	rows := u.h - 2
	if rows < 4 {
		rows = 4
	}
	per := (len(u.items) + cols - 1) / cols
	if u.sel < u.off {
		u.off = u.sel
	}
	if u.sel >= u.off+rows*cols {
		u.off = u.sel - rows*cols + cols
	}
	if u.off > len(u.items)-1 {
		u.off = max(0, len(u.items)-1)
	}
	cw := (u.w - 2) / cols
	for r := 0; r < rows; r++ {
		for c := 0; c < cols; c++ {
			i := u.off + r + c*per
			if i >= len(u.items) {
				b.WriteString(strings.Repeat(" ", cw))
				continue
			}
			it := u.items[i]
			cur := ""
			if it.get != nil {
				cur = it.get()
			}
			line := fmt.Sprintf("%-18s %s", it.label, cur)
			pad := cw - 2 - len(line)
			if pad < 0 {
				line = line[:cw-2]
				pad = 0
			}
			if i == u.sel {
				b.WriteString(bgSel + bold + "▸" + line + reset + strings.Repeat(" ", pad))
			} else {
				b.WriteString(" " + line + strings.Repeat(" ", pad))
			}
		}
		b.WriteString(clr + "\n")
	}
	u.fill(b)
	if u.editing {
		b.WriteString(cyan + " edit › " + reset + string(u.buf) + "█" + clr + "\n")
	} else if u.msg != "" {
		b.WriteString(u.msg + clr + "\n")
	} else {
		b.WriteString(grey + "↑↓ enter esc q" + reset + clr + "\n")
	}
}

func (u *ui) renderRun(b *strings.Builder) {
	s := u.runner.Snap()
	rps := 0.0
	if s.Elapsed.Seconds() > 0 {
		rps = float64(s.Sent) / s.Elapsed.Seconds()
	}
	b.WriteString(fmt.Sprintf("  mode %s   target %s   workers %d/%d\n", u.job.Mode, u.target(), s.Limit, u.job.MaxThreads))
	b.WriteString(fmt.Sprintf("  elapsed %.1fs / %s\n\n", s.Elapsed.Seconds(), u.job.Duration))
	b.WriteString(fmt.Sprintf("  %s%8.0f req/s%s   sent %d   ok %d   err %d   to %d   ban %d\n",
		bold, rps, reset, s.Sent, s.OK, s.Errs, s.Timeouts, s.Bans))
	b.WriteString(fmt.Sprintf("  bytes %d   proxy %v (%d alive)\n", s.Bytes, s.ProxyOn, s.Alive))
	b.WriteString(fmt.Sprintf("  codes 2xx %d 3xx %d 4xx %d 5xx %d\n", s.Codes[2], s.Codes[3], s.Codes[4], s.Codes[5]))
	b.WriteString(grey + strings.Repeat("─", u.w-1) + reset + "\n")
	logs := u.runner.Logs()
	rows := u.h - 20
	if rows < 3 {
		rows = 3
	}
	start := len(logs) - rows
	if start < 0 {
		start = 0
	}
	for _, l := range logs[start:] {
		b.WriteString(dim + l + reset + clr + "\n")
	}
	u.fill(b)
	b.WriteString(grey + " esc stop & back" + reset + clr + "\n")
}

func (u *ui) renderInfo(b *strings.Builder) {
	u.imu.Lock()
	lines := append([]string{}, u.info...)
	u.imu.Unlock()
	rows := u.h - 2
	if rows < 4 {
		rows = 4
	}
	if u.scroll > len(lines)-rows {
		u.scroll = max(0, len(lines)-rows)
	}
	if u.scroll < 0 {
		u.scroll = 0
	}
	for i := u.scroll; i < len(lines) && i < u.scroll+rows; i++ {
		b.WriteString(lines[i] + clr + "\n")
	}
	u.fill(b)
	b.WriteString(grey + " ↑↓ scroll · esc back" + reset + clr + "\n")
}

func (u *ui) loop() {
	keys := make(chan key, 32)
	go func() {
		for {
			if k := readKey(); k != 0 {
				keys <- k
			}
		}
	}()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	fmt.Print("\033[?1049h\033[?25l")
	defer fmt.Print("\033[?25h\033[?1049l")
	u.render()
	for {
		select {
		case k := <-keys:
			u.handle(k)
			u.render()
		case <-tick.C:
			u.render()
		}
	}
}

func (u *ui) handle(k key) {
	u.msg = ""
	switch u.state {
	case stMenu:
		if u.editing {
			it := u.items[u.sel]
			switch k {
			case kEnter:
				it.set(string(u.buf))
				u.editing = false
				u.buf = nil
			case kEsc:
				u.editing = false
				u.buf = nil
			case kBack:
				if len(u.buf) > 0 {
					u.buf = u.buf[:len(u.buf)-1]
				}
			default:
				if k > 31 && k < 127 {
					u.buf = append(u.buf, rune(k))
				}
			}
			return
		}
		switch k {
		case kUp:
			if u.sel > 0 {
				u.sel--
			}
		case kDown:
			if u.sel < len(u.items)-1 {
				u.sel++
			}
		case kEnter:
			it := u.items[u.sel]
			if it.set == nil {
				if it.act != nil {
					it.act()
				}
				return
			}
			u.editing = true
			u.buf = []rune(it.get())
		case 'q', kCtrlC:
			u.quit()
		}
	case stRun:
		if k == kEsc || k == kCtrlC {
			u.runner.Stop()
			u.state = stMenu
		}
	case stInfo:
		switch k {
		case kEsc, 'q':
			u.state = stMenu
		case kUp:
			u.scroll--
		case kDown:
			u.scroll++
		}
	}
}

func runUI() {
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice == 0 {
		fmt.Println("stdin terminal nahi hai - use: ./spurt --web")
		return
	}
	restore := rawMode()
	defer restore()
	newUI().loop()
}
