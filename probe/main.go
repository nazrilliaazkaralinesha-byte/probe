package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

type Result struct {
	Phase  string `json:"phase"`
	Target string `json:"target"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
	Score  int    `json:"score"`
}

var (
	portal   = flag.String("portal", "http://connectivitycheck.gstatic.com/generate_204", "URL portal captive / uji konektivitas")
	target   = flag.String("target", "http://example.com", "URL yang ingin dicapai")
	markerF  = flag.String("marker", "", "string penanda di body (default: host target)")
	candFile = flag.String("candidates", "", "file daftar kandidat, satu per baris")
	outFile  = flag.String("out", "hasil.json", "file keluaran JSON")
	timeout  = flag.Duration("timeout", 4*time.Second, "timeout per probe")
)

func client() *http.Client {
	return &http.Client{
		Timeout: *timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func checkIPv6(ctx context.Context) []Result {
	hosts := []string{"[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443"}
	var rs []Result
	for _, h := range hosts {
		r := Result{Phase: "ipv6", Target: h}
		d := net.Dialer{Timeout: *timeout}
		c, err := d.DialContext(ctx, "tcp6", h)
		if err != nil {
			r.Detail = err.Error()
		} else {
			c.Close()
			r.OK, r.Score, r.Detail = true, 40, "IPv6 tembus ke 443"
		}
		rs = append(rs, r)
	}
	return rs
}

func dnsPacket(name string) []byte {
	b := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, p := range strings.Split(name, ".") {
		b = append(b, byte(len(p)))
		b = append(b, p...)
	}
	return append(b, 0, 0, 1, 0, 1)
}

func checkDNS() []Result {
	var rs []Result
	for _, srv := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
		r := Result{Phase: "dns", Target: srv}
		c, err := net.DialTimeout("udp", srv, *timeout)
		if err != nil {
			r.Detail = err.Error()
			rs = append(rs, r)
			continue
		}
		c.SetDeadline(time.Now().Add(*timeout))
		c.Write(dnsPacket("example.com"))
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		c.Close()
		if err == nil && n > 12 {
			r.OK, r.Score, r.Detail = true, 30, "resolver menjawab"
		} else {
			r.Detail = fmt.Sprintf("tidak ada jawaban (n=%d)", n)
		}
		rs = append(rs, r)
	}
	return rs
}

func checkICMP(ctx context.Context) []Result {
	r := Result{Phase: "icmp", Target: "1.1.1.1"}
	var args []string
	if runtime.GOOS == "windows" {
		args = []string{"-n", "2", "-w", "2000", "1.1.1.1"}
	} else {
		args = []string{"-c", "2", "-W", "2", "1.1.1.1"}
	}
	out, err := exec.CommandContext(ctx, "ping", args...).CombinedOutput()
	if err == nil {
		r.OK, r.Score, r.Detail = true, 25, "ICMP dibalas"
	} else {
		r.Detail = strings.TrimSpace(string(out))
	}
	return []Result{r}
}

func checkPorts() []Result {
	ports := []int{80, 443, 8080, 8443, 5228, 53}
	var rs []Result
	for _, p := range ports {
		addr := fmt.Sprintf("1.1.1.1:%d", p)
		r := Result{Phase: "port", Target: addr}
		c, err := net.DialTimeout("tcp", addr, *timeout)
		if err != nil {
			r.Detail = "tertutup/filter"
		} else {
			c.Close()
			r.OK, r.Score, r.Detail = true, 15, "terbuka"
		}
		rs = append(rs, r)
	}
	return rs
}

var hostRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}\b`)

func collectCandidates(ctx context.Context) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || len(h) > 80 || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", *portal, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	var fetchErr error
	if resp, err := client().Do(req); err == nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 500000))
		resp.Body.Close()
		for _, m := range hostRe.FindAllString(string(body), -1) {
			add(m)
		}
	} else {
		fetchErr = err
	}
	if *candFile != "" {
		if f, err := os.Open(*candFile); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				l := strings.TrimSpace(sc.Text())
				if l == "" || strings.HasPrefix(l, "#") {
					continue
				}
				add(l)
			}
			f.Close()
		}
	}
	return out, fetchErr
}

type variant struct {
	name  string
	apply func(*http.Request, string)
}

func testCandidates(ctx context.Context, cands []string) []Result {
	if len(cands) == 0 {
		return nil
	}
	u, _ := url.Parse(*target)
	th := ""
	if u != nil {
		th = u.Hostname()
	}
	marker := *markerF
	if marker == "" {
		marker = th
	}
	vs := []variant{
		{"Host", func(r *http.Request, t string) { r.Host = t }},
		{"X-Forwarded-Host", func(r *http.Request, t string) { r.Header.Set("X-Forwarded-Host", t) }},
		{"X-Online-Host", func(r *http.Request, t string) { r.Header.Set("X-Online-Host", t) }},
		{"X-Forwarded-For", func(r *http.Request, t string) { r.Header.Set("X-Forwarded-For", "10.0.0.1") }},
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var out []Result
	sem := make(chan struct{}, 8)
	push := func(r Result) { mu.Lock(); out = append(out, r); mu.Unlock() }

	for _, c := range cands {
		if c == th {
			continue
		}
		wg.Add(1)
		go func(c string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ips, err := net.LookupHost(c)
			if err != nil || len(ips) == 0 {
				push(Result{Phase: "kandidat", Target: c, Detail: "gagal resolve"})
				return
			}
			ip := ips[0]
			for _, v := range vs {
				r := Result{Phase: "inject", Target: c + " [" + v.name + "]"}
				req, err := http.NewRequestWithContext(ctx, "GET", "http://"+ip+"/", nil)
				if err != nil {
					r.Detail = err.Error()
					push(r)
					continue
				}
				req.Host = ip
				req.Header.Set("User-Agent", "Mozilla/5.0")
				v.apply(req, th)
				resp, err := client().Do(req)
				if err != nil {
					r.Detail = err.Error()
					push(r)
					continue
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 200000))
				resp.Body.Close()
				r.Detail = fmt.Sprintf("status=%d len=%d", resp.StatusCode, len(body))
				if resp.StatusCode == 200 && len(body) > 200 {
					if marker != "" && strings.Contains(strings.ToLower(string(body)), strings.ToLower(marker)) {
						r.OK, r.Score = true, 30
						r.Detail += " marker cocok"
					} else {
						r.Score = 10
						r.Detail += " 200 tanpa marker"
					}
				}
				push(r)
			}
		}(c)
	}
	wg.Wait()
	return out
}

func main() {
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	var all []Result
	all = append(all, checkIPv6(ctx)...)
	all = append(all, checkDNS()...)
	all = append(all, checkICMP(ctx)...)
	all = append(all, checkPorts()...)

	cands, err := collectCandidates(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "peringatan portal:", err)
	}
	fmt.Fprintf(os.Stderr, "%d kandidat diuji\n", len(cands))
	all = append(all, testCandidates(ctx, cands)...)

	sort.SliceStable(all, func(i, j int) bool { return all[i].Score > all[j].Score })

	fmt.Println("| skor | fase | target | detail |")
	fmt.Println("|---|---|---|---|")
	for _, r := range all {
		fmt.Printf("| %d | %s | %s | %s |\n", r.Score, r.Phase, r.Target, r.Detail)
	}
	b, _ := json.MarshalIndent(all, "", "  ")
	if err := os.WriteFile(*outFile, b, 0o644); err == nil {
		fmt.Fprintf(os.Stderr, "hasil disimpan: %s\n", *outFile)
	}
}
