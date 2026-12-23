package webguard

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// coolifyProxyDir is where Coolify keeps its Traefik, on every server it
// manages.
const coolifyProxyDir = "/data/coolify/proxy"

// CoolifyServer reports whether Coolify manages this server's proxy.
func CoolifyServer() bool {
	st, err := os.Stat(coolifyProxyDir)
	return err == nil && st.IsDir()
}

var webServerNames = map[string]string{
	"traefik": "Traefik", "caddy": "Caddy", "nginx": "nginx", "apache2": "Apache", "httpd": "Apache",
	"haproxy": "HAProxy", "envoy": "Envoy", "litespeed": "LiteSpeed", "lshttpd": "LiteSpeed", "openresty": "OpenResty",
}

// DetectServer names what answers on 80 or 443, "" when nothing but this
// agent does. It is for telling the operator why there is no log to read.
func DetectServer() string { return detectServer("/proc", os.Getpid()) }

func detectServer(proc string, self int) string {
	inodes := map[string]bool{}
	for _, f := range []string{"net/tcp", "net/tcp6"} {
		listening(filepath.Join(proc, f), []int{80, 443}, inodes)
	}
	selfExe := exeOf(proc, self)
	found := ""
	for _, pid := range pids(proc) {
		if pid == self || !holds(proc, pid, inodes) {
			continue
		}
		if exe := exeOf(proc, pid); exe != "" && exe == selfExe {
			continue
		}
		name := commOf(proc, pid)
		if name == "docker-proxy" {
			name = publishedBy(proc, pid)
		}
		if known, ok := webServerNames[name]; ok {
			return known
		}
		found = name
	}
	if found == "" {
		// Docker without its proxy process publishes ports in the firewall
		// alone, so no socket shows for them.
		for _, pid := range pids(proc) {
			if name := commOf(proc, pid); name == "traefik" || name == "caddy" {
				return webServerNames[name]
			}
		}
	}
	return found
}

// publishedBy names the web server in the container a docker-proxy forwards
// to.
func publishedBy(proc string, proxy int) string {
	args, _ := os.ReadFile(filepath.Join(proc, strconv.Itoa(proxy), "cmdline"))
	var ip string
	var port int
	f := strings.Split(string(args), "\x00")
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "-container-ip":
			ip = f[i+1]
		case "-container-port":
			port, _ = strconv.Atoi(f[i+1])
		}
	}
	const unknown = "a Docker container"
	if ip == "" || port == 0 {
		return unknown
	}
	for _, pid := range pids(proc) {
		name := commOf(proc, pid)
		if _, ok := webServerNames[name]; !ok {
			continue
		}
		dir := filepath.Join(proc, strconv.Itoa(pid), "net")
		trie, _ := os.ReadFile(filepath.Join(dir, "fib_trie"))
		if !strings.Contains(string(trie), "-- "+ip+"\n") {
			continue
		}
		on := map[string]bool{}
		listening(filepath.Join(dir, "tcp"), []int{port}, on)
		listening(filepath.Join(dir, "tcp6"), []int{port}, on)
		if len(on) > 0 {
			return name
		}
	}
	return unknown
}

func pids(proc string) []int {
	entries, _ := os.ReadDir(proc)
	var out []int
	for _, e := range entries {
		if n, err := strconv.Atoi(e.Name()); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func commOf(proc string, pid int) string {
	b, _ := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "comm"))
	return strings.TrimSpace(string(b))
}

func exeOf(proc string, pid int) string {
	s, _ := os.Readlink(filepath.Join(proc, strconv.Itoa(pid), "exe"))
	return strings.TrimSuffix(s, " (deleted)")
}

func holds(proc string, pid int, inodes map[string]bool) bool {
	dir := filepath.Join(proc, strconv.Itoa(pid), "fd")
	fds, _ := os.ReadDir(dir)
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(dir, fd.Name()))
		if err != nil {
			continue
		}
		if s, ok := strings.CutPrefix(link, "socket:["); ok && inodes[strings.TrimSuffix(s, "]")] {
			return true
		}
	}
	return false
}

// listening adds the inodes of the LISTEN sockets on ports in a
// /proc/net/tcp file.
func listening(file string, ports []int, into map[string]bool) {
	f, err := os.Open(file)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		c := strings.Fields(sc.Text())
		if len(c) < 10 || c[3] != "0A" {
			continue
		}
		for _, p := range ports {
			if strings.HasSuffix(c[1], fmt.Sprintf(":%04X", p)) {
				into[c[9]] = true
			}
		}
	}
}
