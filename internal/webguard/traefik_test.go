package webguard

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func traefikJSON(addr, extra string) string {
	return `{"ClientAddr":"` + addr + `","ClientHost":"6.6.6.6","ClientUsername":"-","DownstreamContentSize":19,"DownstreamStatus":404,"RequestMethod":"GET","RequestPath":"/.env?a=\"b","RequestProtocol":"HTTP/2.0","StartUTC":"2026-12-23T12:00:00.123456789Z","request_User-Agent":"curl/8"` + extra + `,"level":"info","msg":"","time":"2026-12-23T12:00:00Z"}`
}

func TestTraefikJSONLine(t *testing.T) {
	e, ok := ParseLine(traefikJSON("203.0.113.7:51234", "") + "\n")
	if !ok || e.RemoteIP != "203.0.113.7" || e.Method != "GET" || e.Path != `/.env?a="b` || e.Status != 404 || e.UserAgent != "curl/8" || e.Time.IsZero() {
		t.Fatalf("%v %+v", ok, e)
	}
	// What is stored and shown reads back as an ordinary log line.
	if r, ok := ParseLine(e.Raw); !ok || r.RemoteIP != e.RemoteIP || r.Path != e.Path || r.UserAgent != e.UserAgent || r.Status != e.Status {
		t.Fatalf("raw %q: %+v", e.Raw, r)
	}
	for _, bad := range []string{`{`, `{}`, `{"level":"error","msg":"x"}`, traefikJSON("nonsense", ``)[:40]} {
		if _, ok := ParseLine(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestRealClientBelievesOnlyKnownProxies(t *testing.T) {
	ps, err := newProxySet([]string{"10.0.0.5", "198.51.100.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	const cf = "173.245.48.9:443"
	xff := func(s string) string { return `,"request_X-Forwarded-For":"` + s + `"` }
	cfip := func(s string) string { return `,"request_Cf-Connecting-Ip":"` + s + `"` }
	for name, c := range map[string]struct{ addr, extra, want string }{
		"direct visitor lying":           {"203.0.113.7:1", xff("8.8.8.8") + cfip("8.8.8.8"), "203.0.113.7"},
		"docker gateway lying":           {"172.18.0.1:1", xff("8.8.8.8") + cfip("8.8.8.8"), "172.18.0.1"},
		"cloudflare":                     {cf, xff("8.8.8.8, 203.0.113.7") + cfip("203.0.113.7"), "203.0.113.7"},
		"cloudflare, header not kept":    {cf, xff("8.8.8.8, 203.0.113.7"), "203.0.113.7"},
		"cloudflare worker":              {cf, cfip("2a06:98c0:3600::103"), "2a06:98c0:3600::103"},
		"cloudflare, nothing kept":       {cf, "", "173.245.48.9"},
		"own balancer":                   {"10.0.0.5:9", xff("8.8.8.8, 203.0.113.7"), "203.0.113.7"},
		"own balancer ignores cf header": {"10.0.0.5:9", cfip("8.8.8.8"), "10.0.0.5"},
		"two own proxies":                {"10.0.0.5:9", xff("8.8.8.8, 203.0.113.7, 198.51.100.3"), "203.0.113.7"},
		"garbage hop":                    {"10.0.0.5:9", xff("8.8.8.8, junk"), "10.0.0.5"},
	} {
		e, ok := ParseLine(traefikJSON(c.addr, c.extra))
		if !ok {
			t.Fatalf("%s: not parsed", name)
		}
		if got := ps.realClient(e); got.RemoteIP != c.want {
			t.Errorf("%s: %s, want %s", name, got.RemoteIP, c.want)
		}
	}
	if !ps.contains("2a06:98c0:3600::103") {
		t.Error("a Cloudflare Worker's address must stay unbannable")
	}
}

func TestDetectServer(t *testing.T) {
	const head = "  sl  local_address rem_address st\n"
	sock := func(port, inode int) string {
		return fmt.Sprintf("   0: 00000000:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 %d 1\n", port, inode)
	}
	build := func(t *testing.T, host string, procs map[int]map[string]string) string {
		root := t.TempDir()
		put := func(p, s string) {
			p = filepath.Join(root, p)
			os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		put("net/tcp", head+host)
		for pid, files := range procs {
			for f, body := range files {
				switch f {
				case "sock", "exe":
					dst := filepath.Join(root, fmt.Sprint(pid), map[string]string{"sock": "fd/3", "exe": "exe"}[f])
					os.MkdirAll(filepath.Dir(dst), 0o755)
					if err := os.Symlink(body, dst); err != nil {
						t.Fatal(err)
					}
				default:
					put(fmt.Sprintf("%d/%s", pid, f), body)
				}
			}
		}
		return root
	}
	agent := map[string]string{"comm": "tarpit-pro\n", "exe": "/usr/local/bin/tarpit-pro", "sock": "socket:[11]"}
	proxy := map[string]string{"comm": "docker-proxy\n", "exe": "/usr/bin/docker-proxy", "sock": "socket:[12]",
		"cmdline": "/usr/bin/docker-proxy\x00-proto\x00tcp\x00-host-port\x00443\x00-container-ip\x00172.18.0.4\x00-container-port\x00443\x00"}
	container := func(name, ip string, port int) map[string]string {
		return map[string]string{"comm": name + "\n", "net/tcp6": head + sock(port, 77), "net/fib_trie": "  |-- " + ip + "\n"}
	}
	for name, c := range map[string]struct {
		host  string
		procs map[int]map[string]string
		want  string
	}{
		"nothing listens":          {sock(22, 9), nil, ""},
		"only our decoys":          {sock(80, 11), map[int]map[string]string{5: agent}, ""},
		"nginx on the host":        {sock(80, 11) + sock(443, 13), map[int]map[string]string{5: agent, 6: {"comm": "nginx\n", "exe": "/usr/sbin/nginx", "sock": "socket:[13]"}}, "nginx"},
		"traefik in docker":        {sock(443, 12), map[int]map[string]string{5: agent, 6: proxy, 7: container("nginx", "172.18.0.9", 443), 8: container("traefik", "172.18.0.4", 443)}, "Traefik"},
		"unknown in docker":        {sock(443, 12), map[int]map[string]string{5: agent, 6: proxy}, "a Docker container"},
		"docker without its proxy": {sock(80, 11), map[int]map[string]string{5: agent, 8: container("traefik", "172.18.0.4", 443)}, "Traefik"},
		"something else runs":      {sock(443, 13), map[int]map[string]string{5: agent, 6: {"comm": "myapp\n", "exe": "/srv/myapp", "sock": "socket:[13]"}}, "myapp"},
	} {
		if got := detectServer(build(t, c.host, c.procs), 5); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
