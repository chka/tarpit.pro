package maze

import (
	"bytes"
	"regexp"
	"testing"
)

func TestEveryListedIconIsServed(t *testing.T) {
	st := testSite(t)
	src := regexp.MustCompile(`<img src="([^"]+)"`)
	seen := map[string]bool{}
	for _, dir := range []string{"/", "/a/", "/backup/old/"} {
		for _, m := range src.FindAllSubmatch(st.renderListing(dir, 80, Creds{}), -1) {
			p := string(m[1])
			seen[p] = true
			if img, ok := icon(p); !ok || !bytes.HasPrefix(img, []byte("GIF8")) {
				t.Errorf("%s is not served as an image", p)
			}
		}
	}
	if len(seen) < 4 {
		t.Errorf("only %v listed", seen)
	}
	for _, p := range []string{"/icons/", "/icons/nope.gif", "/icons/../server.go"} {
		if _, ok := icon(p); ok {
			t.Errorf("%s served", p)
		}
	}
}
