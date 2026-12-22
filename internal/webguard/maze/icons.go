package maze

import (
	"embed"
	"net/http"
	"strconv"
	"strings"
)

// The stock Apache icons the listings refer to. Without them a browser shows
// broken images, which a real Apache never does.
//
//go:embed icons/*.gif
var iconFS embed.FS

func icon(p string) ([]byte, bool) {
	name, ok := strings.CutPrefix(p, "/icons/")
	if !ok || name == "" {
		return nil, false
	}
	b, err := iconFS.ReadFile("icons/" + name)
	return b, err == nil
}

// serveIcon answers at full speed: Apache would, and there is nothing in an
// icon to wait for.
func (s *Server) serveIcon(w http.ResponseWriter, r *http.Request, img []byte) {
	h := w.Header()
	h.Set("Server", s.site.Server)
	h.Set("Content-Type", "image/gif")
	h.Set("Content-Length", strconv.Itoa(len(img)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		w.Write(img)
	}
}
