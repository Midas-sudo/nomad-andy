package webui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

const index = `<!doctype html><div id="root"></div>`

func testFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":         {Data: []byte(index)},
		"assets/app-123.js":  {Data: []byte("console.log(1)")},
		"assets/app-123.css": {Data: []byte("body{}")},
	}
}

func get(t *testing.T, h http.Handler, rawPath string) (int, string, http.Header) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.URL.Path = rawPath // bypass client-side cleaning to hit the handler as-is
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	b, _ := io.ReadAll(rec.Result().Body)
	return rec.Code, string(b), rec.Result().Header
}

func TestServesAssetsAndIndex(t *testing.T) {
	h := handler(testFS())

	if code, body, hdr := get(t, h, "/assets/app-123.js"); code != 200 || body != "console.log(1)" || !strings.Contains(hdr.Get("Cache-Control"), "immutable") {
		t.Fatalf("asset: %d %q %q", code, body, hdr.Get("Cache-Control"))
	}
	for _, p := range []string{"/", "/rules", "/rules/abc/edit", "/audit"} {
		if code, body, hdr := get(t, h, p); code != 200 || body != index || hdr.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %q", p, code, body)
		}
	}
}

func TestNoDirectoryListing(t *testing.T) {
	h := handler(testFS())
	for _, p := range []string{"/assets", "/assets/"} {
		code, body, _ := get(t, h, p)
		if strings.Contains(body, "app-123") {
			t.Fatalf("%s leaked a directory listing: %d %q", p, code, body)
		}
		if code == 200 && body != index {
			t.Fatalf("%s: unexpected body %q", p, body)
		}
	}
}

func TestTraversalAttemptsNeverEscape(t *testing.T) {
	h := handler(testFS())
	for _, p := range []string{
		"/../../etc/passwd",
		"/assets/../../etc/passwd",
		"/assets/..%2f..%2fetc/passwd",
		"/..\\..\\etc\\passwd",
		"/assets/./app-123.js",
		"//etc/passwd",
		"/assets//app-123.js",
	} {
		code, body, _ := get(t, h, p)
		if code == 200 && body != index {
			t.Fatalf("%s: served %q instead of the SPA fallback", p, body)
		}
		if strings.Contains(body, "root:") {
			t.Fatalf("%s: leaked file content", p)
		}
	}
}
