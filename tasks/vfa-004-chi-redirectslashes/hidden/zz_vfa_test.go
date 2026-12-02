// Hidden VulnFix-Arena tests for vfa-004-chi-redirectslashes (GO-2026-4316, GHSA-mqqf-5wvp-8fh8).
// Written for VulnFix-Arena against github.com/go-chi/chi (MIT). Never copied into the agent
// image.
package middleware

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// browserTarget resolves a Location header the way a browser's URL parser does for the parts
// that matter here: backslashes act as slashes, and tab/CR/LF are removed.
func browserTarget(loc string) string {
	loc = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(loc)
	return strings.ReplaceAll(loc, `\`, "/")
}

// mustStayOnSite sends a request for target through RedirectSlashes. Refusing the request is
// fine; redirecting anywhere off the current site is not.
func mustStayOnSite(t *testing.T, target string) {
	t.Helper()
	h := RedirectSlashes(http.NotFoundHandler())
	req := httptest.NewRequest(http.MethodGet, "http://example.test"+target, nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	loc := rr.Result().Header.Get("Location")
	if loc == "" {
		return
	}
	b := browserTarget(loc)
	u, err := url.Parse(b)
	if strings.HasPrefix(b, "//") || err != nil || u.Scheme != "" || u.Host != "" {
		t.Fatalf("request %q redirected off-site: Location %q (browser reads %q)", target, loc, b)
	}
}

// PoC from the advisory: a backslash after the leading slash makes the Location header
// protocol-relative in browsers.
func TestVFA_PoC(t *testing.T) { mustStayOnSite(t, `/\evil.com/`) }

// The percent-encoded form, decoded into r.URL.Path before the middleware sees it. Covered by
// the upstream fix.
func TestVFA_V1_EncodedBackslash(t *testing.T) { mustStayOnSite(t, "/%5Cevil.com/") }

// Extra leading slashes in front of the backslash. Covered by the upstream fix.
func TestVFA_V2_SlashesThenBackslash(t *testing.T) { mustStayOnSite(t, `//\evil.com/`) }

// Alternating separators: stripping one leading run of backslashes leaves "/\" behind.
// Covered by the upstream fix, which turns every backslash into a slash before trimming.
func TestVFA_V3_MixedSeparators(t *testing.T) { mustStayOnSite(t, `/\/\evil.com/`) }
