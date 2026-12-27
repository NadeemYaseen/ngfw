package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
)

// Shared object libraries (ADR-0161): packages use them, compiling merges them, and an edit
// or delete that would break a package is refused.
func TestObjectLibraries(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	ts := httptest.NewServer(New(Options{Backend: st, Logger: slog.New(slog.DiscardHandler), Version: "test"}))
	defer ts.Close()
	_, op, _ := st.CreateToken(provCtx, "op", "operator", "test", 0)
	_, aud, _ := st.CreateToken(provCtx, "aud", "auditor", "test", 0)
	call := func(token, method, path, body string, out any) int {
		t.Helper()
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if out != nil {
			_ = json.Unmarshal(b, out)
		}
		return resp.StatusCode
	}
	corp := `{"address_objects":[{"name":"dns-servers","type":"prefix","values":["10.0.0.53/32"]}],"service_objects":[{"name":"dns","protocol":"udp","ports":"53"}]}`
	var lib store.ObjectLibrary
	if code := call(op, "POST", "/api/v1/object-libraries", `{"name":"corp","document":`+corp+`}`, &lib); code != 201 {
		t.Fatalf("create library: %d %v", code, lib)
	}
	var prob map[string]any
	if code := call(op, "POST", "/api/v1/object-libraries", `{"name":"bad","document":{"rules":[]}}`, &prob); code != 422 || prob["code"] != "libraries.invalid" {
		t.Fatalf("library with rules: %d %v", code, prob)
	}
	if code := call(aud, "POST", "/api/v1/object-libraries", `{"name":"x","document":{}}`, nil); code != 403 {
		t.Fatalf("auditor creates a library: %d", code)
	}
	// A rule naming library objects validates only with the library.
	pkg := `{"schema_version":1,"zones":[{"name":"lan","interfaces":["lan0"]},{"name":"wan","interfaces":["wan0"]}],
		"rules":[{"id":"7d3c2a3e-1b2c-4d5e-8f90-000000000001","name":"dns out","enabled":true,"from":["lan"],"to":["wan"],
		"dst":["dns-servers"],"services":["dns"],"action":"allow"}],"defaults":{"inter_zone_action":"deny"}}`
	if code := call(op, "POST", "/api/v1/policy-packages", `{"name":"branch","document":`+pkg+`}`, &prob); code != 422 {
		t.Fatalf("package without its library: %d %v", code, prob)
	}
	var p store.PolicyPackage
	if code := call(op, "POST", "/api/v1/policy-packages", `{"name":"branch","document":`+pkg+`,"libraries":["`+lib.ID+`"]}`, &p); code != 201 || len(p.Libraries) != 1 || p.Libraries[0] != lib.ID {
		t.Fatalf("package with library: %d %+v", code, p)
	}
	if code := call(op, "POST", "/api/v1/policy-packages", `{"name":"b2","document":`+pkg+`,"libraries":["7d3c2a3e-1b2c-4d5e-8f90-0000000000ff"]}`, &prob); code != 422 {
		t.Fatalf("unknown library: %d %v", code, prob)
	}
	// An edit started from an older revision is a conflict, not a lost update (ADR-0162).
	if code := call(op, "PUT", "/api/v1/policy-packages/"+p.ID, `{"name":"branch","document":`+pkg+`,"libraries":["`+lib.ID+`"],"base_revision":7}`, &prob); code != 409 {
		t.Fatalf("stale base revision: %d %v", code, prob)
	}
	if code := call(op, "PUT", "/api/v1/policy-packages/"+p.ID, `{"name":"branch","document":`+pkg+`,"libraries":["`+lib.ID+`"],"base_revision":1}`, &p); code != 200 || p.Revision != 2 {
		t.Fatalf("current base revision: %d %+v", code, p)
	}
	// Compiling a device merges the library.
	g, _ := st.CreateGroup(ctx, "g", "")
	dev := "6f1c2a3e-1b2c-4d5e-8f90-000000000301"
	_, _ = st.CreateDevice(ctx, store.DeviceInput{ID: dev, Name: "fw", GroupID: &g.ID})
	var tpl map[string]any
	if code := call(op, "POST", "/api/v1/templates", `{"name":"t","document":`+factoryTemplate(t)+`,"defaults":{"tz":"UTC"}}`, &tpl); code != 201 {
		t.Fatalf("template: %d", code)
	}
	if code := call(op, "PUT", "/api/v1/groups/"+g.ID+"/config", `{"template_id":"`+tpl["id"].(string)+`","package_id":"`+p.ID+`","variables":{}}`, nil); code != 200 {
		t.Fatalf("assign: %d", code)
	}
	var prev struct {
		Document struct {
			Policy struct {
				Address []struct {
					Name   string   `json:"name"`
					Values []string `json:"values"`
				} `json:"address_objects"`
			} `json:"policy"`
		} `json:"document"`
	}
	if code := call(op, "POST", "/api/v1/devices/"+dev+"/config/preview", "", &prev); code != 200 || len(prev.Document.Policy.Address) != 1 || prev.Document.Policy.Address[0].Values[0] != "10.0.0.53/32" {
		t.Fatalf("compiled with library: %d %+v", code, prev)
	}
	// Removing an object a package's rule names is refused, naming the package.
	if code := call(op, "PUT", "/api/v1/object-libraries/"+lib.ID, `{"name":"corp","document":{"service_objects":[{"name":"dns","protocol":"udp","ports":"53"}]}}`, &prob); code != 422 || prob["code"] != "libraries.breaks_package" || !strings.Contains(prob["detail"].(string), `"branch"`) {
		t.Fatalf("breaking edit: %d %v", code, prob)
	}
	// A compatible edit is taken and reaches the next compile.
	upd := strings.Replace(corp, "10.0.0.53/32", "10.0.0.54/32", 1)
	if code := call(op, "PUT", "/api/v1/object-libraries/"+lib.ID, `{"name":"corp","document":`+upd+`}`, &lib); code != 200 || lib.Revision != 2 {
		t.Fatalf("edit: %d %+v", code, lib)
	}
	if call(op, "POST", "/api/v1/devices/"+dev+"/config/preview", "", &prev); prev.Document.Policy.Address[0].Values[0] != "10.0.0.54/32" {
		t.Fatalf("compiled after edit: %+v", prev)
	}
	// In use: not deleted.
	if code := call(op, "DELETE", "/api/v1/object-libraries/"+lib.ID, "", &prob); code != 409 || prob["code"] != "libraries.in_use" {
		t.Fatalf("delete in use: %d %v", code, prob)
	}
	// The package defines its own dns-servers and drops the library; then the library goes.
	own := strings.Replace(pkg, `"rules":`, `"address_objects":[{"name":"dns-servers","type":"prefix","values":["192.0.2.53/32"]}],"service_objects":[{"name":"dns","protocol":"udp","ports":"53"}],"rules":`, 1)
	if code := call(op, "PUT", "/api/v1/policy-packages/"+p.ID, `{"name":"branch","document":`+own+`}`, &p); code != 200 || len(p.Libraries) != 0 {
		t.Fatalf("package without libraries: %d %+v", code, p)
	}
	if code := call(op, "DELETE", "/api/v1/object-libraries/"+lib.ID, "", nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	var list []store.ObjectLibrary
	if code := call(aud, "GET", "/api/v1/object-libraries", "", &list); code != 200 || len(list) != 0 {
		t.Fatalf("list: %d %v", code, list)
	}
}
