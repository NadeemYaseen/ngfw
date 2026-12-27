package compile

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidateLibrary(t *testing.T) {
	ok := `{"address_objects":[{"name":"dns","type":"prefix","values":["10.0.0.53/32"]},{"name":"infra","type":"group","members":["dns"]}],
		"service_objects":[{"name":"dns-udp","protocol":"udp","ports":"53"}]}`
	if err := ValidateLibrary(json.RawMessage(ok)); err != nil {
		t.Fatalf("valid library: %v", err)
	}
	for name, doc := range map[string]string{
		"unknown key":         `{"rules":[]}`,
		"bad prefix":          `{"address_objects":[{"name":"x","type":"prefix","values":["10.0.0.300/32"]}]}`,
		"member elsewhere":    `{"address_objects":[{"name":"g","type":"group","members":["nowhere"]}]}`,
		"duplicate in itself": `{"address_objects":[{"name":"a","type":"prefix","values":["10.0.0.1/32"]},{"name":"a","type":"prefix","values":["10.0.0.2/32"]}]}`,
	} {
		if err := ValidateLibrary(json.RawMessage(doc)); err == nil || !IsCompileError(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMergeLibraries(t *testing.T) {
	pkg := `{"schema_version":1,"zones":[{"name":"lan"}],"address_objects":[{"name":"dns","type":"prefix","values":["192.0.2.53/32"]}],"rules":[]}`
	a := Library{Name: "corp", Document: json.RawMessage(`{"address_objects":[{"name":"dns","type":"prefix","values":["10.0.0.53/32"]},{"name":"ntp","type":"prefix","values":["10.0.0.123/32"]}],"schedules":[{"name":"office","days":["mon"],"start":"08:00","end":"18:00"}]}`)}
	b := Library{Name: "apps", Document: json.RawMessage(`{"service_objects":[{"name":"web","protocol":"tcp","ports":"443"}]}`)}
	out, err := MergeLibraries(json.RawMessage(pkg), []Library{a, b})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Address []struct {
			Name   string
			Values []string
		} `json:"address_objects"`
		Service []struct{ Name string } `json:"service_objects"`
		Sched   []struct{ Name string } `json:"schedules"`
	}
	_ = json.Unmarshal(out, &doc)
	// The package's dns wins; the library's ntp is added.
	if len(doc.Address) != 2 || doc.Address[0].Values[0] != "192.0.2.53/32" || doc.Address[1].Name != "ntp" {
		t.Fatalf("addresses: %+v", doc.Address)
	}
	if len(doc.Service) != 1 || len(doc.Sched) != 1 {
		t.Fatalf("merged: %s", out)
	}
	// Two libraries defining one name.
	c := Library{Name: "other", Document: json.RawMessage(`{"address_objects":[{"name":"ntp","type":"prefix","values":["10.9.9.9/32"]}]}`)}
	if _, err := MergeLibraries(json.RawMessage(pkg), []Library{a, c}); err == nil || !strings.Contains(err.Error(), `"corp" and "other"`) {
		t.Fatalf("conflict: %v", err)
	}
	// No libraries: the package as it is.
	if out, _ := MergeLibraries(json.RawMessage(pkg), nil); string(out) != pkg {
		t.Fatalf("unchanged: %s", out)
	}
}
