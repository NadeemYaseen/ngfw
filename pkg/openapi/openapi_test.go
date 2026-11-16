package openapi

import (
	"strings"
	"testing"
)

type problem struct {
	Code string `json:"code"`
}

type item struct {
	Name string `json:"name" jsonschema:"required"`
}

func testDoc() Document {
	return Document{Title: "t", Version: "1", ErrorType: problem{}, ErrorResponses: map[string]string{
		"BadRequest": "b", "InternalServerError": "i", "Unauthorized": "u", "Forbidden": "f", "NotFound": "n",
		"Conflict": "c", "UnprocessableEntity": "e", "RequestEntityTooLarge": "l",
	}}
}

func TestGenerate(t *testing.T) {
	out, err := Generate(testDoc(), []Operation{
		{Method: "GET", Path: "/items", ID: "items.list", Tag: "items", Response: []item{}, Permission: "items:read"},
		{Method: "POST", Path: "/items/{id}", ID: "items.create", Tag: "items", Request: item{}, Response: item{}, Status: 201,
			Params: []Param{{Name: "id", In: "path", Schema: map[string]any{"type": "string"}}}},
		{Method: "GET", Path: "/public", ID: "meta", Tag: "meta", Public: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{`"x-gencore-permission": "items:read"`, `"201"`, `"413"`, `"security": []`, `"#/components/schemas/item"`} {
		if !strings.Contains(s, want) {
			t.Errorf("document lacks %s", want)
		}
	}
	if err := CheckRefs(out); err != nil {
		t.Fatal(err)
	}
}

func TestGenerateRejectsMistakes(t *testing.T) {
	if _, err := Generate(testDoc(), []Operation{{Method: "GET", Path: "/x/{id}", ID: "x"}}); err == nil {
		t.Fatal("undeclared path parameter accepted")
	}
	if _, err := Generate(testDoc(), []Operation{{Method: "GET", Path: "/x", ID: "a"}, {Method: "GET", Path: "/x", ID: "b"}}); err == nil {
		t.Fatal("duplicate route accepted")
	}
	if _, err := Generate(testDoc(), []Operation{{Method: "GET", Path: "/x", ID: "a", Errors: []string{"ServiceUnavailable"}}}); err == nil {
		t.Fatal("undefined error response accepted")
	}
	if err := CheckRefs([]byte(`{"components":{},"x":{"$ref":"#/components/responses/Nope"}}`)); err == nil {
		t.Fatal("dangling ref not detected")
	}
}
