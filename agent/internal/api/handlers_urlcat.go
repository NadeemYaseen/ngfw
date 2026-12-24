package api

import (
	"net/http"
	"time"

	"github.com/gencore/ngfw/pkg/urlcat"
)

// URLCategory is the state of one URL category list in use (ADR-0089).
type URLCategory struct {
	Name    string    `json:"name"`
	Domains int       `json:"domains" jsonschema:"description=Domains in the list in use"`
	Updated time.Time `json:"updated,omitzero" jsonschema:"description=When the list last changed"`
	Checked time.Time `json:"checked,omitzero" jsonschema:"description=Last successful fetch or check"`
	Error   string    `json:"error,omitempty" jsonschema:"description=The last failure; the last good list stays in use"`
	// DNS is how the resolver blocks the category (ADR-0094).
	DNS string `json:"dns,omitempty" jsonschema:"enum=enforced,enum=pending,enum=too_large,description=enforced: the resolver answers its sites not found; pending: no list yet; too_large: left to the data plane (resolver memory); absent: no rule the resolver can enforce"`
}

// URLCategoryDB is the database the data plane uses.
type URLCategoryDB struct {
	Domains    int       `json:"domains"`
	Categories []string  `json:"categories"`
	Built      time.Time `json:"built,omitzero"`
	Bytes      int64     `json:"bytes"`
	Error      string    `json:"error,omitempty"`
}

// URLCategoriesInfo lists the categories offered, those in use, and the database.
type URLCategoriesInfo struct {
	Catalog     []urlcat.CatalogEntry `json:"catalog"`
	Attribution string                `json:"attribution"`
	InUse       []URLCategory         `json:"in_use"`
	Database    URLCategoryDB         `json:"database"`
	Note        string                `json:"note,omitempty"`
}

// URLCategorySource reports the categories in use and the database (agent/internal/urlcat).
type URLCategorySource func() ([]URLCategory, URLCategoryDB)

func (s *Server) handleURLCategories(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	out := URLCategoriesInfo{Catalog: urlcat.Catalog, Attribution: urlcat.Attribution, InUse: []URLCategory{}, Database: URLCategoryDB{Categories: []string{}}}
	if s.opts.URLCategories == nil {
		out.Note = "The data plane is off: URL categories are not used."
		return out, nil
	}
	out.InUse, out.Database = s.opts.URLCategories()
	return out, nil
}
