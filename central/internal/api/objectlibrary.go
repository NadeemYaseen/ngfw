package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/gencore/ngfw/central/internal/compile"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/openapi"
)

// Shared object libraries (CEN-04, ADR-0161): address, service and application objects and
// schedules that many policy packages use. A package lists its libraries in order; compiling
// adds their objects to the package's own, which win on a name clash.

// LibraryBackend is the store's part for object libraries.
type LibraryBackend interface {
	ListLibraries(ctx context.Context) ([]store.ObjectLibrary, error)
	GetLibrary(ctx context.Context, id string) (store.ObjectLibrary, error)
	GetLibraries(ctx context.Context, ids []string) ([]store.ObjectLibrary, error)
	CreateLibrary(ctx context.Context, in store.LibraryInput, by string) (store.ObjectLibrary, error)
	UpdateLibrary(ctx context.Context, id string, in store.LibraryInput, by string) (store.ObjectLibrary, error)
	DeleteLibrary(ctx context.Context, id string) error
	PackagesUsingLibrary(ctx context.Context, id string) ([]store.PolicyPackage, error)
}

func (s *Server) libraryBackend() (LibraryBackend, error) {
	b, ok := s.b.(LibraryBackend)
	if !ok {
		return nil, errf(http.StatusServiceUnavailable, "libraries.unavailable", "object libraries need the PostgreSQL store")
	}
	return b, nil
}

func compileLibraries(ls []store.ObjectLibrary) []compile.Library {
	out := make([]compile.Library, len(ls))
	for i, l := range ls {
		out[i] = compile.Library{Name: l.Name, Document: l.Document}
	}
	return out
}

// validateWithLibraries merges the libraries into a package document and validates the result.
func validateWithLibraries(doc json.RawMessage, libs []store.ObjectLibrary) error {
	merged, err := compile.MergeLibraries(doc, compileLibraries(libs))
	if err != nil {
		return errf(http.StatusUnprocessableEntity, "policy.invalid", "%v", err)
	}
	return validatePackage(merged)
}

// validatePackageInput checks a package with the libraries it names.
func (s *Server) validatePackageInput(ctx context.Context, in store.PackageInput) error {
	if len(in.Libraries) == 0 {
		return validatePackage(in.Document)
	}
	if len(in.Libraries) > 16 {
		return errf(http.StatusUnprocessableEntity, "resource.invalid", "libraries: at most 16")
	}
	for i, id := range in.Libraries {
		if !reUUID.MatchString(id) || slices.Index(in.Libraries, id) != i {
			return errf(http.StatusUnprocessableEntity, "resource.invalid", "libraries: %q is not a library id, or is listed twice", id)
		}
	}
	b, err := s.libraryBackend()
	if err != nil {
		return err
	}
	libs, err := b.GetLibraries(ctx, in.Libraries)
	if errors.Is(err, store.ErrNotFound) {
		return errf(http.StatusUnprocessableEntity, "resource.invalid", "libraries: %v", err)
	}
	if err != nil {
		return err
	}
	return validateWithLibraries(in.Document, libs)
}

// checkLibraryChange validates every package that uses library id as if it held doc: an edit
// that leaves a rule without its object is refused, naming the package.
func (s *Server) checkLibraryChange(ctx context.Context, b LibraryBackend, id string, doc json.RawMessage, name string) error {
	pkgs, err := b.PackagesUsingLibrary(ctx, id)
	if err != nil {
		return err
	}
	for _, p := range pkgs {
		libs, err := b.GetLibraries(ctx, p.Libraries)
		if err != nil {
			return err
		}
		for i := range libs {
			if libs[i].ID == id {
				libs[i].Document, libs[i].Name = doc, name
			}
		}
		if err := validateWithLibraries(p.Document, libs); err != nil {
			var he *httpError
			if errors.As(err, &he) {
				return errf(http.StatusUnprocessableEntity, "libraries.breaks_package", "policy package %q would not validate: %s", p.Name, he.detail)
			}
			return err
		}
	}
	return nil
}

func validLibraryInput(in store.LibraryInput) error {
	if err := compile.ValidateLibrary(in.Document); err != nil {
		return errf(http.StatusUnprocessableEntity, "libraries.invalid", "%v", err)
	}
	return nil
}

func (s *Server) libraryRoutes() []Route {
	get := func(r *http.Request) (LibraryBackend, string, error) {
		b, err := s.libraryBackend()
		if err != nil {
			return nil, "", err
		}
		id, err := pathID(r)
		return b, id, err
	}
	return []Route{
		{Method: "GET", Path: "/api/v1/object-libraries", ID: "libraries.list", Tag: "config", Summary: "List shared object libraries", MinRole: RoleAuditor, Scoped: true,
			Response: []store.ObjectLibrary{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				b, err := s.libraryBackend()
				if err != nil {
					return nil, err
				}
				return b.ListLibraries(r.Context())
			}},
		{Method: "POST", Path: "/api/v1/object-libraries", ID: "libraries.create", Tag: "config", MinRole: RoleOperator, Audit: true,
			Summary:     "Create a shared object library",
			Description: "A library holds address_objects, service_objects, app_objects and schedules in the policy format. Groups in a library name members of the same library. Policy packages list the libraries they use.",
			Request:     store.LibraryInput{}, Response: store.ObjectLibrary{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				b, err := s.libraryBackend()
				if err != nil {
					return nil, err
				}
				var in store.LibraryInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if err := validLibraryInput(in); err != nil {
					return nil, err
				}
				return b.CreateLibrary(r.Context(), in, principal(r.Context()).Name)
			}},
		{Method: "GET", Path: "/api/v1/object-libraries/{id}", ID: "libraries.get", Tag: "config", Summary: "Get a shared object library", MinRole: RoleAuditor, Scoped: true,
			Params: []openapi.Param{idParam}, Response: store.ObjectLibrary{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				b, id, err := get(r)
				if err != nil {
					return nil, err
				}
				return b.GetLibrary(r.Context(), id)
			}},
		{Method: "PUT", Path: "/api/v1/object-libraries/{id}", ID: "libraries.update", Tag: "config", MinRole: RoleOperator, Audit: true,
			Summary:     "Replace a shared object library (deploy to apply)",
			Description: "Refused when a policy package that uses the library would no longer validate, for example when a rule still names an object the edit removes.",
			Params:      []openapi.Param{idParam}, Request: store.LibraryInput{}, Response: store.ObjectLibrary{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				b, id, err := get(r)
				if err != nil {
					return nil, err
				}
				var in store.LibraryInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if err := validLibraryInput(in); err != nil {
					return nil, err
				}
				if err := s.checkLibraryChange(r.Context(), b, id, in.Document, in.Name); err != nil {
					return nil, err
				}
				return b.UpdateLibrary(r.Context(), id, in, principal(r.Context()).Name)
			}},
		{Method: "DELETE", Path: "/api/v1/object-libraries/{id}", ID: "libraries.delete", Tag: "config", Summary: "Delete a library no policy package uses", MinRole: RoleOperator, Audit: true,
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				b, id, err := get(r)
				if err != nil {
					return nil, err
				}
				if err := b.DeleteLibrary(r.Context(), id); errors.Is(err, store.ErrConflict) {
					return nil, errf(http.StatusConflict, "libraries.in_use", "%v; remove it from those packages first", err)
				} else if err != nil {
					return nil, err
				}
				return nil, nil
			}},
	}
}
