package vpprender

import (
	"context"
	"fmt"
	"strings"

	"github.com/gencore/ngfw/agent/internal/vppapi/gdpi"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// URL categories (ADR-0089): app rules name "web:<category>"; gdpi maps the database the agent
// built (agent/internal/urlcat) and gives each classified flow the categories of its host.

// URLDB is the URL category database gdpi has loaded. ID identifies the build (never 0); Path
// is only known on the desired side. ID 0 means none.
type URLDB struct {
	Path string
	ID   uint64
}

// usesWebCategories reports whether an app rule names a URL category.
func usesWebCategories(st *State) bool {
	for _, r := range st.AppRules {
		for _, n := range strings.Split(r.Apps, ",") {
			if strings.HasPrefix(n, "web:") {
				return true
			}
		}
	}
	return false
}

// compileURLDB loads the database while rules use URL categories, and unloads it otherwise.
func compileURLDB(st *State, db func() (string, uint64)) appconfig.Problems {
	st.URLDB = URLDB{}
	if !usesWebCategories(st) {
		return nil
	}
	if db != nil {
		st.URLDB.Path, st.URLDB.ID = db()
	}
	if st.URLDB.ID == 0 {
		st.URLDB = URLDB{}
		return appconfig.Problems{warning("/policy/app_objects", "dataplane.urlcat_pending",
			"rules name web categories, but their lists are not downloaded yet; until they are, those rules match nothing (Policy › Objects › Web categories)")}
	}
	return nil
}

func (g *GoVPP) dumpURLDB(ctx context.Context, st *State) error {
	r, err := gdpi.NewServiceClient(g.conn).GdpiURLDbGet(ctx, &gdpi.GdpiURLDbGet{})
	if isUnknownMsg(err) {
		st.NoURLDB = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("gdpi_url_db_get: %w", err)
	}
	st.URLDB = URLDB{}
	if r.Loaded {
		st.URLDB.ID = r.ID
	}
	return nil
}

func (g *GoVPP) execURLDB(ctx context.Context, op Op) error {
	if _, err := gdpi.NewServiceClient(g.conn).GdpiURLDbLoad(ctx, &gdpi.GdpiURLDbLoad{ID: op.URLDB.ID, Path: op.URLDB.Path}); err != nil {
		return fmt.Errorf("gdpi url db load %q: %w (VPP's log names the problem)", op.URLDB.Path, err)
	}
	return nil
}
