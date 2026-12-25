package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/license"
	"github.com/gencore/ngfw/pkg/openapi"
)

// Licensing in Central (DOC-04, ADR-0132 §9): Central holds the licence files Gencore issued,
// verifies them offline, assigns them to devices (which verify them again) and enforces its own
// capacity: the appliances its fleet licences cover.

var (
	reLicenseID  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	licenseParam = openapi.Param{Name: "id", In: "path", Description: "Licence number", Schema: map[string]any{"type": "string", "pattern": reLicenseID.String()}}
)

// LicenseUpload carries a licence file.
type LicenseUpload struct {
	License string `json:"license" jsonschema:"required,minLength=2,maxLength=65536,description=The .lic file as Gencore issued it"`
}

// LicenseView is a stored licence with its state now.
type LicenseView struct {
	store.StoredLicense
	Status license.Status `json:"status"`
}

// LicenseAssign assigns a licence to a device.
type LicenseAssign struct {
	LicenseID string `json:"license_id" jsonschema:"required"`
}

// LicensingStatus is Central's own licence position.
type LicensingStatus struct {
	// State is the best state among the fleet licences that entitle Central management;
	// unlicensed when there are none (then nothing is enforced).
	State    license.State `json:"state"`
	Enforced bool          `json:"enforced"`
	// Capacity is how many appliances Central may manage (absent = not limited).
	Capacity *int `json:"capacity,omitempty"`
	// Managed counts the enrolled devices that are not disabled.
	Managed  int      `json:"managed"`
	Fleet    []string `json:"fleet" jsonschema:"description=Fleet licences counted in the capacity"`
	Warnings []string `json:"warnings"`
	// DeviceLicenses counts device licence states (the licence assigned to each device).
	DeviceLicenses map[string]int `json:"device_licenses"`
	// Unlicensed counts managed devices without an assigned licence.
	Unlicensed int `json:"unlicensed"`
}

func (s *Server) licenseView(l store.StoredLicense, now time.Time) LicenseView {
	return LicenseView{StoredLicense: l, Status: license.Evaluate(l.License(), now)}
}

var stateRank = map[license.State]int{license.StateValid: 5, license.StateExpiring: 4, license.StateGrace: 3, license.StateNotYetValid: 2, license.StateExpired: 1}

// licensing computes Central's licence position.
func (s *Server) licensing(ctx context.Context) (LicensingStatus, error) {
	now := time.Now()
	all, err := s.b.ListLicenses(ctx)
	if err != nil {
		return LicensingStatus{}, err
	}
	managed, err := s.b.ManagedDevices(ctx)
	if err != nil {
		return LicensingStatus{}, err
	}
	assigned, err := s.b.LicenseAssignments(ctx)
	if err != nil {
		return LicensingStatus{}, err
	}
	st := LicensingStatus{State: license.StateUnlicensed, Managed: managed, Fleet: []string{}, Warnings: []string{}, DeviceLicenses: map[string]int{}}
	byID := map[string]store.StoredLicense{}
	capacity := 0
	for _, l := range all {
		byID[l.ID] = l
		if l.Kind != license.KindFleet || !l.License().Has(license.FeatureCentral) {
			continue
		}
		st.Enforced = true
		ls := l.License().StateAt(now)
		if stateRank[ls] > stateRank[st.State] {
			st.State = ls
		}
		if ls != license.StateExpired && ls != license.StateNotYetValid {
			capacity += l.Appliances
			st.Fleet = append(st.Fleet, l.ID)
		}
		if ls != license.StateValid {
			st.Warnings = append(st.Warnings, license.Evaluate(l.License(), now).Warnings...)
		}
	}
	if !st.Enforced {
		st.Warnings = append(st.Warnings, "No fleet licence with Central management is installed. Central manages any number of appliances until one is; upload the fleet licence Gencore issued.")
	} else {
		st.Capacity = &capacity
		if managed > capacity {
			st.Warnings = append(st.Warnings, fmt.Sprintf("Central manages %d appliances but its licences cover %d. Appliances keep being managed; new ones cannot enrol.", managed, capacity))
		}
	}
	for _, a := range assigned {
		if l, ok := byID[a.LicenseID]; ok {
			st.DeviceLicenses[string(l.License().StateAt(now))]++
		}
	}
	if st.Unlicensed = managed - len(assigned); st.Unlicensed < 0 {
		st.Unlicensed = 0
	}
	return st, nil
}

// checkCapacity refuses to bring one more appliance under management when Central's fleet
// licences are used up or have run out (ADR-0132 §4): appliances already managed are never
// affected.
func (s *Server) checkCapacity(ctx context.Context, deviceID string) error {
	if managed, err := s.b.DeviceManaged(ctx, deviceID); err != nil || managed {
		return err
	}
	st, err := s.licensing(ctx)
	if err != nil {
		return err
	}
	if st.Capacity != nil && st.Managed >= *st.Capacity {
		return errf(http.StatusForbidden, "license.capacity", "Central's licences cover %d appliance(s) and %d are managed; install a larger or renewed fleet licence", *st.Capacity, st.Managed)
	}
	return nil
}

func licenseID(r *http.Request) (string, error) {
	id := r.PathValue("id")
	if !reLicenseID.MatchString(id) {
		return "", errf(http.StatusBadRequest, "request.bad_id", "not a licence number")
	}
	return id, nil
}

func (s *Server) licenseRoutes() []Route {
	return []Route{
		{Method: "GET", Path: "/api/v1/licensing", ID: "licensing.status", Tag: "licensing", Summary: "Central's licence position: state, appliance capacity, managed appliances and warnings", MinRole: RoleAuditor, Response: LicensingStatus{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.licensing(r.Context()) }},
		{Method: "GET", Path: "/api/v1/licenses", ID: "licenses.list", Tag: "licensing", Summary: "Licence files held by Central, with their state", MinRole: RoleAuditor, Response: []LicenseView{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				all, err := s.b.ListLicenses(r.Context())
				if err != nil {
					return nil, err
				}
				now := time.Now()
				out := make([]LicenseView, 0, len(all))
				for _, l := range all {
					out = append(out, s.licenseView(l, now))
				}
				return out, nil
			}},
		{Method: "POST", Path: "/api/v1/licenses", ID: "licenses.add", Tag: "licensing", Summary: "Upload a licence file (verified against Gencore's keys)", MinRole: RoleAdmin, Audit: true,
			Request: LicenseUpload{}, Response: LicenseView{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in LicenseUpload
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				l, err := s.licenseKeys.Verify([]byte(in.License))
				if err != nil {
					code := "license.invalid"
					switch {
					case errors.Is(err, license.ErrSignature), errors.Is(err, license.ErrUnknownKey):
						code = "license.signature"
					case errors.Is(err, license.ErrFormat):
						code = "license.format"
					}
					return nil, errf(http.StatusUnprocessableEntity, code, "%v", err)
				}
				stored, err := s.b.AddLicense(r.Context(), l, principal(r.Context()).Name)
				if err != nil {
					return nil, err
				}
				return s.licenseView(stored, time.Now()), nil
			}},
		{Method: "DELETE", Path: "/api/v1/licenses/{id}", ID: "licenses.delete", Tag: "licensing", Summary: "Delete a licence no device is assigned", MinRole: RoleAdmin, Audit: true, Status: http.StatusNoContent,
			Params: []openapi.Param{licenseParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := licenseID(r)
				if err != nil {
					return nil, err
				}
				return nil, s.b.DeleteLicense(r.Context(), id)
			}},
		{Method: "GET", Path: "/api/v1/license-assignments", ID: "licenses.assignments", Tag: "licensing", Summary: "Which licence each device is assigned", MinRole: RoleAuditor, Response: []store.LicenseAssignment{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.b.LicenseAssignments(r.Context()) }},
		{Method: "PUT", Path: "/api/v1/devices/{id}/license", ID: "devices.license_assign", Tag: "licensing", Summary: "Assign a licence to a device (delivered with its next heartbeat)", MinRole: RoleAdmin, Scoped: true, Audit: true,
			Params: []openapi.Param{idParam}, Request: LicenseAssign{}, Response: store.LicenseAssignment{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				d, err := s.deviceFor(r, RoleAdmin)
				if err != nil {
					return nil, err
				}
				var in LicenseAssign
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if !reLicenseID.MatchString(in.LicenseID) {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "license_id is not a licence number")
				}
				return s.b.AssignLicense(r.Context(), d.ID, in.LicenseID, principal(r.Context()).Name, time.Now())
			}},
		{Method: "DELETE", Path: "/api/v1/devices/{id}/license", ID: "devices.license_unassign", Tag: "licensing", Summary: "Remove a device's licence assignment", MinRole: RoleAdmin, Scoped: true, Audit: true, Status: http.StatusNoContent,
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				d, err := s.deviceFor(r, RoleAdmin)
				if err != nil {
					return nil, err
				}
				return nil, s.b.UnassignLicense(r.Context(), d.ID)
			}},
	}
}

// deviceLicenseRoutes serve a device the licence assigned to it (mTLS).
func (s *Server) deviceLicenseRoutes() []Route {
	return []Route{
		{Method: "GET", Path: enroll.PathLicense, ID: "device.license", Tag: "device-channel", Summary: "The licence file assigned to the caller (empty when none)", MinRole: RoleDevice, Response: enroll.LicenseBundle{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				raw, sha, err := s.b.DeviceLicenseFile(r.Context(), principal(r.Context()).TokenID)
				if errors.Is(err, store.ErrNotFound) {
					return enroll.LicenseBundle{}, nil
				}
				if err != nil {
					return nil, err
				}
				return enroll.LicenseBundle{Hash: sha, License: raw}, nil
			}},
	}
}

// licenseHash is the heartbeat reply's LicenseHash ("" = none assigned).
func (s *Server) licenseHash(ctx context.Context, deviceID string) (string, error) {
	_, sha, err := s.b.DeviceLicenseFile(ctx, deviceID)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	return sha, err
}
