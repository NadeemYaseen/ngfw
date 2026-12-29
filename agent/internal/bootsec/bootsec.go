// Package bootsec reports the appliance's boot security (OS-10, ADR-0131): whether UEFI Secure
// Boot is on, whether the kernel is locked down, whether a TPM 2.0 is present, whether the image
// signing certificate is enrolled as a machine owner key, and how the data partition was opened
// (LUKS2 sealed to the TPM, the recovery key, or not encrypted). It also hands the administrator
// the data partition's new recovery key once, and replaces the ESP's boot loaders of an appliance
// installed before Secure Boot was supported.
//
// The state of the data partition comes from the initrd (gencore-data writes
// /run/gencore-os/data.env); everything else is read from sysfs and EFI variables. On the software
// edition (no GencoreOS image) the data partition is reported as not managed.
package bootsec

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/gencore/ngfw/agent/internal/cpuiso"
)

// EFI variable GUIDs (UEFI 2.10 §3.3; shim's for the MOK list).
const (
	efiGlobal = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
	shimGUID  = "605dab50-e046-4300-abb6-3dd810dd8b23"
)

// Paths of the image (ADR-0131). Root prefixes all of them in tests.
const (
	DataEnv         = "/run/gencore-os/data.env"
	RecoveryKeyFile = "/var/lib/gencore-os/recovery-key"
	CertFile        = "/usr/lib/gencore-os/secureboot/gencore-db.der"
	ESPUpdate       = "/usr/lib/gencore-os/esp-update"
	ESPLoader       = "/efi/EFI/BOOT/BOOTX64.EFI"
)

// ErrNoRecoveryKey: no recovery key is waiting to be recorded (none was made, or it was
// confirmed already).
var ErrNoRecoveryKey = errors.New("no recovery key is waiting to be recorded")

// ErrNotImage: the request needs the GencoreOS image.
var ErrNotImage = errors.New("not a GencoreOS appliance image")

// Status is GET /api/v1/system/boot-security.
type Status struct {
	// UEFI: the system started from UEFI firmware (otherwise legacy BIOS: no Secure Boot).
	UEFI bool `json:"uefi"`
	// SecureBoot: on, off, setup (the firmware has no platform key: anything boots) or unknown.
	SecureBoot string `json:"secure_boot" jsonschema:"enum=on,enum=off,enum=setup,enum=unknown"`
	// Lockdown: the kernel's lockdown mode (none, integrity, confidentiality); Debian's kernel
	// turns on integrity under Secure Boot.
	Lockdown string `json:"lockdown,omitempty"`
	// MOKEnrolled: the image signing certificate is in shim's machine owner key list, so shim
	// accepts GRUB and the kernel images under Secure Boot. Null when it cannot be told (no
	// certificate in the image, or no MOK list visible).
	MOKEnrolled *bool `json:"mok_enrolled,omitempty"`
	// ShimOnESP: the ESP starts Debian's shim (an ESP made before ADR-0131 starts GRUB directly
	// and cannot boot with Secure Boot on until its loaders are replaced: POST .../esp).
	ShimOnESP *bool    `json:"shim_on_esp,omitempty"`
	TPM       TPM      `json:"tpm"`
	Data      DataPart `json:"data"`
	// CPUIsolation is how the data plane's worker CPUs are isolated on this boot (ADR-0174);
	// absent when gencore-cpu-isolation has not run (software edition).
	CPUIsolation *CPUIsolation `json:"cpu_isolation,omitempty"`
	// Notes say what the administrator should do, if anything.
	Notes []string `json:"notes,omitempty"`
}

// CPUIsolation is gencore-cpu-isolation's report.
type CPUIsolation struct {
	// Mode: kernel (isolcpus on the command line), runtime (Secure Boot: cpusets, interrupts and
	// work queues at run time) or none (the layout does not isolate).
	Mode         string `json:"mode" jsonschema:"enum=kernel,enum=runtime,enum=none"`
	Isolated     string `json:"isolated,omitempty"`
	Housekeeping string `json:"housekeeping,omitempty"`
	// NotApplied lists the boot-only arguments run time cannot apply (nohz_full, rcu_nocbs).
	NotApplied []string `json:"not_applied,omitempty"`
}

// CPUIsolationFile is gencore-cpu-isolation's status (cpuiso.Result.Status).
const CPUIsolationFile = "/run/gencore-os/cpu-isolation"

func (r Reader) cpuIsolation() *CPUIsolation {
	mode, kv := cpuiso.ReadMode(r.path(CPUIsolationFile))
	if mode == "" {
		return nil
	}
	c := &CPUIsolation{Mode: string(mode), Isolated: kv["ISOLATED"], Housekeeping: kv["HOUSEKEEPING"]}
	if v := kv["NOT_APPLIED"]; v != "" {
		c.NotApplied = strings.Split(v, ",")
	}
	return c
}

// TPM is the TPM the kernel found.
type TPM struct {
	Present bool `json:"present"`
	// Version is the TPM family: 2 (needed for sealing) or 1.
	Version int `json:"version,omitempty"`
}

// DataPart is the data partition (/var), as the initrd opened it.
type DataPart struct {
	// Managed: the GencoreOS image's initrd reported on it. False on the software edition.
	Managed bool `json:"managed"`
	// State: encrypted (LUKS2) or plain.
	State string `json:"state,omitempty" jsonschema:"enum=encrypted,enum=plain"`
	// Unlock: tpm2 (sealed to the TPM, opened without anyone), recovery-key (the TPM refused;
	// someone entered the recovery key at the console) or none (not encrypted).
	Unlock string `json:"unlock,omitempty" jsonschema:"enum=tpm2,enum=recovery-key,enum=none"`
	// Policy: DATA_ENCRYPTION from the installer's answers when the partition was made (auto:
	// encrypted when a TPM 2.0 is present; off).
	Policy string `json:"policy,omitempty"`
	// CreatedThisBoot: the partition was made on this boot (first boot or after a reset).
	CreatedThisBoot bool `json:"created_this_boot,omitempty"`
	// Resealed: after a recovery-key unlock, whether the key was sealed to the TPM again
	// (yes, no, failed).
	Resealed string `json:"resealed,omitempty"`
	// RecoveryKey: whether the volume has a recovery key (new: made on this boot).
	RecoveryKey string `json:"recovery_key,omitempty"`
	// RecoveryKeyPending: a recovery key waits on the appliance for an administrator to record
	// it (GET .../recovery-key, then DELETE).
	RecoveryKeyPending bool   `json:"recovery_key_pending"`
	Detail             string `json:"detail,omitempty"`
}

// Reader reads the state. Root prefixes every path (tests); empty is "/".
type Reader struct {
	Root string
	// Run executes a command (the ESP update); exec.CommandContext by default.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func (r Reader) path(p string) string { return filepath.Join(r.root(), p) }

func (r Reader) root() string {
	if r.Root == "" {
		return "/"
	}
	return r.Root
}

// efiVar returns an EFI variable's data without its 4-byte attributes, or nil.
func (r Reader) efiVar(name, guid string) []byte {
	b, err := os.ReadFile(r.path("/sys/firmware/efi/efivars/" + name + "-" + guid))
	if err != nil || len(b) < 4 {
		return nil
	}
	return b[4:]
}

// Status reads everything; it never fails, unknown parts are reported as such.
func (r Reader) Status() Status {
	var st Status
	_, err := os.Stat(r.path("/sys/firmware/efi"))
	st.UEFI = err == nil
	st.SecureBoot = "unknown"
	if st.UEFI {
		sb, setup := r.efiVar("SecureBoot", efiGlobal), r.efiVar("SetupMode", efiGlobal)
		switch {
		case len(setup) == 1 && setup[0] == 1:
			st.SecureBoot = "setup"
		case len(sb) == 1 && sb[0] == 1:
			st.SecureBoot = "on"
		case len(sb) == 1:
			st.SecureBoot = "off"
		}
	} else {
		st.SecureBoot = "off"
	}
	st.Lockdown = parseLockdown(r.readString("/sys/kernel/security/lockdown"))
	st.TPM = r.tpm()
	st.MOKEnrolled = r.mokEnrolled()
	st.Data = r.data()
	st.CPUIsolation = r.cpuIsolation()
	if st.Data.Managed && st.UEFI {
		if b, err := os.ReadFile(r.path(ESPLoader)); err == nil {
			shim := isShim(b)
			st.ShimOnESP = &shim
		}
	}
	st.Notes = notes(st)
	return st
}

func (r Reader) readString(p string) string {
	b, err := os.ReadFile(r.path(p))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// parseLockdown picks the active mode of "none [integrity] confidentiality".
func parseLockdown(s string) string {
	for _, f := range strings.Fields(s) {
		if strings.HasPrefix(f, "[") && strings.HasSuffix(f, "]") {
			return strings.Trim(f, "[]")
		}
	}
	return ""
}

func (r Reader) tpm() TPM {
	v := r.readString("/sys/class/tpm/tpm0/tpm_version_major")
	if v == "" {
		// Kernels before 5.6 have no tpm_version_major; a resource manager node means TPM 2.0.
		if _, err := os.Stat(r.path("/dev/tpmrm0")); err == nil {
			return TPM{Present: true, Version: 2}
		}
		if _, err := os.Stat(r.path("/sys/class/tpm/tpm0")); err == nil {
			return TPM{Present: true}
		}
		return TPM{}
	}
	t := TPM{Present: true}
	_, _ = fmt.Sscanf(v, "%d", &t.Version)
	return t
}

// mokEnrolled looks for the image's certificate in MokListRT, the runtime copy shim makes of the
// MOK list (a list of EFI_SIGNATURE_LISTs; the certificate's DER bytes appear in it as they are).
func (r Reader) mokEnrolled() *bool {
	cert, err := os.ReadFile(r.path(CertFile))
	if err != nil || len(cert) == 0 {
		return nil
	}
	list := r.efiVar("MokListRT", shimGUID)
	if list == nil {
		// shim 15.3 and later can also put it in a config table exported by sysfs.
		b, err := os.ReadFile(r.path("/sys/firmware/efi/mok-variables/MokListRT"))
		if err != nil {
			if _, serr := os.Stat(r.path("/sys/firmware/efi")); serr != nil {
				return nil
			}
			f := false
			return &f
		}
		list = b
	}
	in := bytes.Contains(list, cert)
	return &in
}

// isShim tells shim from GRUB by the SBAT metadata every shim carries ("shim,N,UEFI shim").
func isShim(pe []byte) bool {
	return bytes.Contains(pe, []byte("\nshim,")) && bytes.Contains(pe, []byte("UEFI shim"))
}

// data parses the initrd's report and looks for a recovery key waiting.
func (r Reader) data() DataPart {
	var d DataPart
	f, err := os.Open(r.path(DataEnv))
	if err != nil {
		return d
	}
	defer f.Close()
	d.Managed = true
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "STATE":
			d.State = v
		case "UNLOCK":
			d.Unlock = v
		case "POLICY":
			d.Policy = v
		case "CREATED":
			d.CreatedThisBoot = v == "yes"
		case "RESEALED":
			d.Resealed = v
		case "RECOVERY_KEY":
			d.RecoveryKey = v
		case "DETAIL":
			d.Detail = v
		}
	}
	if d.Unlock != "recovery-key" {
		d.Resealed = ""
	}
	if fi, err := os.Stat(r.path(RecoveryKeyFile)); err == nil && fi.Size() > 0 {
		d.RecoveryKeyPending = true
	} else if _, err := os.Stat(r.path("/run/gencore-os/recovery-key.new")); err == nil {
		d.RecoveryKeyPending = true
	}
	return d
}

func notes(st Status) []string {
	var n []string
	d := st.Data
	if d.RecoveryKeyPending {
		n = append(n, "Record the data partition's recovery key (GET /api/v1/system/boot-security/recovery-key, then DELETE to confirm) and keep it away from the appliance: it is the only way in when the TPM refuses the key.")
	}
	if d.Unlock == "recovery-key" {
		switch d.Resealed {
		case "yes":
			n = append(n, "This boot the TPM did not release the data partition's key and the recovery key was entered; the key is sealed to the TPM again, so the next start is unattended.")
		default:
			n = append(n, "The data partition was opened with the recovery key and is not sealed to the TPM: every start needs the recovery key at the console.")
		}
	}
	if d.Managed && d.State == "plain" && st.TPM.Present && st.TPM.Version == 2 {
		n = append(n, "The data partition is not encrypted. Encryption is chosen when the partition is made: back up the configuration and reinstall to encrypt it.")
	}
	if st.SecureBoot == "on" && st.ShimOnESP != nil && !*st.ShimOnESP {
		n = append(n, "Secure Boot is on but the ESP does not start shim.")
	}
	if st.SecureBoot != "on" && st.ShimOnESP != nil && !*st.ShimOnESP {
		n = append(n, "The ESP's boot loaders predate Secure Boot support: replace them (POST /api/v1/system/boot-security/esp) before turning Secure Boot on.")
	}
	if c := st.CPUIsolation; c != nil && c.Mode == "runtime" {
		note := fmt.Sprintf("Secure Boot fixes the kernel command line, so the data plane's worker CPUs (%s) are isolated at run time: services, interrupts and work queues run on %s.", c.Isolated, c.Housekeeping)
		if len(c.NotApplied) > 0 {
			note += fmt.Sprintf(" %s cannot be applied after boot, so throughput can be somewhat lower than without Secure Boot.", strings.Join(c.NotApplied, " and "))
		}
		n = append(n, note)
	}
	if st.SecureBoot != "on" && st.MOKEnrolled != nil && !*st.MOKEnrolled && d.Managed {
		n = append(n, "To turn Secure Boot on: enrol the GencoreOS certificate (gencore/secureboot.der on the ESP) with MokManager at the console, then enable Secure Boot in the firmware or VM settings. An encrypted data partition asks for its recovery key once after the change.")
	}
	return n
}

// RecoveryKey returns the recovery key waiting to be recorded.
func (r Reader) RecoveryKey() (string, error) {
	b, err := os.ReadFile(r.path(RecoveryKeyFile))
	if errors.Is(err, fs.ErrNotExist) || (err == nil && len(bytes.TrimSpace(b)) == 0) {
		return "", ErrNoRecoveryKey
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// ConfirmRecoveryKey deletes the waiting copy once an administrator has recorded the key. The
// key stays enrolled in the volume.
func (r Reader) ConfirmRecoveryKey() error {
	p := r.path(RecoveryKeyFile)
	if _, err := os.Stat(p); errors.Is(err, fs.ErrNotExist) {
		return ErrNoRecoveryKey
	}
	if err := os.Remove(p); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(p)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// UpdateESP replaces the ESP's boot loaders with the booted release's (shim, GRUB, MokManager,
// grub.cfg), for an appliance installed before ADR-0131. It returns the script's output.
func (r Reader) UpdateESP(ctx context.Context) (string, error) {
	script := r.path(ESPUpdate)
	if _, err := os.Stat(script); err != nil {
		return "", ErrNotImage
	}
	run := r.Run
	if run == nil {
		run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		}
	}
	out, err := run(ctx, script)
	if err != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("%s: %v: %s", ESPUpdate, err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// Encrypted reports whether the initrd opened an encrypted data partition on this boot; the
// update installer then refuses releases that cannot open it (ADR-0131 §7).
func (r Reader) Encrypted() bool {
	d := r.data()
	return d.Managed && d.State == "encrypted"
}
