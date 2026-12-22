package csidriver

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type mountRecord struct {
	MountID      string
	ParentID     string
	Root         string
	Source       string
	FSType       string
	MountOptions []string
	Options      []string
}

type mounter interface {
	Lookup(context.Context, string) (mountRecord, bool, error)
	Mount(context.Context, string, string, string, []string) error
	Unmount(context.Context, string) error
}

func sanitizedMountFlags(flags []string) ([]string, error) {
	seen := map[string]struct{}{}
	seenByKey := map[string]string{}
	contradictory := map[string]string{
		"exec": "noexec", "noexec": "exec",
		"atime": "noatime", "noatime": "atime",
		"sync": "async", "async": "sync",
		"ro": "rw", "rw": "ro",
	}
	for _, raw := range flags {
		for _, item := range strings.Split(raw, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if strings.ContainsAny(item, "\x00\r\n") {
				return nil, fmt.Errorf("mount option contains a control character")
			}
			key, err := mountOptionKey(item)
			if err != nil {
				return nil, err
			}
			_, value, hasValue := strings.Cut(item, "=")
			if err := validateAllowedMountOption(key, value, hasValue); err != nil {
				return nil, err
			}
			normalized := key
			if hasValue {
				normalized += "=" + value
			}
			if previous, exists := seenByKey[key]; exists {
				if previous != normalized {
					return nil, fmt.Errorf("mount option %q is specified with conflicting values", key)
				}
				continue
			}
			if opposite := contradictory[key]; opposite != "" {
				if _, exists := seenByKey[opposite]; exists {
					return nil, fmt.Errorf("mount options %q and %q are contradictory", key, opposite)
				}
			}
			seenByKey[key] = normalized
			seen[normalized] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for option := range seen {
		out = append(out, option)
	}
	sort.Strings(out)
	return out, nil
}

// validateAllowedMountOption is a deliberately closed set of helper options.
// Protocol-specific checks below narrow this union before a mount is attempted.
func validateAllowedMountOption(key, value string, hasValue bool) error {
	// mfsymlinks is an SMB/CIFS boolean flag (protocol check below).
	flags := map[string]bool{"mfsymlinks": true, "noexec": true, "exec": true, "noatime": true, "atime": true, "nodiratime": true, "sync": true, "async": true, "nodev": true, "nosuid": true, "hard": true, "noserverino": true}
	if flags[key] && !hasValue {
		return nil
	}
	switch key {
	case "rsize", "wsize", "actimeo", "timeo", "retrans", "uid", "gid":
		if hasValue && value != "" {
			if _, err := strconv.ParseUint(value, 10, 32); err == nil {
				return nil
			}
		}
	case "file_mode", "dir_mode":
		if hasValue && len(value) == 4 && value[0] == '0' {
			if _, err := strconv.ParseUint(value, 8, 12); err == nil {
				return nil
			}
		}
	case "nconnect":
		// Linux NFS accepts nconnect=1..16 only. Require plain decimal
		// digits so signs, spaces and exponents are rejected.
		if hasValue && value != "" && len(value) <= 2 && (len(value) == 1 || value[0] != '0') && strings.Trim(value, "0123456789") == "" {
			if n, err := strconv.Atoi(value); err == nil && n >= 1 && n <= 16 {
				return nil
			}
		}
	case "lookupcache":
		if hasValue && (value == "all" || value == "positive" || value == "none") {
			return nil
		}
	case "cache":
		if hasValue && (value == "strict" || value == "none" || value == "loose") {
			return nil
		}
	}
	return fmt.Errorf("mount option %q is not permitted or has an invalid value", key)
}

func validateProtocolMountFlags(proto protocol, flags []string) error {
	clean, err := sanitizedMountFlags(flags)
	if err != nil {
		return err
	}
	for _, option := range clean {
		key, _ := mountOptionKey(option)
		switch key {
		case "lookupcache", "hard", "nconnect":
			if proto != protocolNFS {
				return fmt.Errorf("mount option %q requires NFS", key)
			}
		case "cache", "uid", "gid", "file_mode", "dir_mode", "noserverino", "mfsymlinks":
			if proto != protocolSMB {
				return fmt.Errorf("mount option %q requires SMB", key)
			}
		case "timeo", "retrans":
			return fmt.Errorf("mount option %q is controlled by the Qumulo CSI driver", key)
		}
	}
	return nil
}

func mountOptionKey(option string) (string, error) {
	key, _, _ := strings.Cut(option, "=")
	if key == "" || key != strings.TrimSpace(key) || strings.HasPrefix(key, "-") {
		return "", fmt.Errorf("mount option has an invalid key")
	}
	for _, r := range key {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			continue
		}
		return "", fmt.Errorf("mount option has an invalid key")
	}
	return strings.ToLower(key), nil
}

type recordedMountOptions struct {
	flags  map[string]bool
	values map[string]string
}

func newRecordedMountOptions(options []string) recordedMountOptions {
	state := recordedMountOptions{flags: map[string]bool{}, values: map[string]string{}}
	for _, raw := range options {
		for _, item := range strings.Split(raw, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			key, err := mountOptionKey(item)
			if err != nil {
				continue
			}
			if _, value, found := strings.Cut(item, "="); found {
				state.values[key] = value
				continue
			}
			state.flags[key] = true
		}
	}
	return state
}

func expectedMountFSType(h volumeHandle) string {
	if h.Protocol == protocolSMB {
		return "cifs"
	}
	if h.NFSVersion == "3" {
		return "nfs"
	}
	return "nfs4"
}

func validateMountedVolumeIdentity(h volumeHandle, record mountRecord) error {
	if !sameMountSource(h.Protocol, record.Source, mountSource(h)) {
		return fmt.Errorf("existing mount has an incompatible source")
	}
	if !strings.EqualFold(strings.TrimSpace(record.FSType), expectedMountFSType(h)) {
		return fmt.Errorf("existing mount has an incompatible filesystem type")
	}
	// Per-volume exports mount at root. A shared-subdirectory NFS mount must
	// expose exactly the signed PVC child, never the common parent or a bind /
	// X-mount alias. CIFS reports the share root even for a UNC subdirectory;
	// its exact per-PVC UNC is checked by sameMountSource above.
	expectedRoot := "/"
	if h.Protocol == protocolNFS && h.MountPath != "" {
		expectedRoot += h.MountPath
	}
	if record.Root != expectedRoot {
		return fmt.Errorf("existing mount exposes an incompatible filesystem subtree")
	}
	return nil
}

func validateExistingMount(h volumeHandle, record mountRecord, readOnly bool, requestedFlags []string) error {
	return validateExistingMountWithIdentity(h, record, readOnly, requestedFlags, nil)
}

func validateExistingMountWithIdentity(h volumeHandle, record mountRecord, readOnly bool, requestedFlags []string, plan *MountIdentityPlan) error {
	if err := validateMountedVolumeIdentity(h, record); err != nil {
		return err
	}

	state := newRecordedMountOptions(record.Options)
	modeOptions := record.MountOptions
	if len(modeOptions) == 0 {
		// Test and alternate mounters may provide only the combined option set.
		modeOptions = record.Options
	}
	modeState := newRecordedMountOptions(modeOptions)
	ro, rw := modeState.flags["ro"], modeState.flags["rw"]
	if ro == rw || ro != readOnly {
		return fmt.Errorf("existing mount has an incompatible read-only state")
	}
	if !state.flags["nodev"] || !state.flags["nosuid"] {
		return fmt.Errorf("existing mount is missing required security options")
	}

	requireValue := func(want string, keys ...string) bool {
		for _, key := range keys {
			if got, ok := state.values[key]; ok && strings.EqualFold(got, want) {
				return true
			}
		}
		return false
	}
	if h.Protocol == protocolSMB {
		if !requireValue("3.1.1", "vers", "version") {
			return fmt.Errorf("existing SMB mount has an incompatible protocol version")
		}
		if h.SMBEncrypted && !state.flags["seal"] {
			return fmt.Errorf("existing SMB mount is missing required encryption")
		}
		if plan != nil {
			if err := validateRecordedMountOptions(record, plan.SMBMountOptions); err != nil {
				return fmt.Errorf("existing mount does not match the namespace identity: %w", err)
			}
		}
		return validateRequestedMountOptions(record, requestedFlags, readOnly)
	}

	version := h.NFSVersion
	if version == "" {
		version = "4.1"
	}
	if !requireValue(version, "vers", "nfsvers") {
		return fmt.Errorf("existing NFS mount has an incompatible protocol version")
	}
	securityFlavor := "sys"
	if plan != nil {
		securityFlavor = plan.NFSSecFlavor
	}
	if !requireValue(securityFlavor, "sec", "security") {
		return fmt.Errorf("existing NFS mount has an incompatible security flavor")
	}
	if !state.flags["hard"] || state.flags["soft"] || state.flags["softerr"] {
		return fmt.Errorf("existing NFS mount has an incompatible retry policy")
	}
	if !requireValue("600", "timeo") || !requireValue("2", "retrans") {
		return fmt.Errorf("existing NFS mount has incompatible timeout settings")
	}
	return validateRequestedMountOptions(record, requestedFlags, readOnly)
}

func validateRequestedMountOptions(record mountRecord, requested []string, readOnly bool) error {
	effective, err := mergeMountOptions(nil, requested, readOnly)
	if err != nil {
		return err
	}
	return validateRecordedMountOptions(record, effective)
}

// validateRecordedMountOptions checks trusted, driver-generated base options
// as well as sanitized caller options. Base options such as vers=3.1.1 are
// intentionally not passed through the caller allowlist a second time.
func validateRecordedMountOptions(record mountRecord, effective []string) error {
	state := newRecordedMountOptions(record.Options)
	for _, option := range effective {
		key, err := mountOptionKey(option)
		if err != nil {
			return err
		}
		// The per-mount read-only state is checked against MountOptions in
		// validateExistingMount. The superblock option set can legitimately
		// still contain rw for a read-only view.
		if key == "ro" || key == "rw" {
			continue
		}
		if _, value, found := strings.Cut(option, "="); found {
			got, ok := state.values[key]
			matched := ok && got == value
			switch key {
			case "actimeo":
				wanted, wantErr := strconv.ParseUint(value, 10, 32)
				actual, actualErr := strconv.ParseUint(got, 10, 32)
				matched = ok && wantErr == nil && actualErr == nil && actual == wanted
				if !matched && (record.FSType == "nfs" || record.FSType == "nfs4") {
					matched = wantErr == nil
					// NFS omits cache timers whose values equal their defaults,
					// which mountinfo reports in seconds.
					for component, defaultValue := range map[string]string{"acregmin": "3", "acregmax": "60", "acdirmin": "30", "acdirmax": "60"} {
						actual, present := state.values[component]
						if !present {
							actual = defaultValue
						}
						seconds, err := strconv.ParseUint(actual, 10, 32)
						if err != nil || seconds != wanted {
							matched = false
						}
					}
				}
			case "lookupcache":
				matched = matched || (value == "positive" && got == "pos") || (value == "all" && !ok)
			case "rsize", "wsize":
				requested, reqErr := strconv.ParseUint(value, 10, 32)
				actual, gotErr := strconv.ParseUint(got, 10, 32)
				matched = ok && reqErr == nil && gotErr == nil && actual > 0 && actual <= requested
			}
			if !matched {
				return fmt.Errorf("existing mount does not contain requested option %q", key)
			}
			continue
		}
		opposites := map[string]string{"exec": "noexec", "atime": "noatime", "async": "sync"}
		if opposite, isDefault := opposites[key]; isDefault {
			if state.flags[opposite] {
				return fmt.Errorf("existing mount contradicts requested option %q", key)
			}
			continue
		}
		if key == "noserverino" && record.FSType == "cifs" {
			if state.flags["serverino"] {
				return fmt.Errorf("existing mount contradicts requested option %q", key)
			}
			continue
		}
		if !state.flags[key] {
			return fmt.Errorf("existing mount does not contain requested option %q", key)
		}
	}
	return nil
}

func mergeMountOptions(base, supplied []string, readOnly bool) ([]string, error) {
	clean, err := sanitizedMountFlags(supplied)
	if err != nil {
		return nil, err
	}
	values := map[string]string{}
	flags := map[string]bool{}
	add := func(option string) {
		key, value, found := strings.Cut(option, "=")
		if found {
			values[strings.ToLower(key)] = key + "=" + value
			return
		}
		flags[strings.ToLower(option)] = true
	}
	for _, option := range base {
		add(option)
	}
	for _, option := range clean {
		add(option)
	}
	if readOnly {
		delete(flags, "rw")
		flags["ro"] = true
	} else {
		delete(flags, "ro")
		flags["rw"] = true
	}
	var out []string
	for _, value := range values {
		out = append(out, value)
	}
	for flag := range flags {
		out = append(out, flag)
	}
	sort.Strings(out)
	return out, nil
}

func validateTargetPath(root, target string) error {
	if strings.TrimSpace(root) == "" || strings.TrimSpace(target) == "" {
		return fmt.Errorf("kubelet root and target path are required")
	}
	if !filepath.IsAbs(root) || !filepath.IsAbs(target) {
		return fmt.Errorf("kubelet root and target path must be absolute")
	}
	if strings.ContainsAny(root+target, "\x00\r\n") || filepath.Clean(root) != root || filepath.Clean(target) != target {
		return fmt.Errorf("kubelet root and target must be clean paths without control characters")
	}
	absRoot, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		return err
	}
	absTarget, err := filepath.Abs(filepath.Clean(target))
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("target path %q is outside kubelet root %q", target, root)
	}
	if err := rejectExistingSymlinkComponents(string(filepath.Separator), strings.TrimPrefix(absRoot, string(filepath.Separator))); err != nil {
		return err
	}
	return rejectExistingSymlinkComponents(absRoot, rel)
}

// validateUnpublishTargetPath validates the structural trust boundary for
// NodeUnpublishVolume without lstat-ing the leaf mount point. Lstat of a path
// inside a dead hard NFS mount can block in the kernel; parent components are
// still rejected if they are symlinks and the leaf is verified through
// mountinfo (or removed as an empty directory/symlink) instead.
func validateUnpublishTargetPath(root, target string) error {
	if strings.TrimSpace(root) == "" || strings.TrimSpace(target) == "" {
		return fmt.Errorf("kubelet root and target path are required")
	}
	if !filepath.IsAbs(root) || !filepath.IsAbs(target) {
		return fmt.Errorf("kubelet root and target path must be absolute")
	}
	if strings.ContainsAny(root+target, "\x00\r\n") || filepath.Clean(root) != root || filepath.Clean(target) != target {
		return fmt.Errorf("kubelet root and target must be clean paths without control characters")
	}
	absRoot, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		return err
	}
	absTarget, err := filepath.Abs(filepath.Clean(target))
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("target path %q is outside kubelet root %q", target, root)
	}
	if err := rejectExistingSymlinkComponents(string(filepath.Separator), strings.TrimPrefix(absRoot, string(filepath.Separator))); err != nil {
		return err
	}
	parent := filepath.Dir(rel)
	if parent == "." {
		return nil
	}
	return rejectExistingSymlinkComponents(absRoot, parent)
}

func rejectExistingSymlinkComponents(root, rel string) error {
	current := root
	for _, component := range strings.Split(rel, string(filepath.Separator)) {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect target path: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("target path contains symlink component %q", current)
		}
	}
	return nil
}

func ensurePrivateStateDirectory(stateDir string) error {
	if !filepath.IsAbs(stateDir) || filepath.Clean(stateDir) != stateDir || stateDir == "/" {
		return fmt.Errorf("CSI state directory must be a clean absolute non-root path")
	}
	if err := rejectExistingSymlinkComponents(string(filepath.Separator), strings.TrimPrefix(stateDir, string(filepath.Separator))); err != nil {
		return err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create CSI state directory: %w", err)
	}
	info, err := os.Lstat(stateDir)
	if err != nil {
		return fmt.Errorf("inspect CSI state directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("CSI state path must be a real directory")
	}
	if err := validateStateOwner(info); err != nil {
		return err
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		return fmt.Errorf("secure CSI state directory: %w", err)
	}
	info, err = os.Lstat(stateDir)
	if err != nil {
		return fmt.Errorf("verify CSI state directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|os.ModeSticky|os.ModePerm) != 0o700 {
		return fmt.Errorf("CSI state directory %q must have mode 0700", stateDir)
	}
	return validateStateOwner(info)
}

func writeSMBCredentials(stateDir string, secrets map[string]string) (string, func(), error) {
	username := strings.TrimSpace(secrets["username"])
	password := secrets["password"]
	domain := strings.TrimSpace(secrets["domain"])
	if username == "" || password == "" {
		return "", func() {}, fmt.Errorf("SMB node-publish secret must contain username and password")
	}
	for key, value := range map[string]string{"username": username, "password": password, "domain": domain} {
		if strings.ContainsAny(value, "\x00\r\n") {
			return "", func() {}, fmt.Errorf("SMB %s contains a control character", key)
		}
	}
	if err := ensurePrivateStateDirectory(stateDir); err != nil {
		return "", func() {}, err
	}
	file, err := os.CreateTemp(stateDir, "smb-credentials-*")
	if err != nil {
		return "", func() {}, fmt.Errorf("create SMB credentials file: %w", err)
	}
	cleanup := func() { _ = os.Remove(file.Name()) }
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		cleanup()
		return "", func() {}, err
	}
	content := "username=" + username + "\npassword=" + password + "\n"
	if domain != "" {
		content += "domain=" + domain + "\n"
	}
	if _, err := file.WriteString(content); err != nil {
		_ = file.Close()
		cleanup()
		return "", func() {}, err
	}
	if err := file.Close(); err != nil {
		cleanup()
		return "", func() {}, err
	}
	return file.Name(), cleanup, nil
}
