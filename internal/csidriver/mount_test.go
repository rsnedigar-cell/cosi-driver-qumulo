package csidriver

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSanitizedMountFlagsRejectSecretsAndBind(t *testing.T) {
	for _, flag := range []string{"password=secret", "credentials=/tmp/x", "bind", "rw,password=x"} {
		if _, err := sanitizedMountFlags([]string{flag}); err == nil {
			t.Fatalf("expected %q to be rejected", flag)
		}
	}
	got, err := sanitizedMountFlags([]string{"hard,timeo=600", "noatime"})
	if err != nil || len(got) != 3 {
		t.Fatalf("safe flags: %v, %v", got, err)
	}
}

func TestSanitizedMountFlagsRejectRedirectAndAuthenticationAliases(t *testing.T) {
	blocked := []string{
		"addr=192.0.2.10", "ip=192.0.2.10", "mountaddr=192.0.2.10", "mounthost=evil.example",
		"cred=/tmp/attacker", "CREDS=/tmp/attacker", "credential=/tmp/attacker",
		"credentials=/tmp/attacker", "credfile=/tmp/attacker", "credentialsfile=/tmp/attacker",
		"user=attacker", "username=attacker", "user", "username",
		"pass=secret", "password=secret", "pass2=secret", "password2=secret",
		"domain=EVIL", "dom=EVIL", "workgroup=EVIL", "domainauto",
		"unc=//evil/share", "source=//evil/share", "prefixpath=other", "prepath=other",
		"vers=1.0", "version=1.0", "nfsvers=3", "mountvers=3", "minorversion=0",
		"sec=none", "security=none", "seal", "noseal", "sign", "nosign",
		"proto=udp", "protocol=udp", "mountproto=udp", "tcp", "tcp6", "udp", "udp6", "rdma", "rdma6",
		"soft", "softerr", "softreval", "nosoftreval", "port=445", "mountport=2049",
		"guest", "nullauth", "multiuser", "cruid=1000", "upcall_target=app",
		"backupuid=0", "backupgid=0", "backup_uid=0", "backup_gid=0", "snapshot=@GMT-2026.08.17-12.00.00",
		"sharesock", "nosharesock", "sloppy", "bg", "background", "nofail",
		"users", "owner", "group", "ro", "rw",
		"X-mount.subdir=other", "x-mount.nocanonicalize=target", "X-mount.owner=1000",
		"X-mount.group=1000", "X-mount.mode=0777", "X-mount.idmap=/proc/1/ns/user",
		"user =attacker", "rw,username=attacker", "--bind",
	}
	for _, flag := range blocked {
		t.Run(flag, func(t *testing.T) {
			if _, err := sanitizedMountFlags([]string{flag}); err == nil {
				t.Fatalf("expected %q to be rejected", flag)
			}
		})
	}
}

func TestSanitizedMountFlagsRejectConflictingDuplicatesAndFlags(t *testing.T) {
	for _, flags := range [][]string{
		{"rsize=65536", "rsize=1048576"},
		{"cache=strict,cache=none"},
		{"exec", "noexec"},
		{"atime,noatime"},
		{"sync", "async"},
		{"ro", "rw"},
	} {
		if _, err := sanitizedMountFlags(flags); err == nil {
			t.Fatalf("conflicting options accepted: %v", flags)
		}
	}
	got, err := sanitizedMountFlags([]string{"rsize=1048576", "RSIZE=1048576", "noexec", "noexec"})
	if err != nil {
		t.Fatalf("identical duplicate options rejected: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("identical options were not deduplicated: %v", got)
	}
}

func TestSanitizedMountFlagsPreserveSafeOperationalOptions(t *testing.T) {
	flags := []string{
		"rsize=1048576,wsize=1048576", "noatime", "nodiratime",
		"lookupcache=positive", "actimeo=30", "cache=strict",
		"uid=1000", "gid=1000", "file_mode=0640", "dir_mode=0750",
		"noserverino", "hard", "nodev", "nosuid",
	}
	got, err := sanitizedMountFlags(flags)
	if err != nil {
		t.Fatalf("safe operational flags rejected: %v", err)
	}
	if len(got) != 15 {
		t.Fatalf("got %d safe flags, want 15: %v", len(got), got)
	}
}

func TestRejectControlledMountOptionsRejectsBundledAndMalformedKeys(t *testing.T) {
	for _, flags := range [][]string{{"noatime,timeo=50"}, {"retrans=4"}, {"timeo =50"}} {
		if err := rejectControlledMountOptions(flags, "timeo", "retrans"); err == nil {
			t.Fatalf("expected %q to be rejected", flags)
		}
	}
	if err := rejectControlledMountOptions([]string{"noatime", "rsize=1048576"}, "timeo", "retrans"); err != nil {
		t.Fatalf("safe options rejected: %v", err)
	}
}

func TestValidateExistingMountChecksModeTypeAndSecurity(t *testing.T) {
	h := volumeHandle{Protocol: protocolNFS, Server: "q.example", ResourceName: "/exports/a", NFSVersion: "4.1"}
	valid := mountRecord{
		Root: "/", Source: "q.example:/exports/a", FSType: "nfs4",
		Options: []string{"rw", "vers=4.1", "sec=sys", "hard", "timeo=600", "retrans=2", "nodev", "nosuid"},
	}
	if err := validateExistingMount(h, valid, false, nil); err != nil {
		t.Fatalf("valid mount rejected: %v", err)
	}
	readOnlyView := valid
	readOnlyView.MountOptions = []string{"ro", "nodev", "nosuid"}
	readOnlyView.Options = append([]string{"rw"}, valid.Options[1:]...)
	if err := validateExistingMount(h, readOnlyView, true, nil); err != nil {
		t.Fatalf("read-only mount view rejected because its superblock is writable: %v", err)
	}

	tests := []struct {
		name     string
		record   mountRecord
		readOnly bool
	}{
		{name: "read-only retry against read-write mount", record: valid, readOnly: true},
		{name: "filesystem type", record: mountRecord{Root: "/", Source: valid.Source, FSType: "nfs", Options: valid.Options}},
		{name: "filesystem subtree", record: mountRecord{Root: "/sub", Source: valid.Source, FSType: "nfs4", Options: valid.Options}},
		{name: "version", record: mountRecord{Root: "/", Source: valid.Source, FSType: "nfs4", Options: []string{"rw", "vers=4.0", "sec=sys", "hard", "timeo=600", "retrans=2", "nodev", "nosuid"}}},
		{name: "security flavor", record: mountRecord{Root: "/", Source: valid.Source, FSType: "nfs4", Options: []string{"rw", "vers=4.1", "sec=krb5", "hard", "timeo=600", "retrans=2", "nodev", "nosuid"}}},
		{name: "soft retry policy", record: mountRecord{Root: "/", Source: valid.Source, FSType: "nfs4", Options: []string{"rw", "vers=4.1", "sec=sys", "soft", "timeo=600", "retrans=2", "nodev", "nosuid"}}},
		{name: "missing nodev", record: mountRecord{Root: "/", Source: valid.Source, FSType: "nfs4", Options: []string{"rw", "vers=4.1", "sec=sys", "hard", "timeo=600", "retrans=2", "nosuid"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validateExistingMount(h, test.record, test.readOnly, nil); err == nil {
				t.Fatal("expected incompatible mount to be rejected")
			}
		})
	}
}

func TestValidateExistingEncryptedSMBMount(t *testing.T) {
	h := volumeHandle{Protocol: protocolSMB, Server: "q.example", ResourceName: "share", SMBEncrypted: true}
	record := mountRecord{Root: "/", Source: "//q.example/share", FSType: "cifs", Options: []string{"ro", "vers=3.1.1", "seal", "nodev", "nosuid"}}
	if err := validateExistingMount(h, record, true, nil); err != nil {
		t.Fatalf("valid encrypted SMB mount rejected: %v", err)
	}
	record.Options = []string{"ro", "vers=3.1.1", "nodev", "nosuid"}
	if err := validateExistingMount(h, record, true, nil); err == nil {
		t.Fatal("unencrypted SMB mount accepted for encrypted handle")
	}
}

func TestValidateExistingMountChecksRequestedOperationalOptions(t *testing.T) {
	h := volumeHandle{Protocol: protocolNFS, Server: "q.example", ResourceName: "/exports/a", NFSVersion: "4.1"}
	record := mountRecord{
		Root: "/", Source: mountSource(h), FSType: "nfs4",
		Options: []string{"rw", "vers=4.1", "sec=sys", "hard", "timeo=600", "retrans=2", "nodev", "nosuid", "noexec", "rsize=1048576"},
	}
	if err := validateExistingMount(h, record, false, []string{"noexec", "rsize=1048576"}); err != nil {
		t.Fatalf("matching requested options rejected: %v", err)
	}
	if err := validateExistingMount(h, record, false, []string{"rsize=65536"}); err == nil {
		t.Fatal("incompatible requested option value accepted")
	}
	if err := validateExistingMount(h, record, false, []string{"nodiratime"}); err == nil {
		t.Fatal("missing requested option accepted")
	}
}

func TestValidateTargetPathRejectsEscapeAndSymlink(t *testing.T) {
	root := t.TempDir()
	if err := validateTargetPath(root, filepath.Join(root, "pods", "a")); err != nil {
		t.Fatal(err)
	}
	if err := validateTargetPath(root, filepath.Join(root, "..", "escape")); err == nil {
		t.Fatal("expected path escape rejection")
	}
	if err := validateTargetPath(root, filepath.Join("pods", "relative")); err == nil {
		t.Fatal("expected relative target rejection")
	}
	if err := os.Mkdir(filepath.Join(root, "pods"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "pods", "link")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := validateTargetPath(root, filepath.Join(root, "pods", "link", "target")); err == nil {
		t.Fatal("expected symlink rejection")
	}
}

func TestWriteSMBCredentialsUsesFileWithoutLoggingValues(t *testing.T) {
	path, cleanup, err := writeSMBCredentials(secureTempDir(t), map[string]string{
		"username": "alice", "password": "s3cr3t,with,commas", "domain": "EXAMPLE",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "password=s3cr3t,with,commas") {
		t.Fatalf("credentials file missing password")
	}
	info, _ := os.Stat(path)
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("credentials mode = %o", info.Mode().Perm())
	}
}

func TestProtocolMountAllowlist(t *testing.T) {
	cases := []struct {
		proto   protocol
		flag    string
		allowed bool
	}{
		{protocolNFS, "rsize=1048576", true}, {protocolNFS, "lookupcache=positive", true},
		{protocolSMB, "cache=strict", true}, {protocolSMB, "uid=1000", true},
		{protocolNFS, "uid=1000", false}, {protocolSMB, "lookupcache=positive", false},
		{protocolNFS, "context=system_u:object_r:tmp_t:s0", false},
		{protocolSMB, "x-systemd.automount", false}, {protocolSMB, "file_mode=9999", false},
		{protocolNFS, "rsize=-1", false}, {protocolNFS, "unknown=anything", false},
	}
	for _, tc := range cases {
		t.Run(string(tc.proto)+"/"+tc.flag, func(t *testing.T) {
			err := validateProtocolMountFlags(tc.proto, []string{tc.flag})
			if (err == nil) != tc.allowed {
				t.Fatalf("allowed=%t err=%v", tc.allowed, err)
			}
		})
	}
}

func TestValidateTargetPathRejectsSymlinkedRootAndUncleanPath(t *testing.T) {
	root := secureTempDir(t)
	link := filepath.Join(root, "kubelet")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	if err := validateTargetPath(link, filepath.Join(link, "pods", "p")); err == nil {
		t.Fatal("symlink root accepted")
	}
	if err := validateTargetPath(root, root+"/pods/../target"); err == nil {
		t.Fatal("unclean target accepted")
	}
}

func TestPrivateStateDirectorySecuresExistingTmpfs(t *testing.T) {
	root := secureTempDir(t)
	state := filepath.Join(root, "state")
	if err := ensurePrivateStateDirectory(state); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(state); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("new state directory: %v %v", info, err)
	}
	if err := os.Chmod(state, 0o1777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateStateDirectory(state); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(state); err != nil || info.Mode()&(os.ModePerm|os.ModeSticky|os.ModeSetgid|os.ModeSetuid) != 0o700 {
		t.Fatalf("state directory not secured: %v %v", info, err)
	}
}

func TestRequestedMountOptionKernelForms(t *testing.T) {
	tests := []struct {
		flag, actual string
		valid        bool
	}{
		{"exec", "", true}, {"exec", "noexec", false}, {"noexec", "noexec", true}, {"noexec", "", false},
		{"atime", "relatime", true}, {"atime", "noatime", false}, {"noatime", "noatime", true}, {"nodiratime", "nodiratime", true},
		{"async", "", true}, {"async", "sync", false}, {"sync", "sync", true}, {"sync", "", false},
		{"nodev", "nodev", true}, {"nosuid", "nosuid", true}, {"hard", "hard", true},
		{"actimeo=30", "acregmin=30,acregmax=30,acdirmax=30", true}, {"actimeo=30", "acregmin=30,acregmax=30,acdirmax=31", false}, {"actimeo=30", "actimeo=30", true},
		{"lookupcache=positive", "lookupcache=pos", true}, {"lookupcache=all", "lookupcache=all", true}, {"lookupcache=all", "", true}, {"lookupcache=all", "lookupcache=none", false}, {"lookupcache=none", "lookupcache=none", true},
		{"rsize=1048576", "rsize=524288", true}, {"rsize=1048576", "rsize=2097152", false}, {"wsize=1048576", "wsize=524288", true}, {"wsize=1048576", "wsize=0", false},
		{"timeo=600", "timeo=600", true}, {"retrans=2", "retrans=2", true}, {"uid=1000", "uid=1000", true}, {"gid=1000", "gid=1000", true},
		{"file_mode=0644", "file_mode=0644", true}, {"dir_mode=0755", "dir_mode=0755", true}, {"cache=strict", "cache=strict", true}, {"cache=loose", "cache=loose", true}, {"cache=none", "cache=none", true},
	}
	for _, tt := range tests {
		t.Run(tt.flag+"/"+tt.actual, func(t *testing.T) {
			err := validateRequestedMountOptions(mountRecord{FSType: "nfs4", Options: strings.Split(tt.actual, ",")}, []string{tt.flag}, false)
			if (err == nil) != tt.valid {
				t.Fatalf("error %v, want valid=%v", err, tt.valid)
			}
		})
	}
}

func TestRequestedMountOptionNFSCacheDefaults(t *testing.T) {
	tests := []struct {
		name, fs, flag, actual string
		valid                  bool
	}{
		{"zero", "nfs4", "actimeo=0", "acregmin=0,acregmax=0,acdirmin=0,acdirmax=0", true},
		{"three", "nfs", "actimeo=3", "acregmax=3,acdirmin=3,acdirmax=3", true},
		{"ten", "nfs4", "actimeo=10", "acregmin=10,acregmax=10,acdirmin=10,acdirmax=10", true},
		{"thirty", "nfs4", "actimeo=30", "acregmin=30,acregmax=30,acdirmax=30", true},
		{"sixty", "nfs4", "actimeo=60", "acregmin=60,acdirmin=60", true},
		{"twenty", "nfs4", "actimeo=20", "acregmin=20,acregmax=20,acdirmin=20,acdirmax=20", true},
		{"leading zero", "nfs4", "actimeo=030", "acregmin=30,acregmax=30,acdirmax=30", true},
		{"direct SMB leading zero", "cifs", "actimeo=030", "actimeo=30", true},
		{"wrong value", "nfs4", "actimeo=30", "acregmin=10,acregmax=30,acdirmax=30", false},
		{"missing nondefault", "nfs4", "actimeo=30", "acregmax=30,acdirmax=30", false},
		{"missing sixty default mismatch", "nfs4", "actimeo=10", "acregmin=10,acdirmin=10,acdirmax=10", false},
		{"wrong protocol", "cifs", "actimeo=30", "acregmin=30,acregmax=30,acdirmax=30", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateRequestedMountOptions(mountRecord{FSType: tt.fs, Options: strings.Split(tt.actual, ",")}, []string{tt.flag}, false)
			if (err == nil) != tt.valid {
				t.Fatalf("error %v, want valid=%v", err, tt.valid)
			}
		})
	}
}

func TestRequestedMountOptionSMBNoServerIno(t *testing.T) {
	for _, tt := range []struct {
		name, fs, actual string
		valid            bool
	}{
		{"omitted", "cifs", "rw,vers=3.1.1", true},
		{"enabled", "cifs", "rw,vers=3.1.1,serverino", false},
		{"contradictory", "cifs", "noserverino,serverino", false},
		{"wrong protocol", "nfs4", "rw", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := validateRequestedMountOptions(mountRecord{FSType: tt.fs, Options: strings.Split(tt.actual, ",")}, []string{"noserverino"}, false)
			if (err == nil) != tt.valid {
				t.Fatalf("error %v, want valid=%v", err, tt.valid)
			}
		})
	}
}

func TestNConnectAndMFSymlinksMountOptions(t *testing.T) {
	cases := []struct {
		proto   protocol
		flag    string
		allowed bool
	}{
		{protocolNFS, "nconnect=1", true}, {protocolNFS, "nconnect=8", true}, {protocolNFS, "nconnect=16", true},
		{protocolNFS, "nconnect=0", false}, {protocolNFS, "nconnect=-1", false}, {protocolNFS, "nconnect=17", false},
		{protocolNFS, "nconnect=abc", false}, {protocolNFS, "nconnect=", false}, {protocolNFS, "nconnect", false},
		{protocolNFS, "nconnect=01", false}, {protocolNFS, "nconnect=1.5", false}, {protocolNFS, "nconnect=+2", false},
		{protocolSMB, "nconnect=4", false},
		{protocolSMB, "mfsymlinks", true}, {protocolSMB, "mfsymlinks=true", false},
		{protocolNFS, "mfsymlinks", false},
	}
	for _, tc := range cases {
		t.Run(string(tc.proto)+"/"+tc.flag, func(t *testing.T) {
			err := validateProtocolMountFlags(tc.proto, []string{tc.flag})
			if (err == nil) != tc.allowed {
				t.Fatalf("allowed=%t err=%v", tc.allowed, err)
			}
		})
	}
}
