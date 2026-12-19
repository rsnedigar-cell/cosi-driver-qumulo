package csidriver

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestReflectionRequiresDebugFlag(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		d := New(Config{Mode: "controller", DebugReflection: enabled}, nil)
		s := newGRPCServer(d)
		_, found := s.GetServiceInfo()["grpc.reflection.v1.ServerReflection"]
		s.Stop()
		if found != enabled {
			t.Fatalf("debug=%t reflection registered=%t", enabled, found)
		}
	}
}

func TestListenRejectsUnsafeNodeSocketDirectoryBeforeServing(t *testing.T) {
	root := secureTempDir(t)
	if err := os.Chmod(root, 0o770); err != nil {
		t.Fatal(err)
	}
	d := New(Config{Name: DefaultDriverName, Mode: "node", NodeID: "node", Address: "unix://" + filepath.Join(root, "csi.sock"), Endpoint: "q.example", DataServer: "q.example", RESTPort: "8000", BasePath: "/volumes", KubeletRoot: "/var/lib/kubelet", StateDir: filepath.Join(root, "state"), HandleKey: testHandleKey}, nil)
	if err := ListenAndServe(context.Background(), d); err == nil {
		t.Fatal("unsafe socket directory accepted")
	}
	if _, err := os.Lstat(filepath.Join(root, "csi.sock")); !os.IsNotExist(err) {
		t.Fatalf("server created socket: %v", err)
	}
}
