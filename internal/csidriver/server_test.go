package csidriver

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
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

func TestControllerServesInWritableSocketDirectory(t *testing.T) {
	for _, mode := range []os.FileMode{0o777, 0o777 | os.ModeSetgid} {
		t.Run(mode.String(), func(t *testing.T) {
			root := secureTempDir(t)
			if err := os.Chmod(root, mode); err != nil {
				t.Fatal(err)
			}
			socket := filepath.Join(root, "csi.sock")
			d := New(Config{Name: DefaultDriverName, Mode: "controller", Address: "unix://" + socket, Endpoint: "q.example", DataServer: "q.example", RESTPort: "8000", BasePath: "/volumes", HandleKey: testHandleKey}, nil)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- ListenAndServe(ctx, d) }()
			deadline := time.After(3 * time.Second)
			for {
				if info, err := os.Lstat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
					break
				}
				select {
				case err := <-done:
					cancel()
					t.Fatalf("server exited: %v", err)
				case <-deadline:
					cancel()
					t.Fatal("server did not start")
				case <-time.After(time.Millisecond):
				}
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNodeStartsWithTmpfsStateDirectory(t *testing.T) {
	root := secureTempDir(t)
	state := filepath.Join(root, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(root, "csi.sock")
	d := New(Config{Name: DefaultDriverName, Mode: "node", NodeID: "node", Address: "unix://" + socket, Endpoint: "q.example", DataServer: "q.example", RESTPort: "8000", KubeletRoot: "/var/lib/kubelet", StateDir: state, HandleKey: testHandleKey}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ListenAndServe(ctx, d) }()
	deadline := time.After(3 * time.Second)
	for {
		if info, err := os.Lstat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
			break
		}
		select {
		case err := <-done:
			cancel()
			t.Fatalf("node exited: %v", err)
		case <-deadline:
			cancel()
			t.Fatal("node did not start")
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(state); err != nil || info.Mode()&(os.ModePerm|os.ModeSticky) != 0o700 {
		t.Fatalf("state mode: %v %v", info, err)
	}
}
