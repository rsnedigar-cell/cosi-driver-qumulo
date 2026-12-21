package simulator

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/csidriver"
)

// TestNodePublishWithOnlyVerifyPublicKey proves a --mode=node CSI server
// configured with ONLY the derived Ed25519 public key (no handle signing key,
// no QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES) authenticates a controller-
// signed handle through NodePublishVolume via the CSI gRPC socket, reaches
// the mount step, rejects a tampered handle, and completes
// NodeUnpublishVolume.
//
// A real kernel NFS/SMB mount is not available in unprivileged CI, so a fake
// mount helper returning success drives the shipped NodePublishVolume path
// through verification; the mountinfo lookup then reports the target is not
// mounted, which is distinguishable from handle-verification failures because
// NodePublishVolume only returns "verify mounted volume" after it decoded and
// authenticated the handle and invoked the mounter.
func TestNodePublishWithOnlyVerifyPublicKey(t *testing.T) {
	controller := startCSIHarness(t, "7.11.0")
	ctx := context.Background()
	created, err := controller.controller.CreateVolume(ctx, createVolumeRequest("pubkey-only-node", defaultVolumeParams()))
	if err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	volumeID := created.GetVolume().GetVolumeId()
	volumeContext := created.GetVolume().GetVolumeContext()
	if volumeID == "" {
		t.Fatal("CreateVolume returned empty volume ID")
	}

	// Derive the public key exactly as a deployment would:
	// seed = SHA-256(handle key bytes), Ed25519 public key printed as base64.
	seed := sha256.Sum256(harnessHandleKey)
	privateKey := ed25519.NewKeyFromSeed(seed[:])
	publicKey := privateKey.Public().(ed25519.PublicKey)
	if decoded, err := base64.StdEncoding.DecodeString(base64.StdEncoding.EncodeToString(publicKey)); err != nil || len(decoded) != ed25519.PublicKeySize {
		t.Fatalf("derive public key: %v", err)
	}

	nodeRoot, err := os.MkdirTemp("", "qnode-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(nodeRoot) })
	if err := os.Chmod(nodeRoot, 0o700); err != nil {
		t.Fatal(err)
	}

	// Fake mount/umount helpers so the node host does not need CAP_SYS_ADMIN.
	fakeBin := filepath.Join(nodeRoot, "bin")
	if err := os.MkdirAll(fakeBin, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"mount", "umount"} {
		script := "#!/bin/sh\nexit 0\n"
		if err := os.WriteFile(filepath.Join(fakeBin, tool), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	socketPath := filepath.Join(nodeRoot, "csi.sock")
	nodeCfg := csidriver.Config{
		Name:                       csidriver.DefaultDriverName,
		Version:                    "pubkey-node-test",
		Mode:                       "node",
		Address:                    "unix://" + socketPath,
		NodeID:                     "node-pubkey-only",
		Endpoint:                   controller.cfg.Endpoint,
		DataServer:                 controller.cfg.DataServer,
		RESTPort:                   controller.cfg.RESTPort,
		KubeletRoot:                nodeRoot,
		StateDir:                   filepath.Join(nodeRoot, "state"),
		HandleVerifyPubKey:         append([]byte(nil), publicKey...),
		HandleKey:                  nil,
		HandleKeyFile:              "",
		AllowUnverifiedNodeHandles: false,
	}
	if err := nodeCfg.Validate(); err != nil {
		t.Fatalf("node config validation (pubkey only): %v", err)
	}
	nodeDriver := csidriver.New(nodeCfg, nil)
	serveCtx, cancelServe := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- csidriver.ListenAndServe(serveCtx, nodeDriver)
	}()
	t.Cleanup(func() {
		cancelServe()
		select {
		case serveErr := <-serveDone:
			if serveErr != nil {
				t.Errorf("node CSI server exited with error: %v", serveErr)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("node CSI server did not stop")
		}
	})

	conn, err := grpc.NewClient("unix://"+socketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	node := csi.NewNodeClient(conn)
	identity := csi.NewIdentityClient(conn)

	deadline := time.Now().Add(5 * time.Second)
	for {
		probeCtx, probeCancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		_, probeErr := identity.Probe(probeCtx, &csi.ProbeRequest{})
		probeCancel()
		if probeErr == nil {
			break
		}
		select {
		case serveErr := <-serveDone:
			t.Fatalf("node CSI server failed before ready: %v", serveErr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("node CSI server did not become ready: %v", probeErr)
		}
		time.Sleep(10 * time.Millisecond)
	}

	target := filepath.Join(nodeRoot, "pods", "pod-a", "volumes", "target")
	publishRequest := func(volumeID string) *csi.NodePublishVolumeRequest {
		return &csi.NodePublishVolumeRequest{
			VolumeId:         volumeID,
			TargetPath:       target,
			VolumeCapability: testMountCapability(),
			VolumeContext:    volumeContext,
		}
	}

	// A tampered handle must fail handle verification before any mount.
	tampered := []byte(volumeID)
	if tampered[len(tampered)-1] == 'A' {
		tampered[len(tampered)-1] = 'B'
	} else {
		tampered[len(tampered)-1] = 'A'
	}
	_, tamperedErr := node.NodePublishVolume(ctx, publishRequest(string(tampered)))
	if status.Code(tamperedErr) != codes.InvalidArgument {
		t.Fatalf("tampered handle: code = %v err=%v, want InvalidArgument", status.Code(tamperedErr), tamperedErr)
	}
	if !strings.Contains(status.Convert(tamperedErr).Message(), "signature is invalid") {
		t.Fatalf("tampered handle error = %v, want signature rejection", tamperedErr)
	}

	// The valid handle was signed by the controller and verified by the node
	// using only the public key: NodePublishVolume reaches the mount call and
	// then fails the mountinfo verification because the fake helper did not
	// create a kernel mount. That outcome proves decode+verify succeeded.
	_, publishErr := node.NodePublishVolume(ctx, publishRequest(volumeID))
	if status.Code(publishErr) != codes.Internal || !strings.Contains(status.Convert(publishErr).Message(), "verify mounted volume") {
		t.Fatalf("pubkey-only NodePublishVolume did not reach mount verification: code=%v err=%v", status.Code(publishErr), publishErr)
	}
	// The durable publish-state file may remain after the failed mount; a
	// retry of NodeUnpublishVolume must still succeed and clean it up.
	if _, err := node.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{VolumeId: volumeID, TargetPath: target}); err != nil {
		t.Fatalf("NodeUnpublishVolume: %v", err)
	}
}
