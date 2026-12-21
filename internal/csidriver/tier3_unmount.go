package csidriver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	defaultUnmountStageTimeout = 15 * time.Second
	defaultUnmountLazyTimeout  = 5 * time.Second
)

type tier3UnmountStage int

const (
	tier3UnmountNormal tier3UnmountStage = iota
	tier3UnmountForce
	tier3UnmountLazy
)

func (s tier3UnmountStage) String() string {
	switch s {
	case tier3UnmountForce:
		return "force"
	case tier3UnmountLazy:
		return "lazy"
	default:
		return "normal"
	}
}

var (
	errUnmountTimedOut = errors.New("unmount timed out")
	errUnmountBusy     = errors.New("unmount target is busy")
)

// unmountCommandRunner executes one supervised umount stage. It is an
// interface so deterministic tests can simulate hangs, EBUSY and unreachable
// servers without invoking a mount helper.
type unmountCommandRunner interface {
	Run(ctx context.Context, stage tier3UnmountStage, target string) error
}

// stagedMounter is the optional escalation interface implemented by the
// platform mounter. Fakes that only implement mounter keep working through
// the normal stage only.
type stagedMounter interface {
	UnmountStage(ctx context.Context, target string, stage tier3UnmountStage) error
}

func unmountArgs(stage tier3UnmountStage, target string) []string {
	args := make([]string, 0, 2)
	switch stage {
	case tier3UnmountForce:
		args = append(args, "-f")
	case tier3UnmountLazy:
		args = append(args, "-l")
	}
	return append(args, target)
}

func classifyUnmountError(err error, ctxErr error, output string) error {
	if err == nil {
		return nil
	}
	msg := strings.ToLower(strings.TrimSpace(output) + " " + err.Error())
	if ctxErr == context.DeadlineExceeded || errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) ||
		strings.Contains(msg, "timed out") || strings.Contains(msg, "deadline exceeded") {
		return fmt.Errorf("%w: %v: %s", errUnmountTimedOut, err, strings.TrimSpace(output))
	}
	if errors.Is(err, syscall.EBUSY) || strings.Contains(msg, "busy") {
		return fmt.Errorf("%w: %v: %s", errUnmountBusy, err, strings.TrimSpace(output))
	}
	return fmt.Errorf("umount: %w: %s", err, strings.TrimSpace(output))
}

func isUnmountTimeout(err error) bool {
	return errors.Is(err, errUnmountTimedOut) || errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err)
}

// superviseUnmountStage runs one unmount attempt bounded by timeout (which is
// itself bounded by parent) and by parent cancellation.
func superviseUnmountStage(parent context.Context, target string, timeout time.Duration, run func(context.Context) error) error {
	if parent == nil {
		parent = context.Background()
	}
	if timeout <= 0 {
		timeout = defaultUnmountStageTimeout
	}
	if err := parent.Err(); err != nil {
		return err
	}
	stageCtx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- run(stageCtx)
	}()
	select {
	case err := <-done:
		if err == nil {
			return nil
		}
		if parent.Err() != nil {
			return parent.Err()
		}
		if stageCtx.Err() == context.DeadlineExceeded || isUnmountTimeout(err) {
			return fmt.Errorf("%w: %v", errUnmountTimedOut, err)
		}
		return err
	case <-stageCtx.Done():
		if parent.Err() != nil {
			return parent.Err()
		}
		return fmt.Errorf("%w: umount %s did not finish within %s", errUnmountTimedOut, target, timeout)
	}
}

// unmountTarget runs the supervised unmount ladder: normal umount, force
// umount, and a bounded lazy umount only after a timeout/unreachable result.
// It re-checks mountinfo between stages and returns a retryable Unavailable
// status if the target is still mounted.
func (d *Driver) unmountTarget(ctx context.Context, target string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if d == nil || d.mounter == nil {
		return status.Error(codes.Internal, "CSI mounter is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	stageTimeout := d.unmountStageTimeout
	if stageTimeout <= 0 {
		stageTimeout = defaultUnmountStageTimeout
	}
	lazyTimeout := d.unmountLazyTimeout
	if lazyTimeout <= 0 {
		lazyTimeout = defaultUnmountLazyTimeout
	}

	lookupMounted := func() (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		lookupCtx, cancel := context.WithTimeout(ctx, stageTimeout)
		defer cancel()
		_, mounted, err := d.mounter.Lookup(lookupCtx, target)
		if err != nil {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			if lookupCtx.Err() != nil {
				return false, status.Error(codes.Unavailable, "checking mount state timed out")
			}
			return false, status.Errorf(codes.Unavailable, "check mount state: %v", err)
		}
		return mounted, nil
	}

	mounted, err := lookupMounted()
	if err != nil {
		return unmountContextStatus(ctx, err)
	}
	if !mounted {
		return nil
	}

	runStage := func(stage tier3UnmountStage) error {
		if staged, ok := d.mounter.(stagedMounter); ok {
			timeout := stageTimeout
			if stage == tier3UnmountLazy {
				timeout = lazyTimeout
			}
			return superviseUnmountStage(ctx, target, timeout, func(c context.Context) error {
				return staged.UnmountStage(c, target, stage)
			})
		}
		if stage != tier3UnmountNormal {
			return fmt.Errorf("mounter does not support %s unmount", stage)
		}
		return superviseUnmountStage(ctx, target, stageTimeout, func(c context.Context) error {
			return d.mounter.Unmount(c, target)
		})
	}

	var lastErr error
	timedOut := false
	lazyAttempted := false
	for _, stage := range []tier3UnmountStage{tier3UnmountNormal, tier3UnmountForce} {
		err := runStage(stage)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return status.FromContextError(ctx.Err()).Err()
			}
			if isUnmountTimeout(err) {
				timedOut = true
			}
		}
		mounted, lerr := lookupMounted()
		if lerr != nil {
			return unmountContextStatus(ctx, lerr)
		}
		if !mounted {
			return nil
		}
	}
	if timedOut {
		lazyAttempted = true
		err := runStage(tier3UnmountLazy)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return status.FromContextError(ctx.Err()).Err()
			}
		}
		mounted, lerr := lookupMounted()
		if lerr != nil {
			return unmountContextStatus(ctx, lerr)
		}
		if !mounted {
			return nil
		}
	}
	msg := "target is still mounted after unmount escalation"
	if !lazyAttempted {
		msg += " (normal and force umount failed; lazy umount is only used after a timeout/unreachable result)"
	}
	if lastErr != nil {
		msg += ": " + lastErr.Error()
	}
	return status.Error(codes.Unavailable, msg)
}

func unmountContextStatus(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	if ctx != nil && ctx.Err() != nil {
		return status.FromContextError(ctx.Err()).Err()
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return status.FromContextError(err).Err()
	}
	return status.Error(codes.Unavailable, err.Error())
}
