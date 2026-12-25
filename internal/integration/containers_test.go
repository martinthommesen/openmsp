package integration

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

func requireDocker(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("live Docker integration")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "docker", "info").Run(); err != nil {
		t.Skipf("Docker daemon unavailable: %v", err)
	}
}

type dockerService struct {
	image, port     string
	env, flags, cmd []string
	id, hostPort    string
}

func docker(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", args...).Output()
	if err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("docker %s: %w", args[0], ctx.Err())
		}
		if exit, ok := err.(*exec.ExitError); ok {
			return "", fmt.Errorf("docker %s: %w: %s", args[0], err, strings.TrimSpace(string(exit.Stderr)))
		}
		return "", fmt.Errorf("docker %s: %w", args[0], err)
	}
	return strings.TrimSpace(string(out)), nil
}

func (s *dockerService) launch(ctx context.Context, t *testing.T) error {
	// Docker assigns the name. Register cleanup against the immutable ID
	// before starting so a failed start also releases anonymous volumes.
	args := []string{"create", "--label", "openmsp.test=" + t.Name(), "-p", "127.0.0.1::" + s.port}
	args = append(args, s.flags...)
	for _, v := range s.env {
		args = append(args, "-e", v)
	}
	args = append(args, s.image)
	args = append(args, s.cmd...)
	id, err := docker(ctx, args...)
	if err != nil {
		return err
	}
	if len(id) != 64 || strings.Trim(id, "0123456789abcdef") != "" {
		return fmt.Errorf("invalid container ID %q", id)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := docker(cleanup, "rm", "-f", "-v", id); err != nil {
			t.Errorf("remove %s (%s): %v", s.image, id, err)
		}
	})
	s.id = id
	return s.start(ctx)
}

func (s *dockerService) start(ctx context.Context) error {
	if _, err := docker(ctx, "start", s.id); err != nil {
		return err
	}
	// Docker can assign a different host port when restarting a stopped instance.
	addr, err := docker(ctx, "port", s.id, s.port+"/tcp")
	if err != nil {
		return err
	}
	p, err := netip.ParseAddrPort(addr)
	if err != nil || !p.Addr().IsLoopback() || p.Port() == 0 {
		return fmt.Errorf("invalid loopback port mapping %q", addr)
	}
	s.hostPort = addr
	return nil
}

func startContainers(t *testing.T, ctx context.Context, services ...*dockerService) {
	t.Helper()
	var wg sync.WaitGroup
	for _, s := range services {
		wg.Go(func() {
			if err := s.launch(ctx, t); err != nil {
				t.Errorf("%s: %v", s.image, err)
			}
		})
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
}

func waitReady(t *testing.T, parent context.Context, name string, timeout time.Duration, probe func(context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	for {
		err := probe(ctx)
		if err == nil {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s did not become ready (%v): %v", name, ctx.Err(), err)
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// Overlapping runs use identical settings. Ending one must leave the other usable.
func TestLiveContainerIsolation(t *testing.T) {
	requireDocker(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	first := natsService()
	startContainers(t, ctx, first)
	waitJetStream(t, ctx, "nats://"+first.hostPort)
	t.Run("overlapping run", func(t *testing.T) {
		second := natsService()
		startContainers(t, ctx, second)
		if second.id == first.id || second.hostPort == first.hostPort {
			t.Fatal("overlapping services share a container or port")
		}
		waitJetStream(t, ctx, "nats://"+second.hostPort)
	})
	waitJetStream(t, ctx, "nats://"+first.hostPort)
}
