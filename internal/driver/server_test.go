package driver

import (
	"testing"

	"google.golang.org/grpc"
)

func TestReflectionDisabledByDefault(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		s := grpc.NewServer()
		registered := registerReflection(s, enabled)
		_, v1 := s.GetServiceInfo()["grpc.reflection.v1.ServerReflection"]
		_, v1alpha := s.GetServiceInfo()["grpc.reflection.v1alpha.ServerReflection"]
		if registered != enabled || (v1 || v1alpha) != enabled {
			t.Fatalf("enabled=%v: registered=%v v1=%v v1alpha=%v", enabled, registered, v1, v1alpha)
		}
		s.Stop()
	}
}
