package csidriver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
)

const guardrailTLSProbeTimeout = 5 * time.Second

type volumeGuardrailAuthorization struct {
	decision policy.Decision
	request  policy.ProvisionRequest
}

func (d *Driver) probeNegotiatedTLSVersion(ctx context.Context) (string, error) {
	if d == nil {
		return "", fmt.Errorf("CSI driver is required")
	}
	probeCtx, cancel := context.WithTimeout(ctx, guardrailTLSProbeTimeout)
	defer cancel()
	config := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         endpointHost(d.cfg.Endpoint),
		InsecureSkipVerify: d.cfg.InsecureSkipTLSVerify, // explicitly reported to and rejected by guardrails
	}
	if connector, ok := d.connector.(*qumuloConnector); ok {
		ca, err := connector.configuredCA()
		if err != nil {
			return "", err
		}
		if len(ca) > 0 {
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(ca) {
				return "", fmt.Errorf("Qumulo CA bundle contains no usable certificates")
			}
			config.RootCAs = pool
		}
	}
	dialer := &net.Dialer{}
	raw, err := dialer.DialContext(probeCtx, "tcp", net.JoinHostPort(endpointHost(d.cfg.Endpoint), d.cfg.RESTPort))
	if err != nil {
		return "", fmt.Errorf("dial Qumulo for live TLS guardrail facts: %w", err)
	}
	conn := tls.Client(raw, config)
	defer conn.Close()
	if err := conn.HandshakeContext(probeCtx); err != nil {
		return "", fmt.Errorf("negotiate Qumulo TLS for guardrails: %w", err)
	}
	switch conn.ConnectionState().Version {
	case tls.VersionTLS13:
		return "1.3", nil
	case tls.VersionTLS12:
		return "1.2", nil
	default:
		return "", fmt.Errorf("Qumulo negotiated an unsupported TLS version")
	}
}

func guardrailNamespace(req *csi.CreateVolumeRequest) (string, error) {
	if req == nil {
		return "", fmt.Errorf("volume request is required")
	}
	namespace := strings.TrimSpace(req.GetParameters()["csi.storage.k8s.io/pvc/namespace"])
	if namespace == "" {
		return "", fmt.Errorf("guardrails require external-provisioner PVC namespace metadata")
	}
	if err := validateNamespaceName(namespace); err != nil {
		return "", err
	}
	return namespace, nil
}

func (d *Driver) authorizeVolumeProvision(ctx context.Context, req *csi.CreateVolumeRequest, opts volumeOptions, capacity int64) (*volumeGuardrailAuthorization, error) {
	if d.enterprise == nil || d.enterprise.guardrails == nil {
		return nil, nil
	}
	namespace, err := guardrailNamespace(req)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	tlsVersion, err := d.enterprise.negotiatedTLS(ctx)
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	mode, err := strconv.ParseUint(opts.DirectoryMode, 8, 32)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid directory mode for guardrails")
	}
	endpoint := (&url.URL{Scheme: "https", Host: net.JoinHostPort(endpointHost(opts.Endpoint), opts.RESTPort)}).String()
	provision := policy.ProvisionRequest{
		Namespace: namespace, EndpointURL: endpoint,
		TLSVersion: tlsVersion, NegotiatedTLSVersion: tlsVersion,
		InsecureSkipVerify: d.cfg.InsecureSkipTLSVerify,
		FSPath:             opts.FSPath, QuotaBytes: capacity,
		// No built-in CSI profile has an aggregate quota limit. Embedders that
		// register such a profile must also supply actual live tenant usage;
		// this driver never substitutes a fictitious non-zero measurement.
		CurrentTenantQuotaBytes: 0,
		DirectoryMode:           os.FileMode(mode),
		DedicatedGrantKey:       false,
		Protocols:               []string{string(opts.Protocol)},
		IdentityAligned:         false,
		Actor:                   "external-provisioner",
	}
	decision := d.enterprise.guardrails.EvaluateProvision(ctx, provision)
	auth := &volumeGuardrailAuthorization{decision: decision, request: provision}
	if !decision.Allowed {
		outcomeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = d.enterprise.guardrails.RecordProvisionOutcome(outcomeCtx, decision, provision, policy.ErrGuardrailDenied)
		cancel()
		code := "guardrail_denied"
		if len(decision.Violations) > 0 {
			code = decision.Violations[0].Code
		}
		return nil, status.Errorf(codes.PermissionDenied, "CSI guardrails denied provisioning: %s", code)
	}
	return auth, nil
}

func (d *Driver) finishVolumeGuardrail(auth *volumeGuardrailAuthorization, operationErr error) error {
	if auth == nil || d.enterprise == nil || d.enterprise.guardrails == nil {
		return nil
	}
	if operationErr == nil {
		d.enterprise.guardrails.CommitQuotaReservation(auth.request.Namespace, auth.request.FSPath)
	} else {
		d.enterprise.guardrails.ReleaseQuotaReservation(auth.request.Namespace, auth.request.FSPath)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return d.enterprise.guardrails.RecordProvisionOutcome(ctx, auth.decision, auth.request, operationErr)
}
