package csidriver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var trustedArrayIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// TrustedArray binds a stable array identity to its REST authority, permitted
// data-plane servers, and tenant namespaces. It intentionally contains no
// credentials or CA material.
type TrustedArray struct {
	ArrayID     string   `json:"arrayID"`
	Endpoint    string   `json:"endpoint"`
	RESTPort    string   `json:"restPort,omitempty"`
	DataServers []string `json:"dataServers"`
	Tenants     []string `json:"tenants"`
}

func parseTrustedArrays(raw []byte) ([]TrustedArray, error) {
	var arrays []TrustedArray
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&arrays); err != nil {
		return nil, fmt.Errorf("decode trusted array registry: %w", err)
	}
	if len(arrays) == 0 {
		return nil, fmt.Errorf("trusted array registry is empty")
	}
	return arrays, nil
}

func validateTrustedArrays(arrays []TrustedArray) error {
	if len(arrays) == 0 {
		return fmt.Errorf("QUMULO_CSI_ENABLE_MULTI_ARRAY requires a non-empty trusted array registry")
	}
	ids := map[string]bool{}
	authorities := map[string]bool{}
	for i := range arrays {
		array := &arrays[i]
		array.ArrayID = strings.TrimSpace(array.ArrayID)
		if !trustedArrayIDPattern.MatchString(array.ArrayID) {
			return fmt.Errorf("trusted array ID %q is invalid", array.ArrayID)
		}
		if ids[array.ArrayID] {
			return fmt.Errorf("trusted array ID %q is duplicated", array.ArrayID)
		}
		ids[array.ArrayID] = true
		port, err := configuredRESTPort(array.Endpoint, array.RESTPort)
		if err != nil {
			return fmt.Errorf("trusted array %q endpoint: %w", array.ArrayID, err)
		}
		// "08000" and "8000" are one port, and connections use the short form.
		port, err = normalizeArrayPort(port)
		if err != nil {
			return fmt.Errorf("trusted array %q endpoint: %w", array.ArrayID, err)
		}
		array.RESTPort = port
		host, err := canonicalArrayHost(endpointHost(array.Endpoint))
		if err != nil {
			return fmt.Errorf("trusted array %q endpoint: %w", array.ArrayID, err)
		}
		array.Endpoint = "https://" + arrayURLHost(host)
		authority := strings.ToLower(host) + ":" + port
		if authorities[authority] {
			return fmt.Errorf("trusted array authority %q is duplicated", authority)
		}
		authorities[authority] = true
		if len(array.DataServers) == 0 {
			return fmt.Errorf("trusted array %q must name at least one data server", array.ArrayID)
		}
		seenServers := map[string]bool{}
		for j := range array.DataServers {
			server := strings.TrimSpace(array.DataServers[j])
			if err := validateDataServer(server); err != nil {
				return fmt.Errorf("trusted array %q data server: %w", array.ArrayID, err)
			}
			server = strings.ToLower(endpointHost(server))
			if seenServers[server] {
				return fmt.Errorf("trusted array %q data server %q is duplicated", array.ArrayID, server)
			}
			seenServers[server] = true
			array.DataServers[j] = server
		}
		if len(array.Tenants) == 0 {
			return fmt.Errorf("trusted array %q must authorize at least one tenant namespace", array.ArrayID)
		}
		seenTenants := map[string]bool{}
		for _, tenant := range array.Tenants {
			tenant = strings.TrimSpace(tenant)
			if tenant != "*" {
				if err := validateNamespaceName(tenant); err != nil {
					return fmt.Errorf("trusted array %q tenant: %w", array.ArrayID, err)
				}
			}
			if seenTenants[tenant] {
				return fmt.Errorf("trusted array %q tenant %q is duplicated", array.ArrayID, tenant)
			}
			seenTenants[tenant] = true
		}
	}
	return nil
}

func (c Config) trustedArrayByID(id string) (TrustedArray, bool) {
	for _, array := range c.TrustedArrays {
		if array.ArrayID == id {
			return array, true
		}
	}
	return TrustedArray{}, false
}

func (c Config) trustedArrayByAuthority(endpoint, restPort string) (TrustedArray, bool) {
	for _, array := range c.TrustedArrays {
		if sameEndpoint(endpoint, array.Endpoint) && restPort == array.RESTPort {
			return array, true
		}
	}
	return TrustedArray{}, false
}

func (c Config) authorizeArrayTarget(target ArrayTarget) (TrustedArray, error) {
	if !c.MultiArrayEnabled {
		return TrustedArray{}, nil
	}
	var array TrustedArray
	var ok bool
	if target.ArrayID != "" {
		array, ok = c.trustedArrayByID(target.ArrayID)
	} else {
		array, ok = c.trustedArrayByAuthority(target.Endpoint, target.RESTPort)
	}
	if !ok || !sameEndpoint(target.Endpoint, array.Endpoint) || target.RESTPort != array.RESTPort {
		return TrustedArray{}, fmt.Errorf("array endpoint and REST port are not in the trusted array registry")
	}
	if target.DataServer != "" {
		allowed := false
		for _, server := range array.DataServers {
			if strings.EqualFold(endpointHost(target.DataServer), server) {
				allowed = true
				break
			}
		}
		if !allowed {
			return TrustedArray{}, fmt.Errorf("array data server is not authorized for trusted array %q", array.ArrayID)
		}
	}
	return array, nil
}

func tenantAuthorized(array TrustedArray, tenant string) bool {
	for _, allowed := range array.Tenants {
		if allowed == "*" || allowed == tenant {
			return true
		}
	}
	return false
}

func (c Config) selectTrustedArray(params map[string]string) (TrustedArray, string, error) {
	tenant := strings.TrimSpace(params["csi.storage.k8s.io/pvc/namespace"])
	if err := validateNamespaceName(tenant); err != nil {
		return TrustedArray{}, "", fmt.Errorf("multi-array provisioning requires PVC namespace metadata: %w", err)
	}
	var candidates []TrustedArray
	supplied := strings.TrimSpace(params["endpoint"])
	for _, array := range c.TrustedArrays {
		if supplied != "" {
			port, err := configuredRESTPort(supplied, array.RESTPort)
			if err != nil || !sameEndpoint(supplied, array.Endpoint) || port != array.RESTPort {
				continue
			}
		}
		candidates = append(candidates, array)
	}
	if len(candidates) != 1 {
		return TrustedArray{}, "", fmt.Errorf("multi-array request must select exactly one trusted array by endpoint")
	}
	array := candidates[0]
	if !tenantAuthorized(array, tenant) {
		return TrustedArray{}, "", fmt.Errorf("tenant namespace %q is not authorized for trusted array %q", tenant, array.ArrayID)
	}
	return array, tenant, nil
}

func (c Config) authorizeNodeArray(h volumeHandle) error {
	if !c.MultiArrayEnabled {
		return nil
	}
	array, ok := c.trustedArrayByID(h.ArrayID)
	if !ok || h.TenantID == "" || !tenantAuthorized(array, h.TenantID) {
		return fmt.Errorf("volume array or tenant is not authorized on this node")
	}
	if !sameEndpoint(h.Endpoint, array.Endpoint) || h.RESTPort != array.RESTPort {
		return fmt.Errorf("volume endpoint or REST port does not match trusted array %q", array.ArrayID)
	}
	for _, server := range array.DataServers {
		if strings.EqualFold(endpointHost(h.Server), server) {
			return nil
		}
	}
	return fmt.Errorf("volume data server is not authorized for trusted array %q", array.ArrayID)
}
