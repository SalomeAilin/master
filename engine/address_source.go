package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"network-owned-engine/internal/proxyconfig"
	"network-owned-engine/internal/service"
)

// The unprivileged proxy can write its own cache. Privileged routes must
// come from a separate TLS request to the approved source, never that cache.
func addressSource(c service.Config) func(context.Context, string) ([]byte, string, error) {
	return func(ctx context.Context, etag string) ([]byte, string, error) {
		cfg, err := loadConfig(c.EngineConfig)
		if err != nil {
			return nil, "", err
		}
		approved := false
		for _, s := range cfg.Sources {
			if s.Kind == "china" && s.URL == proxyconfig.ChinaURL {
				approved = true
			}
		}
		if !approved || !cfg.managedPolicy || cfg.Foreign.Interface != c.Routes.WiFiInterface || len(cfg.Foreign.DNS.Hosts) != 0 {
			return nil, "", errors.New("unexpected installed address source or egress")
		}
		resolver := newResolver(cfg.Foreign)
		defer resolver.transport.CloseIdleConnections()
		client := ruleClient(cfg.Foreign, resolver.lookup)
		defer client.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		return fetchAddresses(ctx, client, etag)
	}
}

func fetchAddresses(ctx context.Context, client *http.Client, etag string) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, proxyconfig.ChinaURL, nil)
	if err != nil {
		return nil, "", err
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotModified && etag != "" {
		return nil, etag, nil
	}
	if response.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("address source HTTP status %d", response.StatusCode)
	}
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	validator := response.Header.Get("ETag")
	if err != nil || len(data) == 0 || len(data) > limit || len(validator) > 1024 {
		return nil, "", errors.New("incomplete or oversized address update")
	}
	return data, validator, nil
}
