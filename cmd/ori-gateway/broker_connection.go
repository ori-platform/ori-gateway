// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"

	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/catrust"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/transportsec"
)

// untrimmedSecretKeys are the secret keys whose consumer uses the variable's
// value exactly as set; every other secret's resolver removes surrounding
// whitespace. Custody and the evidence ingest secret key MACs from the bytes
// as provisioned. alert_delivery.secret_env has no consumer in this gateway,
// so its value is compared as set. The cloud hop keys its HMAC from its
// secret's exact bytes.
var untrimmedSecretKeys = map[string]bool{
	"gateway.custody.secret_env": true,
	"evidence.secret_env":        true,
	"alert_delivery.secret_env":  true,
	"cloud_hop.secret_env":       true,
}

// brokerConnection is what every MQTT connection the gateway opens uses:
// the endpoint, the credentials and the transport policy, judged once at
// start (gateway-config/v2 Broker connection, Startup rules). A reconnect
// reuses it; a change takes effect when the gateway restarts.
type brokerConnection struct {
	url      string
	username string
	password []byte
	tls      *tls.Config
}

// options returns the broker options for one client of this connection.
func (c brokerConnection) options(opts broker.Options) broker.Options {
	opts.BrokerURL = c.url
	opts.Username = c.username
	opts.Password = c.password
	opts.TLS = c.tls
	return opts
}

// resolveBrokerConnection applies the startup rules before either MQTT client
// connects. No error carries the password or the configured broker_url.
func resolveBrokerConnection(cfg config.Config, trustOwner int, getenv func(string) (string, bool)) (brokerConnection, error) {
	conn := brokerConnection{url: cfg.Gateway.BrokerURL, username: cfg.Gateway.BrokerUsername}
	if cfg.Gateway.BrokerUsername != "" {
		value, set := getenv(cfg.Gateway.BrokerPasswordEnv)
		switch {
		case !set || value == "":
			return brokerConnection{}, fmt.Errorf("gateway.broker_password_env names a variable that is not set or is empty")
		case len(value) > config.MaxBrokerCredentialBytes:
			return brokerConnection{}, fmt.Errorf("the broker password exceeds %d bytes", config.MaxBrokerCredentialBytes)
		}
		if key, shared := sharedBrokerSecret([]byte(value), cfg.SecretKeys, getenv); shared {
			return brokerConnection{}, fmt.Errorf("the broker password must differ from every other secret: gateway.broker_password_env and %s resolve to the same value", key)
		}
		conn.password = []byte(value)
	}
	if cfg.Gateway.Broker.TLS() {
		var roots *x509.CertPool
		if path := cfg.Gateway.TLS.CACertFile; path != "" {
			pool, err := catrust.Load(path, trustOwner, "broker: CA bundle")
			if err != nil {
				return brokerConnection{}, err
			}
			// Only the bundle is trusted, never the platform store.
			roots = pool
		}
		// gateway.broker, under the release's transport policy.
		conn.tls = transportsec.ClientConfig(roots, cfg.Gateway.Broker.Host)
	}
	return conn, nil
}

// sharedBrokerSecret reports the first secret key whose value, as its own
// consumer uses it, equals the password as set or with its surrounding
// whitespace removed.
func sharedBrokerSecret(password []byte, keys []config.SecretKey, getenv func(string) (string, bool)) (string, bool) {
	trimmed := bytes.TrimSpace(password)
	for _, key := range keys {
		value, set := getenv(key.Env)
		if !set {
			continue
		}
		if !untrimmedSecretKeys[key.Key] {
			value = strings.TrimSpace(value)
		}
		if value == "" {
			continue
		}
		if string(password) == value || string(trimmed) == value {
			return key.Key, true
		}
	}
	return "", false
}

func lookupEnv(name string) (string, bool) { return os.LookupEnv(name) }
