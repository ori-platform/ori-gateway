// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/evidence/courier"
	"github.com/ori-platform/ori-gateway/internal/posture"
)

const (
	DefaultHeartbeatIntervalS   = 30
	MinHeartbeatIntervalS       = 1
	MaxHeartbeatIntervalS       = 30
	DefaultProviderTimeoutMS    = 10000
	DefaultGatewayAuthSecretEnv = "GATEWAY_SHARED_SECRET"
	DefaultEvidenceMaxItems     = 10000
	DefaultEvidenceMaxBytes     = int64(256 << 20)
	DefaultEvidenceBackoffMaxS  = 300

	DefaultEvidenceStoreProbeIntervalS = 900
	MinEvidenceStoreProbeIntervalS     = 300
	MaxEvidenceStoreProbeIntervalS     = 900
	DefaultEvidenceRetryS              = 5
	// DefaultEvidenceStoppedMaxItems and DefaultEvidenceStoppedMaxBytes are
	// the stopped-custody totals; each per-device bound defaults to its total
	// divided equally across gateway.device_ids (gateway-config/v2).
	DefaultEvidenceStoppedMaxItems = 10000
	DefaultEvidenceStoppedMaxBytes = int64(256 << 20)

	DefaultWebhookBridgeListenAddr       = "127.0.0.1:8090"
	DefaultSiteHealthListenAddr          = "127.0.0.1:8765"
	DefaultWebhookBridgePath             = "/webhooks/sms/africastalking"
	DefaultWebhookBridgeRequestTimeoutMS = 3000
	DefaultWebhookBridgeMaxBodyBytes     = 65536
	// The variables the bridge reads its runtime token and HMAC secret from
	// when their key is absent or blank (gateway-config/v2 webhook_bridge).
	DefaultWebhookBridgeRuntimeTokenEnv = "ORI_SMS_WEBHOOK_TOKEN"
	DefaultWebhookBridgeHMACSecretEnv   = "ORI_SMS_WEBHOOK_HMAC_SECRET"
	// The bridge's volume bound. Per sender it is no tighter than the
	// runtime's own per-sender limit on approval replies, so an operator
	// answering several proposals a minute is never refused at the bridge
	// first. A message naming no sender, such as a delivery report, draws on
	// the bridge-wide ceiling alone.
	DefaultWebhookBridgeSenderPerMinute = 10
	DefaultWebhookBridgeSenderBurst     = 5
	DefaultWebhookBridgeGlobalPerMinute = 120
	DefaultWebhookBridgeGlobalBurst     = 20
	DefaultWebhookBridgeMaxSenders      = 4096
	maxWebhookBridgeTrackedSenders      = 65536

	ProviderEcho     = "echo"
	ProviderLlamaCpp = "llama_cpp"
	ProviderCloudLLM = "cloud_llm"

	CloudVendorClaude           = "claude"
	CloudVendorOpenAI           = "openai"
	CloudVendorGemini           = "gemini"
	CloudVendorDeepSeek         = "deepseek"
	CloudVendorOpenAICompatible = "openai_compatible"

	ReportingProviderGemini = "gemini"
	// ReportingProviderEcho is gateway-config/v3's deterministic test value:
	// no network, no credential, no reporting.gemini section.
	ReportingProviderEcho = "echo"
)

// Config is the root gateway configuration loaded from gateway.yaml.
type Config struct {
	// SecretKeys are the secret keys of this file other than the broker
	// password, each with the variable name in force: written and trimmed,
	// or its default. A key with no default that is absent is omitted. The
	// broker password must differ from every value they name (gateway-config/v2
	// Broker connection).
	SecretKeys []SecretKey `yaml:"-"`

	Gateway       GatewayConfig       `yaml:"gateway"`
	Provider      ProviderConfig      `yaml:"provider"`
	Reporting     ReportingConfig     `yaml:"reporting"`
	WebhookBridge WebhookBridgeConfig `yaml:"webhook_bridge"`
	SiteHealth    SiteHealthConfig    `yaml:"site_health"`
	Evidence      EvidenceConfig      `yaml:"evidence"`
	Posture       PostureConfig       `yaml:"posture"`
	// AlertDelivery is read from the document as written, never decoded,
	// so no value of it is coerced (gateway-config/v2 alert_delivery).
	AlertDelivery AlertDeliveryConfig `yaml:"-"`
	// CloudHop is read from the document as written, never decoded
	// (gateway-config/v3 cloud_hop).
	CloudHop CloudHopConfig `yaml:"-"`
	// LanApp is read from the document as written, never decoded, so no
	// value of it is coerced (gateway-config/v3 lan_app).
	LanApp LanAppConfig `yaml:"-"`
}

// PostureConfig is gateway-config/v2 posture: the key each runtime's posture
// records are verified under, pinned per configured device. A device with no
// entry reads unknown(no_pinned_key). A pin is read only from this file.
type PostureConfig struct {
	RuntimeKeys map[string]posture.Key `yaml:"-"`
}

type GatewayConfig struct {
	// BrokerURL is the trimmed broker_url, which carries no credentials once
	// loaded; Broker is that endpoint, parsed.
	BrokerURL string `yaml:"broker_url"`
	Broker    BrokerEndpoint
	// BrokerUsername and BrokerPasswordEnv are the gateway's broker
	// credentials, both set or neither. The password is read from the named
	// variable at start, never from this file.
	BrokerUsername     string                  `yaml:"broker_username"`
	BrokerPasswordEnv  string                  `yaml:"broker_password_env"`
	TLS                GatewayTLSConfig        `yaml:"tls"`
	DeviceIDs          []string                `yaml:"device_ids"`
	HeartbeatIntervalS int                     `yaml:"heartbeat_interval_s"`
	Auth               GatewayAuthConfig       `yaml:"auth"`
	Custody            GatewayCustodyConfig    `yaml:"custody"`
	Encryption         GatewayEncryptionConfig `yaml:"encryption"`
	// StateDirectory is the gateway's own durable state, its signing clock's
	// mark, its posture store and its retained-critical store: a private
	// directory, required in every configuration.
	StateDirectory string `yaml:"state_directory"`
	// BrokerPosture is the operator's attestation of the broker's posture
	// for outbound evidence (gateway-config/v2 gateway.broker_posture), each
	// value its default when absent. It is representable, not enforced: no
	// component reads it to decide anything.
	BrokerPosture BrokerPosture `yaml:"-"`
}

// GatewayAuthConfig is gateway-config/v3 gateway.auth. Authentication is
// always on: enabled is judged as written at load (checkAuthEnabled), and a
// configuration that disables it never loads, so no field records it.
type GatewayAuthConfig struct {
	SharedSecretEnv         string `yaml:"shared_secret_env"`
	PreviousSharedSecretEnv string `yaml:"previous_shared_secret_env"`
}

// GatewayCustodyConfig names the secret this gateway authenticates custody
// acknowledgements with.
//
// A section of its own rather than a field under auth, deliberately. Custody
// uses key material distinct from the runtime-gateway envelope secret: both are
// symmetric secrets between the same two parties, which is exactly why they
// must not be the same bytes, since domain separation makes the preimages
// differ but does not stop a component holding the secret for one purpose from
// minting artifacts for the other. Folding this into auth would invite the
// reuse the separation exists to prevent.
//
// There is no key_id here. The identifier is derived from the secret, and
// accepting a configured one would let a value name a generation it was not
// derived from.
type GatewayCustodyConfig struct {
	SecretEnv string `yaml:"secret_env"`
}

type GatewayEncryptionConfig struct {
	Enabled bool `yaml:"enabled"`
}

type EvidenceConfig struct {
	Enabled              bool   `yaml:"enabled"`
	QueueDirectory       string `yaml:"queue_directory"`
	ReturnQueueDirectory string `yaml:"return_queue_directory"`
	MaxItems             int    `yaml:"max_items"`
	MaxBytes             int64  `yaml:"max_bytes"`
	RetryIntervalS       int    `yaml:"retry_interval_s"`
	// BackoffBaseS and BackoffMaxS are the courier's back-off base and bound.
	// evidence-transport/v2 requires bound >= base >= delivery interval, which
	// the loader enforces when a device declares gateway-evidence-carriage/v1.
	BackoffBaseS int `yaml:"backoff_base_s"`
	BackoffMaxS  int `yaml:"backoff_max_s"`
	// StoreProbeIntervalS is how often each durable evidence store is probed,
	// 300 through 900 seconds when a device declares gateway-evidence-carriage/v1
	// (gateway-config/v2).
	StoreProbeIntervalS int    `yaml:"store_probe_interval_s"`
	EndpointEnv         string `yaml:"endpoint_env"`
	ClientIDEnv         string `yaml:"client_id_env"`
	SecretEnv           string `yaml:"secret_env"`
	// AuthorityCAFile is an absolute path to a PEM bundle of CA certificates;
	// when set, the courier trusts only these for the authority's endpoint.
	AuthorityCAFile string `yaml:"authority_ca_file"`
	// DeviceCarriage is each configured device's declared inbound evidence
	// carriage, every configured device named, after defaults
	// (gateway-config/v2). Nil while the courier is disabled.
	DeviceCarriage map[string]string
	// The stopped-custody bounds (gateway-config/v2): entries and encoded
	// bytes in stopped custody, in total and for one device identity. They
	// are held to their rules only when a device declares
	// gateway-evidence-carriage/v1; only such a device's responses can stop
	// custody.
	StoppedMaxItems       int
	StoppedMaxBytes       int64
	StoppedDeviceMaxItems int
	StoppedDeviceMaxBytes int64
	// FirmwareDevices maps each firmware device whose evidence a configured
	// runtime carries to that runtime (gateway-config/v3
	// evidence.firmware_devices). A firmware device is never a configured
	// runtime and has no entry in DeviceCarriage. Nil while the courier is
	// disabled.
	FirmwareDevices map[string]string
}

// The two evidence-carriage contracts a device may declare in
// evidence.device_carriage.
const (
	CarriageGatewayAPIV1       = "gateway-api/v1"
	CarriageEvidenceCarriageV1 = "gateway-evidence-carriage/v1"
)

// DeclaresVersionedCarriage reports whether any configured device declares
// gateway-evidence-carriage/v1, the condition that activates the versioned
// carriage's rules.
func (c EvidenceConfig) DeclaresVersionedCarriage() bool {
	for _, carriage := range c.DeviceCarriage {
		if carriage == CarriageEvidenceCarriageV1 {
			return true
		}
	}
	return false
}

// VersionedDevices lists the evidence devices whose inbound carriage is
// gateway-evidence-carriage/v1: each configured runtime that declares it, and
// each mapped firmware device whose managing runtime does, since a firmware
// device's declaration is its manager's (gateway-config/v3
// evidence.firmware_devices).
func (c EvidenceConfig) VersionedDevices() []string {
	var out []string
	for device, carriage := range c.DeviceCarriage {
		if carriage == CarriageEvidenceCarriageV1 {
			out = append(out, device)
		}
	}
	for device, manager := range c.FirmwareDevices {
		if c.DeviceCarriage[manager] == CarriageEvidenceCarriageV1 {
			out = append(out, device)
		}
	}
	slices.Sort(out)
	return out
}

// FirmwareDeviceIDs lists the mapped firmware devices, sorted.
func (c EvidenceConfig) FirmwareDeviceIDs() []string {
	return slices.Sorted(maps.Keys(c.FirmwareDevices))
}

// StoreProbeInterval is the interval each durable evidence store is probed
// at. store_probe_interval_s is consumed only once a device declares
// gateway-evidence-carriage/v1, when the loader has held it to its range; a
// site that declares nothing probes at the default, whatever it carries
// (gateway-config/v2: the key is a design target for such a site).
func (c EvidenceConfig) StoreProbeInterval() time.Duration {
	if !c.DeclaresVersionedCarriage() {
		return DefaultEvidenceStoreProbeIntervalS * time.Second
	}
	return time.Duration(c.StoreProbeIntervalS) * time.Second
}

// Backoff is the courier's back-off base and bound. backoff_base_s and
// backoff_max_s are consumed only once a device declares
// gateway-evidence-carriage/v1, when the loader has held them to their
// ordering; a site that declares nothing backs off from its delivery interval
// to the default bound, whatever it carries.
func (c EvidenceConfig) Backoff() (base, bound time.Duration) {
	if !c.DeclaresVersionedCarriage() {
		base = time.Duration(c.RetryIntervalS) * time.Second
		return base, max(DefaultEvidenceBackoffMaxS*time.Second, base)
	}
	return time.Duration(c.BackoffBaseS) * time.Second, time.Duration(c.BackoffMaxS) * time.Second
}

type ProviderConfig struct {
	Name      string         `yaml:"name"`
	TimeoutMS int            `yaml:"timeout_ms"`
	LlamaCpp  LlamaCppConfig `yaml:"llama_cpp"`
	CloudLLM  CloudLLMConfig `yaml:"cloud_llm"`
}

type LlamaCppConfig struct {
	URL string `yaml:"url"`
	// Model is the fallback model name used when llama.cpp /props is unreachable or returns no model name.
	Model string `yaml:"model"`
}

type CloudLLMConfig struct {
	Vendor    string `yaml:"vendor"`
	APIKeyEnv string `yaml:"api_key_env"`
	Model     string `yaml:"model"`
	BaseURL   string `yaml:"base_url"`
}

// ReportingConfig configures customer-facing report and enrichment providers.
// It is intentionally separate from ProviderConfig, which handles Tier 3 reasoning.
type ReportingConfig struct {
	Provider        string                `yaml:"provider"`
	Gemini          ReportingGeminiConfig `yaml:"gemini"`
	WeeklyReport    WeeklyReportConfig    `yaml:"weekly_report"`
	TierCEnrichment TierCEnrichmentConfig `yaml:"tier_c_enrichment"`
}

type ReportingGeminiConfig struct {
	APIKeyEnv string `yaml:"api_key_env"`
	Model     string `yaml:"model"`
	BaseURL   string `yaml:"base_url"`
}

type WeeklyReportConfig struct {
	Enabled      bool                       `yaml:"enabled"`
	Day          string                     `yaml:"day"`
	Time         string                     `yaml:"time"`
	Timezone     string                     `yaml:"timezone"`
	DeviceID     string                     `yaml:"device_id"`
	SensorIDs    []string                   `yaml:"sensor_ids"`
	CustomerName string                     `yaml:"customer_name"`
	SiteName     string                     `yaml:"site_name"`
	Delivery     WeeklyReportDeliveryConfig `yaml:"delivery"`
}

// WeeklyReportDeliveryConfig configures the output channels for completed
// weekly reports. gateway-config/v2's cloud channel is removed: the report
// reaches the cloud receiver over cloud_hop (gateway-config/v3).
type WeeklyReportDeliveryConfig struct {
	File WeeklyReportFileDeliveryConfig `yaml:"file"`
}

// WeeklyReportFileDeliveryConfig writes a customer-safe JSON artifact to a local directory.
type WeeklyReportFileDeliveryConfig struct {
	Enabled bool   `yaml:"enabled"`
	Path    string `yaml:"path"`
}

type TierCEnrichmentConfig struct {
	Enabled bool `yaml:"enabled"`
}

// SiteHealthConfig configures the optional site health HTTP export server.
type SiteHealthConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"`
}

// WebhookBridgeConfig configures the optional provider-ingress signing bridge.
// Secret values are resolved from environment variables at runtime.
type WebhookBridgeConfig struct {
	Enabled             bool     `yaml:"enabled"`
	ListenAddr          string   `yaml:"listen_addr"`
	Path                string   `yaml:"path"`
	TargetURL           string   `yaml:"target_url"`
	ProviderSourceCIDRs []string `yaml:"provider_source_cidrs"`
	RuntimeTokenEnv     string   `yaml:"runtime_token_env"`
	HMACSecretEnv       string   `yaml:"hmac_secret_env"`
	RequestTimeoutMS    int      `yaml:"request_timeout_ms"`
	MaxBodyBytes        int64    `yaml:"max_body_bytes"`
	// SenderPerMinute and SenderBurst bound each SMS sender, and
	// GlobalPerMinute and GlobalBurst every forwarded request; MaxSenders caps
	// the senders whose state is kept.
	SenderPerMinute int `yaml:"sender_per_minute"`
	SenderBurst     int `yaml:"sender_burst"`
	GlobalPerMinute int `yaml:"global_per_minute"`
	GlobalBurst     int `yaml:"global_burst"`
	MaxSenders      int `yaml:"max_senders"`
}

type fileConfig struct {
	// secretKeys are rule password_env_shared's names, read from the
	// document as written (secretNames).
	secretKeys []SecretKey
	// brokerPosture and brokerPostureErr are gateway.broker_posture judged as
	// written; the refusal is named only after every earlier load rule holds.
	brokerPosture    BrokerPosture
	brokerPostureErr error

	Gateway       fileGatewayConfig       `yaml:"gateway"`
	Provider      fileProviderConfig      `yaml:"provider"`
	Reporting     ReportingConfig         `yaml:"reporting"`
	WebhookBridge fileWebhookBridgeConfig `yaml:"webhook_bridge"`
	SiteHealth    SiteHealthConfig        `yaml:"site_health"`
	Evidence      fileEvidenceConfig      `yaml:"evidence"`
	Posture       filePostureConfig       `yaml:"posture"`
}

type filePostureConfig struct {
	RuntimeKeys map[string]string `yaml:"runtime_keys"`
}

type fileGatewayConfig struct {
	BrokerURL          string                  `yaml:"broker_url"`
	BrokerUsername     string                  `yaml:"broker_username"`
	BrokerPasswordEnv  string                  `yaml:"broker_password_env"`
	TLS                GatewayTLSConfig        `yaml:"tls"`
	DeviceIDs          []string                `yaml:"device_ids"`
	HeartbeatIntervalS *strictInt              `yaml:"heartbeat_interval_s"`
	Auth               GatewayAuthConfig       `yaml:"auth"`
	Custody            GatewayCustodyConfig    `yaml:"custody"`
	Encryption         GatewayEncryptionConfig `yaml:"encryption"`
	StateDirectory     string                  `yaml:"state_directory"`
}

type fileProviderConfig struct {
	Name      string         `yaml:"name"`
	TimeoutMS *strictInt     `yaml:"timeout_ms"`
	LlamaCpp  LlamaCppConfig `yaml:"llama_cpp"`
	CloudLLM  CloudLLMConfig `yaml:"cloud_llm"`
}

type fileWebhookBridgeConfig struct {
	Enabled             bool         `yaml:"enabled"`
	ListenAddr          string       `yaml:"listen_addr"`
	Path                string       `yaml:"path"`
	TargetURL           string       `yaml:"target_url"`
	ProviderSourceCIDRs []string     `yaml:"provider_source_cidrs"`
	RuntimeTokenEnv     string       `yaml:"runtime_token_env"`
	HMACSecretEnv       string       `yaml:"hmac_secret_env"`
	RequestTimeoutMS    *strictInt   `yaml:"request_timeout_ms"`
	MaxBodyBytes        *strictInt64 `yaml:"max_body_bytes"`
	SenderPerMinute     *strictInt   `yaml:"sender_per_minute"`
	SenderBurst         *strictInt   `yaml:"sender_burst"`
	GlobalPerMinute     *strictInt   `yaml:"global_per_minute"`
	GlobalBurst         *strictInt   `yaml:"global_burst"`
	MaxSenders          *strictInt   `yaml:"max_senders"`
}

type fileEvidenceConfig struct {
	Enabled              bool         `yaml:"enabled"`
	QueueDirectory       string       `yaml:"queue_directory"`
	ReturnQueueDirectory string       `yaml:"return_queue_directory"`
	MaxItems             *strictInt   `yaml:"max_items"`
	MaxBytes             *strictInt64 `yaml:"max_bytes"`
	RetryIntervalS       *strictInt   `yaml:"retry_interval_s"`
	BackoffBaseS         *strictInt   `yaml:"backoff_base_s"`
	BackoffMaxS          *strictInt   `yaml:"backoff_max_s"`
	StoreProbeIntervalS  *strictInt   `yaml:"store_probe_interval_s"`
	EndpointEnv          string       `yaml:"endpoint_env"`
	ClientIDEnv          string       `yaml:"client_id_env"`
	SecretEnv            string       `yaml:"secret_env"`
	AuthorityCAFile      string       `yaml:"authority_ca_file"`
	// DeviceCarriage is decoded as supplied; a value that is not a map of
	// strings fails the decode rather than reading as legacy.
	DeviceCarriage        map[string]string `yaml:"device_carriage"`
	StoppedMaxItems       *strictInt        `yaml:"stopped_max_items"`
	StoppedMaxBytes       *strictInt64      `yaml:"stopped_max_bytes"`
	StoppedDeviceMaxItems *strictInt        `yaml:"stopped_device_max_items"`
	StoppedDeviceMaxBytes *strictInt64      `yaml:"stopped_device_max_bytes"`
	// FirmwareDevices is held to a map of strings on the document tree before
	// it is decoded (checkEvidenceTypes).
	FirmwareDevices map[string]string `yaml:"firmware_devices"`
}

// Load reads and validates gateway configuration from path.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}

	// The file is parsed once into a node tree. A key the gateway section
	// repeats is refused as a parse failure, before any load rule; then the
	// gateway section's keys and types are judged as written, before decoding
	// could coerce or drop them; then the file is decoded, which refuses a
	// repeated key anywhere else (gateway-config/v2 Broker connection). No
	// parser or decoder text is repeated: it can quote any value in the file,
	// broker_url and its credentials included.
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, yamlFailure(err))
	}
	if err := checkGatewayDuplicates(&doc); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, err)
	}
	// A key repeated anywhere is a parse failure, refused before every load
	// rule; then the removed weekly-report cloud key and the removed sim and
	// fleet sections are refused before any other load rule (gateway-config/v3
	// reporting.weekly_report.delivery and Removed sections).
	if err := checkRepeatedKeys(&doc); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := checkWeeklyReportCloudRemoved(&doc); err != nil {
		return Config{}, fmt.Errorf("validate config %q: %w", path, err)
	}
	if err := checkRemovedSections(&doc); err != nil {
		return Config{}, fmt.Errorf("validate config %q: %w", path, err)
	}
	if err := checkGatewayShape(&doc); err != nil {
		return Config{}, fmt.Errorf("validate config %q: %w", path, err)
	}
	var generic any
	if err := doc.Decode(&generic); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, yamlFailure(err))
	}
	evidenceEnabled, err := checkEvidenceTypes(&doc)
	if err != nil {
		return Config{}, fmt.Errorf("validate config %q: %w", path, err)
	}
	decoded := &doc
	if !evidenceEnabled {
		if decoded, err = withDisabledEvidence(data); err != nil {
			return Config{}, fmt.Errorf("parse config %q: %w", path, yamlFailure(err))
		}
	}
	var raw fileConfig
	if err := decoded.Decode(&raw); err != nil {
		if _, ok := errors.AsType[*notIntegerError](err); ok {
			return Config{}, fmt.Errorf("parse config %q: %w", path, nameStrictIntKey(data, err))
		}
		return Config{}, fmt.Errorf("parse config %q: %w", path, yamlFailure(err))
	}
	raw.secretKeys = secretNames(&doc)
	raw.brokerPosture, raw.brokerPostureErr = readBrokerPosture(&doc)

	cfg, err := raw.normalize()
	if err != nil {
		return Config{}, fmt.Errorf("validate config %q: %w", path, err)
	}
	if err := validateStateDirectory(cfg); err != nil {
		return Config{}, fmt.Errorf("validate config %q: %w", path, err)
	}
	alertDelivery, err := readAlertDelivery(readAlertDeliveryNodes(&doc))
	if err == nil {
		err = validateAlertDelivery(&alertDelivery, cfg)
	}
	if err != nil {
		return Config{}, fmt.Errorf("validate config %q: %w", path, err)
	}
	cfg.AlertDelivery = alertDelivery
	cloudHop, err := readCloudHop(&doc)
	if err != nil {
		return Config{}, fmt.Errorf("validate config %q: %w", path, err)
	}
	cfg.CloudHop = cloudHop
	lanApp, anchors, err := readLanApp(readLanAppNodes(&doc))
	if err == nil {
		err = validateLanApp(&lanApp, anchors, cfg)
	}
	if err != nil {
		return Config{}, fmt.Errorf("validate config %q: %w", path, err)
	}
	cfg.LanApp = lanApp

	return cfg, nil
}

// validateStateDirectory keeps the gateway's own state apart from evidence
// storage: the state directory may not be, contain, or sit inside an evidence
// queue directory.
func validateStateDirectory(cfg Config) error {
	state := cfg.Gateway.StateDirectory
	if state == "" || !cfg.Evidence.Enabled {
		return nil
	}
	for _, queue := range []string{cfg.Evidence.QueueDirectory, cfg.Evidence.ReturnQueueDirectory} {
		if queue == "" {
			continue
		}
		if pathsOverlap(filepath.Clean(state), filepath.Clean(queue)) {
			return fmt.Errorf("gateway.state_directory must be separate from the evidence queue directories")
		}
	}
	return nil
}

// pathsOverlap reports whether one clean path is the other or inside it,
// compared on whole components.
func pathsOverlap(a, b string) bool {
	return pathWithin(a, b) || pathWithin(b, a)
}

// pathWithin reports whether the clean path a is dir or inside it. The root is
// the one clean path that already ends in a separator, and it contains every
// path.
func pathWithin(a, dir string) bool {
	if a == dir {
		return true
	}
	sep := string(filepath.Separator)
	if !strings.HasSuffix(dir, sep) {
		dir += sep
	}
	return strings.HasPrefix(a, dir)
}

func (f *fileConfig) normalize() (Config, error) {
	cfg := Config{
		Gateway: GatewayConfig{
			DeviceIDs: normalizeGatewayDeviceIDs(f.Gateway.DeviceIDs),
			Auth: GatewayAuthConfig{
				SharedSecretEnv:         strings.TrimSpace(f.Gateway.Auth.SharedSecretEnv),
				PreviousSharedSecretEnv: strings.TrimSpace(f.Gateway.Auth.PreviousSharedSecretEnv),
			},
			Custody: GatewayCustodyConfig{
				SecretEnv: strings.TrimSpace(f.Gateway.Custody.SecretEnv),
			},
			Encryption:     f.Gateway.Encryption,
			StateDirectory: strings.TrimSpace(f.Gateway.StateDirectory),
		},
		Provider: normalizeProviderStrings(ProviderConfig{
			Name:     f.Provider.Name,
			LlamaCpp: f.Provider.LlamaCpp,
			CloudLLM: f.Provider.CloudLLM,
		}),
		Reporting:     normalizeReportingStrings(f.Reporting),
		WebhookBridge: normalizeWebhookBridge(f.WebhookBridge),
		SiteHealth:    normalizeSiteHealth(f.SiteHealth),
		Evidence:      normalizeEvidence(f.Evidence, len(normalizeGatewayDeviceIDs(f.Gateway.DeviceIDs))),
	}

	// The broker connection's load rules come first among the gateway's, so
	// a refusal names the first of them a configuration breaks.
	secretKeys := f.secretKeys
	broker, err := validateBrokerConnection(f.Gateway, secretKeys)
	if err != nil {
		return Config{}, err
	}
	cfg.SecretKeys = secretKeys
	cfg.Gateway.BrokerURL = broker.url
	cfg.Gateway.Broker = broker.endpoint
	cfg.Gateway.BrokerUsername = broker.username
	cfg.Gateway.BrokerPasswordEnv = broker.passwordEnv
	cfg.Gateway.TLS = GatewayTLSConfig{CACertFile: broker.caCertFile}
	// Rule malformed_broker_posture is the last broker load rule.
	if f.brokerPostureErr != nil {
		return Config{}, f.brokerPostureErr
	}
	cfg.Gateway.BrokerPosture = f.brokerPosture
	if len(cfg.Gateway.DeviceIDs) == 0 {
		return Config{}, fmt.Errorf("gateway.device_ids must include at least one runtime device")
	}
	for _, deviceID := range cfg.Gateway.DeviceIDs {
		if err := validateGatewayDeviceID(deviceID); err != nil {
			return Config{}, fmt.Errorf("gateway.device_ids: %w", err)
		}
	}
	if cfg.Gateway.Auth.SharedSecretEnv == "" {
		cfg.Gateway.Auth.SharedSecretEnv = DefaultGatewayAuthSecretEnv
	}
	if strings.ContainsAny(cfg.Gateway.Auth.SharedSecretEnv, " \t\r\n=") {
		return Config{}, fmt.Errorf("gateway.auth.shared_secret_env must be an environment variable name")
	}
	if cfg.Gateway.Auth.PreviousSharedSecretEnv != "" && strings.ContainsAny(cfg.Gateway.Auth.PreviousSharedSecretEnv, " \t\r\n=") {
		return Config{}, fmt.Errorf("gateway.auth.previous_shared_secret_env must be an environment variable name")
	}
	// Separation is checked on the names here and on the resolved bytes where
	// the secrets are read. A name check alone would pass two variables holding
	// one value, which is the reuse this exists to prevent.
	if strings.ContainsAny(cfg.Gateway.Custody.SecretEnv, " \t\r\n=") {
		return Config{}, fmt.Errorf("gateway.custody.secret_env must be an environment variable name")
	}
	if cfg.Gateway.Custody.SecretEnv != "" {
		if cfg.Gateway.Custody.SecretEnv == cfg.Gateway.Auth.SharedSecretEnv {
			return Config{}, fmt.Errorf("gateway.custody.secret_env must differ from gateway.auth.shared_secret_env")
		}
		if cfg.Gateway.Custody.SecretEnv == cfg.Gateway.Auth.PreviousSharedSecretEnv {
			return Config{}, fmt.Errorf("gateway.custody.secret_env must differ from gateway.auth.previous_shared_secret_env")
		}
	}
	// Every gateway signs, keeping its signing clock durable, and holds its
	// retained-critical and posture stores in the state directory
	// (gateway-config/v2 gateway.state_directory: required_under_auth,
	// required_under_posture and required, one refusal while authentication
	// is always on).
	if cfg.Gateway.StateDirectory == "" {
		return Config{}, fmt.Errorf("gateway.state_directory is required in every configuration")
	}
	if cfg.Gateway.StateDirectory != "" && !filepath.IsAbs(cfg.Gateway.StateDirectory) {
		return Config{}, fmt.Errorf("gateway.state_directory must be an absolute path")
	}
	posture, err := normalizePosture(f.Posture, cfg.Gateway.DeviceIDs)
	if err != nil {
		return Config{}, err
	}
	cfg.Posture = posture

	if f.Gateway.HeartbeatIntervalS == nil {
		cfg.Gateway.HeartbeatIntervalS = DefaultHeartbeatIntervalS
	} else if v := int(*f.Gateway.HeartbeatIntervalS); v < MinHeartbeatIntervalS || v > MaxHeartbeatIntervalS {
		// gateway-config/v2: an integer from 1 to 30, refused outside that
		// range and never clamped. The ceiling is a third of the runtime's
		// 90-second gateway heartbeat TTL floor.
		return Config{}, fmt.Errorf("gateway.heartbeat_interval_s must be an integer from %d to %d, got %d", MinHeartbeatIntervalS, MaxHeartbeatIntervalS, v)
	} else {
		cfg.Gateway.HeartbeatIntervalS = int(*f.Gateway.HeartbeatIntervalS)
	}

	if f.Provider.TimeoutMS == nil {
		cfg.Provider.TimeoutMS = DefaultProviderTimeoutMS
	} else if int(*f.Provider.TimeoutMS) <= 0 {
		return Config{}, fmt.Errorf("provider.timeout_ms must be positive")
	} else {
		cfg.Provider.TimeoutMS = int(*f.Provider.TimeoutMS)
	}

	if cfg.Provider.Name == "" {
		return Config{}, fmt.Errorf("provider.name must not be empty")
	}
	if !isKnownProvider(cfg.Provider.Name) {
		return Config{}, fmt.Errorf(
			"provider.name %q is unknown (allowed: echo, llama_cpp, cloud_llm)",
			cfg.Provider.Name,
		)
	}

	if err := validateProvider(cfg.Provider); err != nil {
		return Config{}, err
	}

	if err := validateReporting(cfg.Reporting); err != nil {
		return Config{}, err
	}

	if err := validateWebhookBridge(cfg.WebhookBridge); err != nil {
		return Config{}, err
	}

	if err := validateSiteHealth(cfg.SiteHealth); err != nil {
		return Config{}, err
	}
	if err := validateEvidence(&cfg.Evidence, cfg.Gateway.DeviceIDs); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// normalizeEvidence applies the evidence defaults. devices is the number of
// configured devices, across which each per-device stopped-custody bound's
// default divides its total equally.
func normalizeEvidence(raw fileEvidenceConfig, devices int) EvidenceConfig {
	maxItems := DefaultEvidenceMaxItems
	if raw.MaxItems != nil {
		maxItems = int(*raw.MaxItems)
	}
	maxBytes := DefaultEvidenceMaxBytes
	if raw.MaxBytes != nil {
		maxBytes = int64(*raw.MaxBytes)
	}
	retry := DefaultEvidenceRetryS
	if raw.RetryIntervalS != nil {
		retry = int(*raw.RetryIntervalS)
	}
	// Unset, the base is the delivery interval and the bound is five minutes
	// or the base, whichever is longer; set, they are validated as given.
	base := retry
	if raw.BackoffBaseS != nil {
		base = int(*raw.BackoffBaseS)
	}
	bound := max(DefaultEvidenceBackoffMaxS, base)
	if raw.BackoffMaxS != nil {
		bound = int(*raw.BackoffMaxS)
	}
	probe := DefaultEvidenceStoreProbeIntervalS
	if raw.StoreProbeIntervalS != nil {
		probe = int(*raw.StoreProbeIntervalS)
	}
	stoppedItems := DefaultEvidenceStoppedMaxItems
	if raw.StoppedMaxItems != nil {
		stoppedItems = int(*raw.StoppedMaxItems)
	}
	stoppedBytes := DefaultEvidenceStoppedMaxBytes
	if raw.StoppedMaxBytes != nil {
		stoppedBytes = int64(*raw.StoppedMaxBytes)
	}
	devices = max(devices, 1)
	stoppedDeviceItems := stoppedItems / devices
	if raw.StoppedDeviceMaxItems != nil {
		stoppedDeviceItems = int(*raw.StoppedDeviceMaxItems)
	}
	stoppedDeviceBytes := stoppedBytes / int64(devices)
	if raw.StoppedDeviceMaxBytes != nil {
		stoppedDeviceBytes = int64(*raw.StoppedDeviceMaxBytes)
	}
	return EvidenceConfig{
		StoppedMaxItems:       stoppedItems,
		StoppedMaxBytes:       stoppedBytes,
		StoppedDeviceMaxItems: stoppedDeviceItems,
		StoppedDeviceMaxBytes: stoppedDeviceBytes,
		StoreProbeIntervalS:   probe,
		BackoffBaseS:          base,
		BackoffMaxS:           bound,
		Enabled:               raw.Enabled,
		QueueDirectory:        strings.TrimSpace(raw.QueueDirectory),
		ReturnQueueDirectory:  strings.TrimSpace(raw.ReturnQueueDirectory),
		MaxItems:              maxItems,
		MaxBytes:              maxBytes,
		RetryIntervalS:        retry,
		EndpointEnv:           strings.TrimSpace(raw.EndpointEnv),
		ClientIDEnv:           strings.TrimSpace(raw.ClientIDEnv),
		SecretEnv:             strings.TrimSpace(raw.SecretEnv),
		AuthorityCAFile:       raw.AuthorityCAFile,
		DeviceCarriage:        raw.DeviceCarriage,
		FirmwareDevices:       raw.FirmwareDevices,
	}
}

// validateEvidence checks the evidence courier. Two rule sets apply
// (gateway-config/v3's evidence rules): the courier's own keys whenever it is enabled, and the
// versioned carriage's rules only when at least one configured device declares
// gateway-evidence-carriage/v1. A site that declares nothing keeps exactly the
// courier's own validation, so an upgrade refuses no configuration it accepted.
// With the courier enabled, a supplied declaration is validated even when it
// declares nothing: an invalid one is refused, never read as legacy. A disabled
// courier validates none of its keys, the declaration included.
func validateEvidence(cfg *EvidenceConfig, deviceIDs []string) error {
	if !cfg.Enabled {
		cfg.DeviceCarriage = nil
		cfg.FirmwareDevices = nil
		return nil
	}
	if !filepath.IsAbs(cfg.QueueDirectory) || !filepath.IsAbs(cfg.ReturnQueueDirectory) {
		return fmt.Errorf("evidence queue directories must be absolute")
	}
	if filepath.Clean(cfg.QueueDirectory) == filepath.Clean(cfg.ReturnQueueDirectory) {
		return fmt.Errorf("evidence outbound and return queues must use distinct directories")
	}
	// Its contents are verified when the courier starts; here only its form.
	if cfg.AuthorityCAFile != "" && (!filepath.IsAbs(cfg.AuthorityCAFile) || filepath.Clean(cfg.AuthorityCAFile) != cfg.AuthorityCAFile || strings.TrimSpace(cfg.AuthorityCAFile) != cfg.AuthorityCAFile) {
		return fmt.Errorf("evidence.authority_ca_file must be an absolute, clean path")
	}
	if cfg.MaxItems <= 0 || cfg.MaxBytes <= 0 || cfg.RetryIntervalS <= 0 {
		return fmt.Errorf("evidence queue bounds and retry interval must be positive")
	}
	for field, value := range map[string]string{
		"evidence.endpoint_env":  cfg.EndpointEnv,
		"evidence.client_id_env": cfg.ClientIDEnv,
		"evidence.secret_env":    cfg.SecretEnv,
	} {
		if err := validateEnvVarName(field, value); err != nil {
			return err
		}
	}
	// Every device's evidence carries its device_id as the routing
	// device_id, which the evidence hop holds to the routing domain whatever
	// the carriage; so while evidence is on, every configured device is held
	// to it, before any lane opens (gateway-config/v3, rule device_id).
	for _, deviceID := range deviceIDs {
		if err := validateEvidenceDeviceID(deviceID); err != nil {
			return err
		}
	}
	carriage, err := resolveDeviceCarriage(cfg.DeviceCarriage, deviceIDs)
	if err != nil {
		return err
	}
	cfg.DeviceCarriage = carriage
	if err := validateFirmwareDevices(cfg.FirmwareDevices, deviceIDs); err != nil {
		return err
	}
	if !cfg.DeclaresVersionedCarriage() {
		return nil
	}
	// The versioned carriage's rules, refused at load before any lane opens.
	if cfg.BackoffMaxS < cfg.BackoffBaseS || cfg.BackoffBaseS < cfg.RetryIntervalS {
		return fmt.Errorf("evidence back-off must satisfy backoff_max_s >= backoff_base_s >= retry_interval_s (got %d, %d, %d)",
			cfg.BackoffMaxS, cfg.BackoffBaseS, cfg.RetryIntervalS)
	}
	// Capacity is shared across every configured device, legacy lanes
	// included: each consumes its share. Each mapped firmware device's
	// registration reserve is taken first (gateway-config/v3, Its share).
	devices := len(deviceIDs)
	shareItems, shareBytes := courier.RuntimeShare(cfg.MaxItems, cfg.MaxBytes, devices, len(cfg.FirmwareDevices))
	if devices > 0 && (shareItems < courier.MinDeviceShareItems || shareBytes < courier.MinDeviceShareBytes) {
		return fmt.Errorf("evidence.max_items and evidence.max_bytes, less %d firmware registration reserves, are shared equally across %d devices; each share must be at least %d items and %d bytes (a registration reserve and one evidence record)",
			len(cfg.FirmwareDevices), devices, courier.MinDeviceShareItems, courier.MinDeviceShareBytes)
	}
	if cfg.StoreProbeIntervalS < MinEvidenceStoreProbeIntervalS || cfg.StoreProbeIntervalS > MaxEvidenceStoreProbeIntervalS {
		return fmt.Errorf("evidence.store_probe_interval_s must be %d through %d seconds (got %d)",
			MinEvidenceStoreProbeIntervalS, MaxEvidenceStoreProbeIntervalS, cfg.StoreProbeIntervalS)
	}
	if cfg.StoppedMaxItems <= 0 || cfg.StoppedMaxBytes <= 0 || cfg.StoppedDeviceMaxItems <= 0 || cfg.StoppedDeviceMaxBytes <= 0 {
		return fmt.Errorf("evidence.stopped_max_items, evidence.stopped_max_bytes, evidence.stopped_device_max_items and evidence.stopped_device_max_bytes must be positive (got %d, %d, %d, %d)",
			cfg.StoppedMaxItems, cfg.StoppedMaxBytes, cfg.StoppedDeviceMaxItems, cfg.StoppedDeviceMaxBytes)
	}
	if cfg.StoppedDeviceMaxItems > cfg.StoppedMaxItems || cfg.StoppedDeviceMaxBytes > cfg.StoppedMaxBytes {
		return fmt.Errorf("evidence.stopped_device_max_items and evidence.stopped_device_max_bytes must each be at most its total (got %d of %d, %d of %d)",
			cfg.StoppedDeviceMaxItems, cfg.StoppedMaxItems, cfg.StoppedDeviceMaxBytes, cfg.StoppedMaxBytes)
	}
	return nil
}

// validateFirmwareDevices holds evidence.firmware_devices to its load rules
// (gateway-config/v3): every key is in the evidence routing domain and is not
// a configured runtime, and every value is one. An absent map is the empty map.
func validateFirmwareDevices(firmware map[string]string, deviceIDs []string) error {
	configured := make(map[string]bool, len(deviceIDs))
	for _, deviceID := range deviceIDs {
		configured[deviceID] = true
	}
	for _, device := range slices.Sorted(maps.Keys(firmware)) {
		manager := firmware[device]
		switch {
		case !contracts.ValidEvidenceRoutingDeviceID(device) || strings.Contains(device, "|"):
			// The routing domain, and no "|": a key is a device segment on
			// the evidence topics, held to gateway.device_ids' rule there.
			return fmt.Errorf("evidence.firmware_devices: firmware device ID %q must be 1 to 128 Unicode characters with no control character, whitespace, \"/\", \"+\", \"#\" or \"|\"", device)
		case configured[device]:
			return fmt.Errorf("evidence.firmware_devices: firmware device %q is a configured runtime in gateway.device_ids", device)
		case !configured[manager]:
			return fmt.Errorf("evidence.firmware_devices[%q] names runtime %q, which gateway.device_ids does not configure", device, manager)
		}
	}
	return nil
}

// resolveDeviceCarriage validates a supplied evidence.device_carriage and
// returns every configured device's carriage, gateway-api/v1 where the map does
// not name it. An absent or empty map declares nothing.
func resolveDeviceCarriage(declared map[string]string, deviceIDs []string) (map[string]string, error) {
	configured := make(map[string]bool, len(deviceIDs))
	for _, deviceID := range deviceIDs {
		configured[deviceID] = true
	}
	for deviceID, carriage := range declared {
		if !configured[deviceID] {
			return nil, fmt.Errorf("evidence.device_carriage names device_id %q, which gateway.device_ids does not configure", deviceID)
		}
		if carriage != CarriageGatewayAPIV1 && carriage != CarriageEvidenceCarriageV1 {
			return nil, fmt.Errorf("evidence.device_carriage[%q] must be %q or %q (got %q)",
				deviceID, CarriageGatewayAPIV1, CarriageEvidenceCarriageV1, carriage)
		}
	}
	out := make(map[string]string, len(deviceIDs))
	for _, deviceID := range deviceIDs {
		out[deviceID] = CarriageGatewayAPIV1
		if carriage, ok := declared[deviceID]; ok {
			out[deviceID] = carriage
		}
	}
	return out, nil
}

func normalizeSiteHealth(cfg SiteHealthConfig) SiteHealthConfig {
	if !cfg.Enabled {
		return cfg
	}
	return SiteHealthConfig{
		Enabled:    true,
		ListenAddr: defaultIfBlank(cfg.ListenAddr, DefaultSiteHealthListenAddr),
	}
}

func validateSiteHealth(cfg SiteHealthConfig) error {
	if !cfg.Enabled {
		return nil
	}
	if _, _, err := net.SplitHostPort(cfg.ListenAddr); err != nil {
		return fmt.Errorf("site_health.listen_addr must be host:port: %w", err)
	}
	return nil
}

// normalizePosture applies gateway-config/v2 posture's load rules: rules 1
// to 3 entry by entry, in the order of the device names sorted by code point,
// then rule 4 across every entry. Nothing is trimmed: a name or value with
// surrounding space is refused, not repaired.
func normalizePosture(f filePostureConfig, deviceIDs []string) (PostureConfig, error) {
	if len(f.RuntimeKeys) == 0 {
		return PostureConfig{}, nil
	}
	configured := make(map[string]bool, len(deviceIDs))
	for _, deviceID := range deviceIDs {
		configured[deviceID] = true
	}
	devices := make([]string, 0, len(f.RuntimeKeys))
	for deviceID := range f.RuntimeKeys {
		devices = append(devices, deviceID)
	}
	sort.Strings(devices)
	keys := make(map[string]posture.Key, len(devices))
	for _, deviceID := range devices {
		if !configured[deviceID] {
			return PostureConfig{}, &posture.PinError{Rule: posture.RuleUnknownDevice, Device: deviceID}
		}
		key, rule := posture.ParsePin(f.RuntimeKeys[deviceID])
		if rule != "" {
			return PostureConfig{}, &posture.PinError{Rule: rule, Device: deviceID}
		}
		keys[deviceID] = key
	}
	holders := make(map[posture.Recognised]string, len(keys))
	for _, deviceID := range devices {
		recognised := keys[deviceID].Recognised()
		if _, taken := holders[recognised]; taken {
			return PostureConfig{}, &posture.PinError{Rule: posture.RuleDuplicateKey, Device: deviceID}
		}
		holders[recognised] = deviceID
	}
	return PostureConfig{RuntimeKeys: keys}, nil
}

func normalizeGatewayDeviceIDs(deviceIDs []string) []string {
	out := make([]string, 0, len(deviceIDs))
	seen := map[string]bool{}
	for _, deviceID := range deviceIDs {
		if seen[deviceID] {
			continue
		}
		seen[deviceID] = true
		out = append(out, deviceID)
	}
	return out
}

func validateGatewayDeviceID(deviceID string) error {
	if deviceID == "" {
		return fmt.Errorf("device_id must not be empty")
	}
	if strings.TrimSpace(deviceID) != deviceID {
		return fmt.Errorf("device_id %q must not contain leading or trailing whitespace", deviceID)
	}
	if strings.ContainsAny(deviceID, "/+#|") {
		return fmt.Errorf("device_id %q must not contain MQTT separators, wildcards, or auth delimiters", deviceID)
	}
	return nil
}

// validateEvidenceDeviceID holds a configured device, while evidence is
// enabled, to the evidence routing domain.
func validateEvidenceDeviceID(deviceID string) error {
	if !contracts.ValidEvidenceRoutingDeviceID(deviceID) {
		return fmt.Errorf("gateway.device_ids: device_id %q must be 1 to 128 Unicode characters with no control character, whitespace, \"/\", \"+\" or \"#\" while evidence is enabled", deviceID)
	}
	return nil
}

func isKnownProvider(name string) bool {
	switch name {
	case ProviderEcho, ProviderLlamaCpp, ProviderCloudLLM:
		return true
	default:
		return false
	}
}

func normalizeProviderStrings(provider ProviderConfig) ProviderConfig {
	provider.Name = strings.TrimSpace(provider.Name)
	provider.LlamaCpp.URL = strings.TrimSpace(provider.LlamaCpp.URL)
	provider.LlamaCpp.Model = strings.TrimSpace(provider.LlamaCpp.Model)
	provider.CloudLLM.Vendor = strings.TrimSpace(provider.CloudLLM.Vendor)
	provider.CloudLLM.APIKeyEnv = strings.TrimSpace(provider.CloudLLM.APIKeyEnv)
	provider.CloudLLM.Model = strings.TrimSpace(provider.CloudLLM.Model)
	provider.CloudLLM.BaseURL = strings.TrimSpace(provider.CloudLLM.BaseURL)
	return provider
}

func normalizeWebhookBridge(raw fileWebhookBridgeConfig) WebhookBridgeConfig {
	requestTimeoutMS := DefaultWebhookBridgeRequestTimeoutMS
	if raw.RequestTimeoutMS != nil {
		requestTimeoutMS = int(*raw.RequestTimeoutMS)
	}
	maxBodyBytes := int64(DefaultWebhookBridgeMaxBodyBytes)
	if raw.MaxBodyBytes != nil {
		maxBodyBytes = int64(*raw.MaxBodyBytes)
	}
	cidrs := make([]string, 0, len(raw.ProviderSourceCIDRs))
	for _, cidr := range raw.ProviderSourceCIDRs {
		trimmed := strings.TrimSpace(cidr)
		if trimmed != "" {
			cidrs = append(cidrs, trimmed)
		}
	}
	return WebhookBridgeConfig{
		Enabled:             raw.Enabled,
		ListenAddr:          defaultIfBlank(raw.ListenAddr, DefaultWebhookBridgeListenAddr),
		Path:                defaultIfBlank(raw.Path, DefaultWebhookBridgePath),
		TargetURL:           strings.TrimSpace(raw.TargetURL),
		ProviderSourceCIDRs: cidrs,
		RuntimeTokenEnv:     defaultIfBlank(raw.RuntimeTokenEnv, DefaultWebhookBridgeRuntimeTokenEnv),
		HMACSecretEnv:       defaultIfBlank(raw.HMACSecretEnv, DefaultWebhookBridgeHMACSecretEnv),
		RequestTimeoutMS:    requestTimeoutMS,
		MaxBodyBytes:        maxBodyBytes,
		SenderPerMinute:     intOrDefault(raw.SenderPerMinute, DefaultWebhookBridgeSenderPerMinute),
		SenderBurst:         intOrDefault(raw.SenderBurst, DefaultWebhookBridgeSenderBurst),
		GlobalPerMinute:     intOrDefault(raw.GlobalPerMinute, DefaultWebhookBridgeGlobalPerMinute),
		GlobalBurst:         intOrDefault(raw.GlobalBurst, DefaultWebhookBridgeGlobalBurst),
		MaxSenders:          intOrDefault(raw.MaxSenders, DefaultWebhookBridgeMaxSenders),
	}
}

func intOrDefault(value *strictInt, fallback int) int {
	if value == nil {
		return fallback
	}
	return int(*value)
}

func defaultIfBlank(value string, fallback string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return fallback
	}
	return trimmed
}

func validateWebhookBridge(cfg WebhookBridgeConfig) error {
	if !cfg.Enabled {
		return nil
	}
	if _, _, err := net.SplitHostPort(cfg.ListenAddr); err != nil {
		return fmt.Errorf("webhook_bridge.listen_addr must be host:port: %w", err)
	}
	if !strings.HasPrefix(cfg.Path, "/") {
		return fmt.Errorf("webhook_bridge.path must start with /")
	}
	if cfg.TargetURL == "" {
		return fmt.Errorf("webhook_bridge.target_url must not be empty when webhook_bridge.enabled is true")
	}
	target, err := url.Parse(cfg.TargetURL)
	if err != nil || target.Scheme == "" || target.Host == "" {
		return fmt.Errorf("webhook_bridge.target_url must be an absolute http(s) URL")
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return fmt.Errorf("webhook_bridge.target_url must use http or https")
	}
	// The bridge forwards an operator's reply. It may cross the network only
	// as https, under link class gateway.webhook_forward; plain http reaches
	// the runtime's local webhook alone (GW-16).
	if target.User != nil {
		return fmt.Errorf("webhook_bridge.target_url must not carry userinfo")
	}
	if target.Scheme == "http" && !loopbackHost(target) {
		return fmt.Errorf("webhook_bridge.target_url uses http to a host that is not loopback; use https")
	}
	if err := validateEnvVarName("webhook_bridge.runtime_token_env", cfg.RuntimeTokenEnv); err != nil {
		return err
	}
	if err := validateEnvVarName("webhook_bridge.hmac_secret_env", cfg.HMACSecretEnv); err != nil {
		return err
	}
	if cfg.RequestTimeoutMS <= 0 {
		return fmt.Errorf("webhook_bridge.request_timeout_ms must be positive")
	}
	if cfg.MaxBodyBytes <= 0 || cfg.MaxBodyBytes > 1<<20 {
		return fmt.Errorf("webhook_bridge.max_body_bytes must be between 1 and 1048576")
	}
	// The bridge only cuts volume early; it must never be tighter than the
	// runtime's own per-sender limit on approval replies, or it would refuse
	// an operator's reply the runtime would admit.
	if cfg.SenderPerMinute < DefaultWebhookBridgeSenderPerMinute || cfg.SenderBurst < DefaultWebhookBridgeSenderBurst {
		return fmt.Errorf("webhook_bridge.sender_per_minute and sender_burst must be at least %d and %d",
			DefaultWebhookBridgeSenderPerMinute, DefaultWebhookBridgeSenderBurst)
	}
	if cfg.GlobalPerMinute < cfg.SenderPerMinute || cfg.GlobalBurst < cfg.SenderBurst {
		return fmt.Errorf("webhook_bridge.global_per_minute and global_burst must be at least the per-sender values")
	}
	if cfg.MaxSenders < 1 || cfg.MaxSenders > maxWebhookBridgeTrackedSenders {
		return fmt.Errorf("webhook_bridge.max_senders must be between 1 and %d", maxWebhookBridgeTrackedSenders)
	}
	for _, cidr := range cfg.ProviderSourceCIDRs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return fmt.Errorf("webhook_bridge.provider_source_cidrs contains invalid CIDR %q: %w", cidr, err)
		}
		if err := validateProviderCIDR(prefix, cidr); err != nil {
			return err
		}
	}
	if !listenAddrIsLoopback(cfg.ListenAddr) && len(cfg.ProviderSourceCIDRs) == 0 {
		return fmt.Errorf("webhook_bridge.provider_source_cidrs must not be empty for non-loopback listen_addr")
	}
	return nil
}

func validateProviderCIDR(prefix netip.Prefix, raw string) error {
	bits := prefix.Bits()
	addr := prefix.Addr()
	if bits == 0 {
		return fmt.Errorf("webhook_bridge.provider_source_cidrs must not contain catch-all CIDR %q", raw)
	}
	if addr.Is4() && bits < 8 {
		return fmt.Errorf("webhook_bridge.provider_source_cidrs CIDR %q is too broad; IPv4 prefixes must be /8 or narrower", raw)
	}
	if addr.Is6() && bits < 32 {
		return fmt.Errorf("webhook_bridge.provider_source_cidrs CIDR %q is too broad; IPv6 prefixes must be /32 or narrower", raw)
	}
	return nil
}

func validateEnvVarName(field string, value string) error {
	if value == "" {
		return fmt.Errorf("%s must be an environment variable name", field)
	}
	if strings.ContainsAny(value, " \t\r\n=") {
		return fmt.Errorf("%s must be an environment variable name", field)
	}
	return nil
}

func listenAddrIsLoopback(listenAddr string) bool {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

func validateProvider(provider ProviderConfig) error {
	if provider.Name == ProviderLlamaCpp {
		if provider.LlamaCpp.URL == "" {
			return fmt.Errorf("provider.llama_cpp.url must not be empty when provider.name is llama_cpp")
		}
		return nil
	}
	if provider.Name != ProviderCloudLLM {
		return nil
	}

	if provider.CloudLLM.Vendor == "" {
		return fmt.Errorf("provider.cloud_llm.vendor must not be empty when provider.name is cloud_llm")
	}
	if !isKnownCloudVendor(provider.CloudLLM.Vendor) {
		return fmt.Errorf(
			"provider.cloud_llm.vendor %q is unknown (allowed: claude, openai, gemini, deepseek, openai_compatible)",
			provider.CloudLLM.Vendor,
		)
	}
	if provider.CloudLLM.APIKeyEnv == "" {
		return fmt.Errorf("provider.cloud_llm.api_key_env must not be empty when provider.name is cloud_llm")
	}
	if strings.ContainsAny(provider.CloudLLM.APIKeyEnv, " \t\r\n") {
		return fmt.Errorf("provider.cloud_llm.api_key_env must be an environment variable name")
	}
	if provider.CloudLLM.Model == "" {
		return fmt.Errorf("provider.cloud_llm.model must not be empty when provider.name is cloud_llm")
	}
	if provider.CloudLLM.Vendor == CloudVendorOpenAICompatible && provider.CloudLLM.BaseURL == "" {
		return fmt.Errorf("provider.cloud_llm.base_url must not be empty when vendor is openai_compatible")
	}

	return nil
}

func isKnownCloudVendor(vendor string) bool {
	switch vendor {
	case CloudVendorClaude, CloudVendorOpenAI, CloudVendorGemini, CloudVendorDeepSeek, CloudVendorOpenAICompatible:
		return true
	default:
		return false
	}
}

func normalizeReportingStrings(reporting ReportingConfig) ReportingConfig {
	reporting.Provider = strings.TrimSpace(reporting.Provider)
	reporting.Gemini.APIKeyEnv = strings.TrimSpace(reporting.Gemini.APIKeyEnv)
	reporting.Gemini.Model = strings.TrimSpace(reporting.Gemini.Model)
	reporting.Gemini.BaseURL = strings.TrimSpace(reporting.Gemini.BaseURL)
	reporting.WeeklyReport.Day = strings.TrimSpace(reporting.WeeklyReport.Day)
	reporting.WeeklyReport.Time = strings.TrimSpace(reporting.WeeklyReport.Time)
	reporting.WeeklyReport.Timezone = strings.TrimSpace(reporting.WeeklyReport.Timezone)
	reporting.WeeklyReport.DeviceID = strings.TrimSpace(reporting.WeeklyReport.DeviceID)
	reporting.WeeklyReport.CustomerName = strings.TrimSpace(reporting.WeeklyReport.CustomerName)
	reporting.WeeklyReport.SiteName = strings.TrimSpace(reporting.WeeklyReport.SiteName)
	reporting.WeeklyReport.Delivery.File.Path = strings.TrimSpace(reporting.WeeklyReport.Delivery.File.Path)
	for i := range reporting.WeeklyReport.SensorIDs {
		reporting.WeeklyReport.SensorIDs[i] = strings.TrimSpace(reporting.WeeklyReport.SensorIDs[i])
	}
	return reporting
}

func validateReporting(reporting ReportingConfig) error {
	if reporting.Provider != "" && !isKnownReportingProvider(reporting.Provider) {
		return fmt.Errorf(
			"reporting.provider %q is unknown (allowed: gemini, echo)",
			reporting.Provider,
		)
	}

	if !reporting.WeeklyReport.Enabled && !reporting.TierCEnrichment.Enabled {
		return nil
	}

	if reporting.Provider == "" {
		return fmt.Errorf("reporting.provider must not be empty when reporting features are enabled")
	}
	if !isKnownReportingProvider(reporting.Provider) {
		return fmt.Errorf(
			"reporting.provider %q is unknown (allowed: gemini, echo)",
			reporting.Provider,
		)
	}

	if reporting.Provider == ReportingProviderGemini {
		if reporting.Gemini.APIKeyEnv == "" {
			return fmt.Errorf("reporting.gemini.api_key_env must not be empty when reporting features are enabled")
		}
		if strings.ContainsAny(reporting.Gemini.APIKeyEnv, " \t\r\n") {
			return fmt.Errorf("reporting.gemini.api_key_env must be an environment variable name")
		}
		if reporting.Gemini.Model == "" {
			return fmt.Errorf("reporting.gemini.model must not be empty when reporting features are enabled")
		}
	}

	if reporting.WeeklyReport.Enabled {
		if !isValidWeekday(reporting.WeeklyReport.Day) {
			return fmt.Errorf("reporting.weekly_report.day must be a weekday name")
		}
		if _, err := time.Parse("15:04", reporting.WeeklyReport.Time); err != nil {
			return fmt.Errorf("reporting.weekly_report.time must use HH:MM 24-hour format")
		}
		if reporting.WeeklyReport.Timezone == "" {
			return fmt.Errorf("reporting.weekly_report.timezone must not be empty")
		}
		if _, err := time.LoadLocation(reporting.WeeklyReport.Timezone); err != nil {
			return fmt.Errorf("reporting.weekly_report.timezone %q is invalid: %w", reporting.WeeklyReport.Timezone, err)
		}
		if reporting.WeeklyReport.DeviceID == "" {
			return fmt.Errorf("reporting.weekly_report.device_id must not be empty")
		}
		if strings.ContainsAny(reporting.WeeklyReport.DeviceID, "/+#") {
			return fmt.Errorf("reporting.weekly_report.device_id must not contain MQTT topic separators or wildcards")
		}
		if len(reporting.WeeklyReport.SensorIDs) == 0 {
			return fmt.Errorf("reporting.weekly_report.sensor_ids must not be empty")
		}
		if slices.Contains(reporting.WeeklyReport.SensorIDs, "") {
			return fmt.Errorf("reporting.weekly_report.sensor_ids must not contain empty values")
		}
		if reporting.WeeklyReport.Delivery.File.Enabled {
			path := reporting.WeeklyReport.Delivery.File.Path
			if path == "" {
				return fmt.Errorf("reporting.weekly_report.delivery.file.path must not be empty when file delivery is enabled")
			}
			if !filepath.IsAbs(path) {
				return fmt.Errorf("reporting.weekly_report.delivery.file.path must be an absolute path")
			}
			if slices.Contains(strings.Split(path, "/"), "..") {
				return fmt.Errorf("reporting.weekly_report.delivery.file.path must not contain path traversal segments")
			}
		}
	}

	return nil
}

func isKnownReportingProvider(name string) bool {
	switch name {
	case ReportingProviderGemini, ReportingProviderEcho:
		return true
	default:
		return false
	}
}

func isValidWeekday(day string) bool {
	switch strings.ToLower(day) {
	case "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday":
		return true
	default:
		return false
	}
}

// loopbackHost reports whether u's host is localhost or a loopback address,
// read as the broker rules read one: localhost in any case, a dotted-decimal
// IPv4 literal in 127.0.0.0/8, or the IPv6 literal ::1. Any other spelling,
// a trailing dot or a shortened IPv4 form included, is not loopback.
func loopbackHost(u *url.URL) bool {
	host := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		addr, ok := parseIPv6Literal(host)
		return ok && addr == netip.IPv6Loopback()
	}
	return strings.EqualFold(host, "localhost") || ipv4LiteralLoopback(host)
}
