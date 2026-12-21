// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// The load rules of gateway-config/v2 Broker connection, in the order the
// contract judges them. A configuration is refused for the first it breaks.
const (
	RuleUnknownGatewayKey      = "unknown_gateway_key"
	RuleWrongType              = "wrong_type"
	RuleCredentialsInEndpoint  = "credentials_in_endpoint"
	RuleMalformedEndpoint      = "malformed_endpoint"
	RuleMalformedUsername      = "malformed_username"
	RuleCredentialsIncomplete  = "credentials_incomplete"
	RuleMalformedPasswordEnv   = "malformed_password_env"
	RulePasswordEnvShared      = "password_env_shared"
	RulePlaintextToRemote      = "plaintext_to_remote"
	RuleAnonymousToRemote      = "anonymous_to_remote"
	RuleCAWithoutTLS           = "ca_without_tls"
	RuleMalformedCAPath        = "malformed_ca_path"
	RuleMalformedBrokerPosture = "malformed_broker_posture"
	// RuleAuthDisabled refuses gateway.auth.enabled: false (gateway-config/v3
	// gateway.auth): no deployment runs with authentication disabled.
	RuleAuthDisabled = "auth_disabled"
)

// MaxBrokerCredentialBytes is the MQTT limit on a CONNECT user name and
// password.
const MaxBrokerCredentialBytes = 65535

// BrokerRuleError refuses a configuration under one Broker connection load
// rule. Its text names the rule and the key, never a value: the supplied
// broker_url may carry credentials, and nothing of it is repeated.
type BrokerRuleError struct {
	Rule   string
	detail string
}

func (e *BrokerRuleError) Error() string {
	return fmt.Sprintf("gateway broker connection refused (%s): %s", e.Rule, e.detail)
}

func brokerRefusal(rule, detail string) error {
	return &BrokerRuleError{Rule: rule, detail: detail}
}

// BrokerEndpoint is a broker_url that parsed. It carries no credentials, so
// its fields may be shown.
type BrokerEndpoint struct {
	Scheme string
	// Host is as written, without IPv6 brackets and not canonicalised.
	Host     string
	Port     int
	Loopback bool
}

// TLS reports whether the endpoint's scheme is TLS.
func (e BrokerEndpoint) TLS() bool { return e.Scheme == "mqtts" }

// String is scheme://host:port, bracketing an IPv6 host.
func (e BrokerEndpoint) String() string {
	host := e.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return e.Scheme + "://" + host + ":" + strconv.Itoa(e.Port)
}

// GatewayTLSConfig is gateway.tls: the trust for the broker connection.
type GatewayTLSConfig struct {
	CACertFile string `yaml:"ca_certfile"`
}

// gatewayKeys are the keys gateway-config/v2 defines in the gateway section and
// in each section nested in it.
var gatewayKeys = map[string]map[string]bool{
	"": {
		"broker_url": true, "broker_username": true, "broker_password_env": true,
		"device_ids": true, "heartbeat_interval_s": true, "state_directory": true,
		"auth": true, "encryption": true, "custody": true, "tls": true,
		"broker_posture": true,
	},
	"auth":       {"enabled": true, "devices": true},
	"encryption": {"enabled": true},
	"custody":    {"secret_env": true},
	"tls":        {"ca_certfile": true},
	"broker_posture": {
		"anonymous_access": true, "require_credentials": true, "acl_policy": true,
	},
}

// gatewayStringKeys are the keys rule wrong_type requires to be strings, by
// section ("" is the gateway section itself).
var gatewayStringKeys = map[string][]string{
	"":        {"broker_url", "broker_username", "broker_password_env"},
	"custody": {"secret_env"},
	"tls":     {"ca_certfile"},
}

var gatewaySections = []string{"auth", "encryption", "custody", "tls", "broker_posture"}

// checkGatewayShape applies rules unknown_gateway_key and wrong_type to the
// gateway section as written, before it is decoded: decoding would coerce a
// number into a string and drop an unknown key without saying so. A file
// without a mapping at its top or a gateway section is left to the decoder.
func checkGatewayShape(doc *yaml.Node) error {
	gateway := mappingValue(documentRoot(doc), "gateway")
	if gateway == nil || resolveAlias(gateway).Kind != yaml.MappingNode {
		return nil
	}
	gateway = resolveAlias(gateway)
	// Rule 1 over the whole section first, so it is named before any type.
	if err := checkKnownKeys(gateway, ""); err != nil {
		return err
	}
	for _, section := range gatewaySections {
		value := mappingValue(gateway, section)
		if value == nil {
			continue
		}
		if value = resolveAlias(value); value.Kind == yaml.MappingNode {
			if err := checkKnownKeys(value, section); err != nil {
				return err
			}
		}
	}
	if err := checkDeviceEntriesShape(gatewayAuthMapping(gateway), RuleUnknownGatewayKey); err != nil {
		return err
	}
	for _, key := range gatewayStringKeys[""] {
		if err := checkStringNode(mappingValue(gateway, key), "gateway."+key); err != nil {
			return err
		}
	}
	for _, section := range gatewaySections {
		value := mappingValue(gateway, section)
		if value == nil {
			continue
		}
		if value = resolveAlias(value); value.Kind != yaml.MappingNode {
			return brokerRefusal(RuleWrongType, "gateway."+section+" must be a mapping")
		}
		for _, key := range gatewayStringKeys[section] {
			if err := checkStringNode(mappingValue(value, key), "gateway."+section+"."+key); err != nil {
				return err
			}
		}
	}
	if err := checkDeviceEntriesShape(gatewayAuthMapping(gateway), RuleWrongType); err != nil {
		return err
	}
	return checkAuthEnabled(mappingValue(gateway, "auth"))
}

// gatewayAuthMapping is the gateway.auth mapping, or nil when it is absent or
// not a mapping.
func gatewayAuthMapping(gateway *yaml.Node) *yaml.Node {
	auth := resolveAlias(mappingValue(gateway, "auth"))
	if auth == nil || auth.Kind != yaml.MappingNode {
		return nil
	}
	return auth
}

// checkAuthEnabled applies gateway-config/v3 gateway.auth: enabled, where
// written, is a boolean (wrong_type, null included) and is not false
// (auth_disabled). Absent, its default true applies. auth is a mapping or
// absent, as checkGatewayShape has already judged.
func checkAuthEnabled(auth *yaml.Node) error {
	enabled := resolveAlias(mappingValue(auth, "enabled"))
	if enabled == nil {
		return nil
	}
	if enabled.Kind != yaml.ScalarNode || enabled.ShortTag() != "!!bool" {
		return brokerRefusal(RuleWrongType, "gateway.auth.enabled must be a boolean")
	}
	var value bool
	if err := enabled.Decode(&value); err != nil {
		return brokerRefusal(RuleWrongType, "gateway.auth.enabled must be a boolean")
	}
	if !value {
		return brokerRefusal(RuleAuthDisabled, "gateway.auth.enabled is false; the gateway never runs with authentication disabled")
	}
	return nil
}

func checkKnownKeys(mapping *yaml.Node, section string) error {
	allowed := gatewayKeys[section]
	name := "gateway"
	if section != "" {
		name += "." + section
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		key := resolveAlias(mapping.Content[i])
		if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" || !allowed[key.Value] {
			// The key is not repeated: an unknown key may hold a credential.
			return brokerRefusal(RuleUnknownGatewayKey, name+" holds a key this version does not define")
		}
	}
	return nil
}

func checkStringNode(value *yaml.Node, key string) error {
	if value == nil {
		return nil
	}
	value = resolveAlias(value)
	if value.Kind != yaml.ScalarNode || value.ShortTag() != "!!str" {
		return brokerRefusal(RuleWrongType, key+" must be a string")
	}
	return nil
}

func documentRoot(doc *yaml.Node) *yaml.Node {
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		return resolveAlias(doc.Content[0])
	}
	return resolveAlias(doc)
}

// mappingValue returns the value under key in a mapping node, or nil, as the
// decoder reads it: a key written in the mapping wins, then the mappings its
// merge keys ("<<") supply, in order. The value judged is the value decoded.
// It runs before the decoder's own alias guards, so each mapping is visited at
// most once per lookup: a merge that contains itself ends, and nested merges
// cost no more than the nodes they hold.
func mappingValue(mapping *yaml.Node, key string) *yaml.Node {
	return mergedValue(mapping, key, map[*yaml.Node]bool{})
}

func mergedValue(mapping *yaml.Node, key string, visited map[*yaml.Node]bool) *yaml.Node {
	mapping = resolveAlias(mapping)
	if mapping == nil || mapping.Kind != yaml.MappingNode || visited[mapping] {
		return nil
	}
	visited[mapping] = true
	var merges []*yaml.Node
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		k := resolveAlias(mapping.Content[i])
		if k.Kind != yaml.ScalarNode {
			continue
		}
		if k.ShortTag() == "!!merge" {
			merges = append(merges, mapping.Content[i+1])
			continue
		}
		if k.Value == key {
			return mapping.Content[i+1]
		}
	}
	for _, merge := range merges {
		merge = resolveAlias(merge)
		sources := []*yaml.Node{merge}
		if merge.Kind == yaml.SequenceNode {
			sources = merge.Content
		}
		for _, source := range sources {
			if value := mergedValue(source, key, visited); value != nil {
				return value
			}
		}
	}
	return nil
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	return n
}

// SecretKey is one secret key of rule password_env_shared and the variable
// name it holds: written, trimmed, or its default.
type SecretKey struct {
	Key string
	Env string
}

// secretNames gives the name each secret key of rule password_env_shared
// holds, read from the document as written: its string, trimmed, or its
// default when absent or written empty. A key whose value is not a string,
// like an absent key with no default, names nothing, and is left out; no
// value is coerced to a name (gateway-config/v3 Broker connection). Each
// counts whether or not its section is enabled.
func secretNames(doc *yaml.Node) []SecretKey {
	keys := []struct {
		key, fallback string
		path          []string
	}{
		{"gateway.custody.secret_env", "", []string{"gateway", "custody", "secret_env"}},
		{"evidence.secret_env", "", []string{"evidence", "secret_env"}},
		{"provider.cloud_llm.api_key_env", "", []string{"provider", "cloud_llm", "api_key_env"}},
		{"reporting.gemini.api_key_env", "", []string{"reporting", "gemini", "api_key_env"}},
		{"cloud_hop.secret_env", "", []string{"cloud_hop", "secret_env"}},
		{"webhook_bridge.runtime_token_env", DefaultWebhookBridgeRuntimeTokenEnv, []string{"webhook_bridge", "runtime_token_env"}},
		{"webhook_bridge.hmac_secret_env", DefaultWebhookBridgeHMACSecretEnv, []string{"webhook_bridge", "hmac_secret_env"}},
		{"alert_delivery.secret_env", "", []string{"alert_delivery", "secret_env"}},
	}
	out := deviceSecretNames(doc)
	for _, k := range keys {
		if env := writtenName(doc, k.fallback, k.path...); env != "" {
			out = append(out, SecretKey{Key: k.key, Env: env})
		}
	}
	return out
}

// AlertDeliveryCredentialEnvs are the credential names alert_delivery rule 8
// compares alert_delivery.secret_env against, each as SecretKeys holds it.
func (c Config) AlertDeliveryCredentialEnvs() []string {
	var envs []string
	for _, k := range c.SecretKeys {
		if isDeviceSecretKey(k.Key) {
			envs = append(envs, k.Env)
		}
	}
	return append(envs, c.SecretEnv("gateway.custody.secret_env"), c.SecretEnv("evidence.secret_env"))
}

// SecretEnv is the variable name the secret key holds in SecretKeys, or ""
// when it names nothing.
func (c Config) SecretEnv(key string) string {
	for _, k := range c.SecretKeys {
		if k.Key == key {
			return k.Env
		}
	}
	return ""
}

var passwordEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// brokerConnection is the Broker connection section once its load rules hold.
type brokerConnection struct {
	endpoint    BrokerEndpoint
	url         string
	username    string
	passwordEnv string
	caCertFile  string
}

// validateBrokerConnection applies load rules credentials_in_endpoint to
// malformed_ca_path, in order, to the gateway section as decoded. The first
// two rules have been applied to the section as written. secrets are the names
// rule password_env_shared compares against.
func validateBrokerConnection(g fileGatewayConfig, secrets []SecretKey) (brokerConnection, error) {
	url := strings.TrimSpace(g.BrokerURL)
	username := g.BrokerUsername
	passwordEnv := strings.TrimSpace(g.BrokerPasswordEnv)
	caCertFile := strings.TrimSpace(g.TLS.CACertFile)

	if strings.Contains(url, "@") {
		return brokerConnection{}, brokerRefusal(RuleCredentialsInEndpoint, "gateway.broker_url must carry no credentials; use broker_username and broker_password_env")
	}
	endpoint, ok := parseBrokerEndpoint(url)
	if !ok {
		return brokerConnection{}, brokerRefusal(RuleMalformedEndpoint, "gateway.broker_url must be scheme://host:port with scheme tcp, mqtt or mqtts")
	}
	if username != "" && !validBrokerUsername(username) {
		return brokerConnection{}, brokerRefusal(RuleMalformedUsername, "gateway.broker_username must hold no control character, not be whitespace alone, and be at most 65535 bytes")
	}
	if (username == "") != (passwordEnv == "") {
		return brokerConnection{}, brokerRefusal(RuleCredentialsIncomplete, "gateway.broker_username and gateway.broker_password_env are set together or not at all")
	}
	if passwordEnv != "" && !passwordEnvName.MatchString(passwordEnv) {
		return brokerConnection{}, brokerRefusal(RuleMalformedPasswordEnv, "gateway.broker_password_env must be an environment variable name")
	}
	if passwordEnv != "" {
		for _, secret := range secrets {
			if secret.Env == passwordEnv {
				return brokerConnection{}, brokerRefusal(RulePasswordEnvShared, "gateway.broker_password_env names the same variable as "+secret.Key)
			}
		}
	}
	if !endpoint.TLS() && !endpoint.Loopback {
		return brokerConnection{}, brokerRefusal(RulePlaintextToRemote, "a broker on another host is reached only over mqtts")
	}
	if username == "" && !endpoint.Loopback {
		return brokerConnection{}, brokerRefusal(RuleAnonymousToRemote, "a broker on another host is reached only with broker_username and broker_password_env")
	}
	if caCertFile != "" && !endpoint.TLS() {
		return brokerConnection{}, brokerRefusal(RuleCAWithoutTLS, "gateway.tls.ca_certfile is set for a broker_url that does not use mqtts")
	}
	if caCertFile != "" && (!filepath.IsAbs(caCertFile) || filepath.Clean(caCertFile) != caCertFile || caCertFile == "/") {
		return brokerConnection{}, brokerRefusal(RuleMalformedCAPath, "gateway.tls.ca_certfile must be an absolute, clean path to a file")
	}
	return brokerConnection{endpoint: endpoint, url: url, username: username, passwordEnv: passwordEnv, caCertFile: caCertFile}, nil
}

// validBrokerUsername reports whether a present user name holds no control
// character (U+0000 to U+001F, U+007F to U+009F), is not whitespace alone, and
// fits the MQTT limit.
func validBrokerUsername(username string) bool {
	if len(username) > MaxBrokerCredentialBytes || !utf8.ValidString(username) {
		return false
	}
	if strings.TrimSpace(username) == "" {
		return false
	}
	for _, r := range username {
		if r <= 0x1F || (r >= 0x7F && r <= 0x9F) {
			return false
		}
	}
	return true
}

// parseBrokerEndpoint parses broker_url under rule malformed_endpoint:
// exactly scheme://host:port, nothing after the port.
func parseBrokerEndpoint(url string) (BrokerEndpoint, bool) {
	scheme, rest, found := strings.Cut(url, "://")
	if !found || (scheme != "tcp" && scheme != "mqtt" && scheme != "mqtts") {
		return BrokerEndpoint{}, false
	}
	var host, port string
	var loopback bool
	if strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return BrokerEndpoint{}, false
		}
		host = rest[1:end]
		after := rest[end+1:]
		if !strings.HasPrefix(after, ":") {
			return BrokerEndpoint{}, false
		}
		port = after[1:]
		addr, ok := parseIPv6Literal(host)
		if !ok {
			return BrokerEndpoint{}, false
		}
		loopback = addr == netip.IPv6Loopback()
	} else {
		var ok bool
		host, port, ok = strings.Cut(rest, ":")
		if !ok || !validBrokerHostName(host) {
			return BrokerEndpoint{}, false
		}
		loopback = strings.EqualFold(host, "localhost") || ipv4LiteralLoopback(host)
	}
	portNumber, ok := parseBrokerPort(port)
	if !ok {
		return BrokerEndpoint{}, false
	}
	return BrokerEndpoint{Scheme: scheme, Host: host, Port: portNumber, Loopback: loopback}, true
}

// parseIPv6Literal accepts a valid IPv6 address with no zone identifier, whose
// embedded IPv4 part, if any, has no leading zero in an octet.
func parseIPv6Literal(host string) (netip.Addr, bool) {
	if host == "" || strings.ContainsAny(host, "%[]") || !strings.Contains(host, ":") {
		return netip.Addr{}, false
	}
	if dot := strings.LastIndexByte(host, ':'); strings.Contains(host[dot+1:], ".") {
		if _, ok := parseIPv4Literal(host[dot+1:]); !ok {
			return netip.Addr{}, false
		}
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is6() || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr, true
}

// validBrokerHostName is the contract's name form: dot-separated labels of 1
// to 63 ASCII letters, digits and '-', neither beginning nor ending with '-',
// at most 253 characters, no trailing dot.
func validBrokerHostName(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// parseIPv4Literal reads exactly four decimal octets of ASCII digits, each
// from 0 to 255 with no leading zero, separated by single dots.
func parseIPv4Literal(s string) ([4]byte, bool) {
	var out [4]byte
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return out, false
	}
	for i, part := range parts {
		if len(part) == 0 || len(part) > 3 || (len(part) > 1 && part[0] == '0') {
			return out, false
		}
		n := 0
		for j := 0; j < len(part); j++ {
			if part[j] < '0' || part[j] > '9' {
				return out, false
			}
			n = n*10 + int(part[j]-'0')
		}
		if n > 255 {
			return out, false
		}
		out[i] = byte(n)
	}
	return out, true
}

func ipv4LiteralLoopback(host string) bool {
	octets, ok := parseIPv4Literal(host)
	return ok && octets[0] == 127
}

// parseBrokerPort reads one to five ASCII digits, no leading zero, 1 to 65535.
func parseBrokerPort(port string) (int, bool) {
	if len(port) == 0 || len(port) > 5 || port[0] == '0' {
		return 0, false
	}
	n := 0
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return 0, false
		}
		n = n*10 + int(port[i]-'0')
	}
	if n > 65535 {
		return 0, false
	}
	return n, true
}

// The values gateway-config/v2 gateway.broker_posture admits.
const (
	BrokerPostureUnknown             = "unknown"
	BrokerAnonymousAccessDisabled    = "disabled"
	BrokerACLPolicyPerDeviceRequired = "per_device_required"
)

// BrokerPosture is gateway.broker_posture: the operator's attestation, from
// commissioning, of the broker's posture for outbound evidence. The gateway
// asserts it by loading it and does not verify it: no value here changes what
// the gateway does, and nothing reads it to enforce or skip anything.
type BrokerPosture struct {
	AnonymousAccess    string
	RequireCredentials bool
	ACLPolicy          string
}

// defaultBrokerPosture is the posture in force when the block, or a key of
// it, is absent.
func defaultBrokerPosture() BrokerPosture {
	return BrokerPosture{AnonymousAccess: BrokerPostureUnknown, ACLPolicy: BrokerPostureUnknown}
}

// readBrokerPosture judges gateway.broker_posture as written under rule
// malformed_broker_posture and returns the values in force. Rules
// unknown_gateway_key and wrong_type have been applied to the section; the
// caller names this rule's refusal only after every earlier load rule holds.
// Strings are compared exactly and never trimmed, and an empty string or null
// is outside every set. The refusal names the key, never the value.
func readBrokerPosture(doc *yaml.Node) (BrokerPosture, error) {
	posture := defaultBrokerPosture()
	section := resolveAlias(mappingValue(resolveAlias(mappingValue(documentRoot(doc), "gateway")), "broker_posture"))
	if section == nil || section.Kind != yaml.MappingNode {
		return posture, nil
	}
	malformed := func(key, want string) error {
		return brokerRefusal(RuleMalformedBrokerPosture, "gateway.broker_posture."+key+" must be "+want)
	}
	if value := resolveAlias(mappingValue(section, "anonymous_access")); value != nil {
		if !postureString(value, BrokerPostureUnknown, BrokerAnonymousAccessDisabled) {
			return BrokerPosture{}, malformed("anonymous_access", "unknown or disabled")
		}
		posture.AnonymousAccess = value.Value
	}
	if value := resolveAlias(mappingValue(section, "require_credentials")); value != nil {
		// A mapping or sequence tagged !!bool does not decode as one.
		var b bool
		if value.ShortTag() != "!!bool" || value.Decode(&b) != nil {
			return BrokerPosture{}, malformed("require_credentials", "a boolean")
		}
		posture.RequireCredentials = b
	}
	if value := resolveAlias(mappingValue(section, "acl_policy")); value != nil {
		if !postureString(value, BrokerPostureUnknown, BrokerACLPolicyPerDeviceRequired) {
			return BrokerPosture{}, malformed("acl_policy", "unknown or per_device_required")
		}
		posture.ACLPolicy = value.Value
	}
	return posture, nil
}

// postureString reports whether a value is a string exactly one of allowed.
// A mapping or sequence holds no Value, so none is one, whatever its tag.
func postureString(value *yaml.Node, allowed ...string) bool {
	return value.ShortTag() == "!!str" && slices.Contains(allowed, value.Value)
}

// yamlLine is the position a parser or decoder message starts with.
var yamlLine = regexp.MustCompile(`^(?:yaml: )?line ([0-9]+):`)

// yamlFailure refuses a file the parser or decoder could not read, naming only
// the lines its messages start with. Their text is never repeated: it can quote
// any value or key in the file, a credential-bearing broker_url included.
func yamlFailure(err error) error {
	messages := []string{err.Error()}
	if typeErr, ok := errors.AsType[*yaml.TypeError](err); ok {
		messages = typeErr.Errors
	}
	var lines []string
	for _, message := range messages {
		if m := yamlLine.FindStringSubmatch(message); m != nil && !slices.Contains(lines, m[1]) {
			lines = append(lines, m[1])
		}
	}
	if len(lines) == 0 {
		return errors.New("not a valid configuration document")
	}
	return fmt.Errorf("not a valid configuration document (line %s)", strings.Join(lines, ", "))
}

// checkGatewayDuplicates refuses a key the gateway section, or a section
// nested in it, repeats: the contract refuses it when the file is parsed,
// before any load rule. The refusal names the line, never the key.
func checkGatewayDuplicates(doc *yaml.Node) error {
	gateway := resolveAlias(mappingValue(documentRoot(doc), "gateway"))
	if gateway == nil || gateway.Kind != yaml.MappingNode {
		return nil
	}
	sections := []*yaml.Node{gateway}
	for _, name := range gatewaySections {
		if section := resolveAlias(mappingValue(gateway, name)); section != nil && section.Kind == yaml.MappingNode {
			sections = append(sections, section)
		}
	}
	for _, section := range sections {
		seen := map[[3]string]bool{}
		for i := 0; i+1 < len(section.Content); i += 2 {
			key := resolveAlias(section.Content[i])
			id := [3]string{strconv.Itoa(int(key.Kind)), key.ShortTag(), key.Value}
			if key.Kind != yaml.ScalarNode {
				// A key that is not a scalar is no key this file defines;
				// rule unknown_gateway_key refuses it.
				continue
			}
			if seen[id] {
				return fmt.Errorf("the gateway section repeats a key (line %d)", section.Content[i].Line)
			}
			seen[id] = true
		}
	}
	return nil
}
