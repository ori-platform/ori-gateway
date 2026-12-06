// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/ori-platform/ori-gateway/internal/operatorsocket"
)

// evidenceRequestBound is how long an evidence command waits for the
// gateway's answer: the server's read and write deadlines, with a margin.
const evidenceRequestBound = 15 * time.Second

// The evidence commands' exit statuses.
const (
	evidenceExitOK      = 0 // the gateway answered ok
	evidenceExitRefused = 1 // the gateway answered a refusal
	evidenceExitNoReply = 2 // nothing was sent, or no answer was read
)

const evidenceUsage = `usage: ori-gateway evidence <command> --gateway-user UID|NAME (--state-directory DIR | --socket PATH) [flags]

commands, each one request on the gateway's operator socket (gateway-operator-socket/v1):
  incidents          list incidents, four a page; give the --after-* flags the previous page's next
  incident-members   list an incident's member digests from --start, 128 a page
  acknowledge        acknowledge an incident

an incident is named by --device-id, --anchor-epoch-id (empty for none),
--artifact-type, --refusal-status and --reason, exactly as a listing reports it`

// onceFlag is a flag that may be given once.
type onceFlag struct {
	value string
	set   bool
}

func (f *onceFlag) String() string { return f.value }

func (f *onceFlag) Set(value string) error {
	if f.set {
		return errors.New("given more than once")
	}
	if !utf8.ValidString(value) {
		return errors.New("not UTF-8")
	}
	f.value, f.set = value, true
	return nil
}

// keyFlags are the five flags that name an incident, each with prefix.
type keyFlags struct {
	prefix                                                       string
	deviceID, anchorEpochID, artifactType, refusalStatus, reason onceFlag
}

func (k *keyFlags) register(flags *flag.FlagSet, prefix, what string) {
	k.prefix = prefix
	flags.Var(&k.deviceID, prefix+"device-id", what+"'s device_id")
	flags.Var(&k.anchorEpochID, prefix+"anchor-epoch-id", what+"'s anchor_epoch_id, empty for none")
	flags.Var(&k.artifactType, prefix+"artifact-type", what+"'s artifact_type")
	flags.Var(&k.refusalStatus, prefix+"refusal-status", what+"'s refusal_status")
	flags.Var(&k.reason, prefix+"reason", what+"'s reason")
}

func (k *keyFlags) anySet() bool {
	return k.deviceID.set || k.anchorEpochID.set || k.artifactType.set || k.refusalStatus.set || k.reason.set
}

// key returns the key the flags name; every one of them is required, and
// only --anchor-epoch-id may be empty.
func (k *keyFlags) key() (operatorsocket.Key, error) {
	for _, f := range []struct {
		name string
		flag *onceFlag
	}{{"device-id", &k.deviceID}, {"anchor-epoch-id", &k.anchorEpochID}, {"artifact-type", &k.artifactType}, {"refusal-status", &k.refusalStatus}, {"reason", &k.reason}} {
		if !f.flag.set {
			return operatorsocket.Key{}, fmt.Errorf("--%s%s is required", k.prefix, f.name)
		}
		if f.flag.value == "" && f.name != "anchor-epoch-id" {
			return operatorsocket.Key{}, fmt.Errorf("--%s%s is empty", k.prefix, f.name)
		}
	}
	status, err := strconv.Atoi(k.refusalStatus.value)
	if err != nil {
		return operatorsocket.Key{}, fmt.Errorf("--%srefusal-status is not a number", k.prefix)
	}
	return operatorsocket.Key{
		DeviceID: k.deviceID.value, AnchorEpochID: k.anchorEpochID.value, ArtifactType: k.artifactType.value,
		RefusalStatus: status, Reason: k.reason.value,
	}, nil
}

// runEvidence is `ori-gateway evidence <command>`: it builds the one request
// its flags name, refuses it unsent if the gateway's grammar would, verifies
// the server under the account the operator names, sends it, and writes the
// answer to stdout as the gateway sent it. It reads no configuration.
func runEvidence(args []string, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "ori-gateway evidence: "+format+"; nothing was sent\n", a...)
		return evidenceExitNoReply
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, evidenceUsage)
		return evidenceExitNoReply
	}
	command := args[0]
	flags := flag.NewFlagSet("ori-gateway evidence "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var stateDirectory, socket, gatewayUser, start onceFlag
	flags.Var(&stateDirectory, "state-directory", "the gateway's gateway.state_directory")
	flags.Var(&socket, "socket", "the operator socket's path, in place of --state-directory")
	flags.Var(&gatewayUser, "gateway-user", "the user ID, or local account name, the gateway runs as")
	var incident, after keyFlags
	switch command {
	case "incidents":
		after.register(flags, "after-", "the previous page's next")
	case "incident-members":
		incident.register(flags, "", "the incident")
		flags.Var(&start, "start", "the index of the first member to list (default 0)")
	case "acknowledge":
		incident.register(flags, "", "the incident")
	default:
		fmt.Fprintln(stderr, evidenceUsage)
		return evidenceExitNoReply
	}
	if err := flags.Parse(args[1:]); err != nil {
		return evidenceExitNoReply
	}
	if flags.NArg() != 0 {
		return fail("unexpected argument %q", flags.Arg(0))
	}
	if !gatewayUser.set || gatewayUser.value == "" {
		return fail("--gateway-user is required")
	}
	if stateDirectory.set == socket.set || (stateDirectory.value == "" && socket.value == "") {
		return fail("give one of --state-directory and --socket")
	}
	path := socket.value
	if stateDirectory.set {
		path = filepath.Join(stateDirectory.value, operatorsocket.SocketName)
	}

	var request any
	var sentKey *operatorsocket.Key // the incident an answer must name
	switch command {
	case "incidents":
		var next *operatorsocket.Key
		if after.anySet() {
			key, err := after.key()
			if err != nil {
				return fail("%v", err)
			}
			next = &key
		}
		request = struct {
			Operation string              `json:"operation"`
			After     *operatorsocket.Key `json:"after"`
		}{"incidents", next}
	case "incident-members":
		key, err := incident.key()
		if err != nil {
			return fail("%v", err)
		}
		index := 0
		if start.set {
			if index, err = strconv.Atoi(start.value); err != nil {
				return fail("--start is not a number")
			}
		}
		request = struct {
			Operation string             `json:"operation"`
			Incident  operatorsocket.Key `json:"incident"`
			Start     int                `json:"start"`
		}{"incident_members", key, index}
		sentKey = &key
	case "acknowledge":
		key, err := incident.key()
		if err != nil {
			return fail("%v", err)
		}
		request = struct {
			Operation string             `json:"operation"`
			Incident  operatorsocket.Key `json:"incident"`
		}{"acknowledge", key}
		sentKey = &key
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return fail("encode the request: %v", err)
	}
	if err := operatorsocket.CheckRequest(raw); err != nil {
		return fail("the gateway would refuse the request: %v", err)
	}
	uid, err := operatorsocket.ResolveUID(gatewayUser.value, "/etc/passwd")
	if err != nil {
		return fail("%v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), evidenceRequestBound)
	defer cancel()
	answer, err := operatorsocket.Request(ctx, path, uid, raw)
	if err != nil {
		fmt.Fprintf(stderr, "ori-gateway evidence: %v\n", err)
		return evidenceExitNoReply
	}
	if _, err := stdout.Write(append(answer, '\n')); err != nil {
		return evidenceExitNoReply
	}
	if code := evidenceVerdict(answer, sentKey); code != evidenceExitNoReply {
		return code
	}
	fmt.Fprintln(stderr, "ori-gateway evidence: the answer is not one the gateway gives")
	return evidenceExitNoReply
}

// evidenceCodes are the contract's closed list of error codes.
var evidenceCodes = map[string]bool{
	operatorsocket.CodePayloadTooLarge: true, operatorsocket.CodeInvalidArguments: true,
	operatorsocket.CodeUnauthenticated: true, operatorsocket.CodeStopping: true,
	operatorsocket.CodeStoreUnavailable: true, operatorsocket.CodeUnknownIncident: true,
	operatorsocket.CodeInternalError: true,
}

// evidenceVerdict is the exit status an answer earns: ok only for a success
// of exactly the contract's form whose result is an object and, for a request
// that named an incident, names that incident; refused only for a refusal of
// exactly the contract's form with a code from its closed list. Anything else
// is not an answer the gateway gives.
func evidenceVerdict(answer []byte, sent *operatorsocket.Key) int {
	var members map[string]json.RawMessage
	if json.Unmarshal(answer, &members) != nil || len(members) != 3 || string(members["schema_version"]) != "1" {
		return evidenceExitNoReply
	}
	switch string(members["ok"]) {
	case "true":
		var result map[string]json.RawMessage
		if json.Unmarshal(members["result"], &result) != nil || result == nil {
			return evidenceExitNoReply
		}
		if sent != nil {
			var named struct {
				operatorsocket.Key
			}
			if json.Unmarshal(result["incident"], &named) != nil || named.Key != *sent {
				return evidenceExitNoReply
			}
		}
		return evidenceExitOK
	case "false":
		var refusal struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal(members["error"], &refusal) != nil || !evidenceCodes[refusal.Code] {
			return evidenceExitNoReply
		}
		return evidenceExitRefused
	}
	return evidenceExitNoReply
}
