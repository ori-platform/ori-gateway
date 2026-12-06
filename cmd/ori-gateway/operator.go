// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/ori-platform/ori-gateway/internal/operatorsocket"
)

// operatorRequestBound is how long the operator command waits for the
// gateway's answer: the server's read and write deadlines, with a margin.
const operatorRequestBound = 15 * time.Second

// The operator command's exit statuses.
const (
	operatorExitOK      = 0 // the gateway answered ok
	operatorExitRefused = 1 // the gateway answered a refusal
	operatorExitNoReply = 2 // no request was sent, or no answer was read
)

// runOperator is `ori-gateway operator`: it sends the one request read from
// stdin to the gateway's operator socket, gateway-operator-socket/v1, once it
// has verified the server under the account the operator names, and writes
// the answer to stdout as the gateway sent it. It reads no configuration and
// adds nothing to the request or the answer.
func runOperator(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("ori-gateway operator", flag.ContinueOnError)
	flags.SetOutput(stderr)
	stateDirectory := flags.String("state-directory", "", "the gateway's gateway.state_directory")
	gatewayUser := flags.String("gateway-user", "", "the user ID, or local account name, the gateway runs as")
	if err := flags.Parse(args); err != nil {
		return operatorExitNoReply
	}
	if *stateDirectory == "" || *gatewayUser == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: ori-gateway operator -state-directory DIR -gateway-user UID|NAME < request.json")
		return operatorExitNoReply
	}
	uid, err := operatorsocket.ResolveUID(*gatewayUser, "/etc/passwd")
	if err != nil {
		fmt.Fprintf(stderr, "ori-gateway operator: %v\n", err)
		return operatorExitNoReply
	}
	// The request is stdin's bytes before its first LF, or all of them.
	request, _ := operatorsocket.ReadRequest(stdin)
	if len(request) > operatorsocket.MaxRequestBytes {
		fmt.Fprintf(stderr, "ori-gateway operator: the request exceeds %d bytes\n", operatorsocket.MaxRequestBytes)
		return operatorExitNoReply
	}
	ctx, cancel := context.WithTimeout(context.Background(), operatorRequestBound)
	defer cancel()
	answer, err := operatorsocket.Request(ctx, filepath.Join(*stateDirectory, operatorsocket.SocketName), uid, request)
	if err != nil {
		fmt.Fprintf(stderr, "ori-gateway operator: %v\n", err)
		return operatorExitNoReply
	}
	if _, err := stdout.Write(append(answer, '\n')); err != nil {
		return operatorExitNoReply
	}
	var verdict struct {
		OK    *bool `json:"ok"`
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	switch {
	case json.Unmarshal(answer, &verdict) != nil || verdict.OK == nil:
		fmt.Fprintln(stderr, "ori-gateway operator: the answer is not one the gateway gives")
		return operatorExitNoReply
	case *verdict.OK:
		return operatorExitOK
	case verdict.Error != nil && verdict.Error.Code != "":
		return operatorExitRefused
	default:
		fmt.Fprintln(stderr, "ori-gateway operator: the answer is not one the gateway gives")
		return operatorExitNoReply
	}
}
