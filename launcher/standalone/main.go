// Package main is a standalone daemon that runs WSD (Workload Service Daemon)
// and the TEE Server outside of the full container launcher.
//
// WSD exposes key-management endpoints on a Unix socket and calls the Key
// Protection Service (KPS) in-process via the Rust FFI.  The TEE Server
// exposes attestation endpoints on a second Unix socket and uses WSD as its
// KeyClaimsProvider so that /v1/keys:getEndorsement can embed per-key claims
// in attestation evidence.
//
// Workloads connect to the two sockets exactly as they would inside a
// Confidential Space VM:
//
//	WSD:        <socket-dir>/kmaserver.sock
//	TEE Server: <socket-dir>/teeserver.sock
//
// Usage:
//
//	go run ./launcher/standalone \
//	    -socket-dir /tmp/container_launcher \
//	    -tpm /dev/tpmrm0
//
// Pass -fake-verifier to replace the GCA/ITA verifier with an in-process stub
// so the binary can run on a machine without GCE metadata access.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/google/go-tpm-tools/agent"
	"github.com/google/go-tpm-tools/client"
	keymanager "github.com/google/go-tpm-tools/keymanager/km_common/proto"
	workloadservice "github.com/google/go-tpm-tools/keymanager/workload_service"
	"github.com/google/go-tpm-tools/launcher/internal/experiments"
	"github.com/google/go-tpm-tools/launcher/internal/logging"
	"github.com/google/go-tpm-tools/launcher/spec"
	"github.com/google/go-tpm-tools/launcher/teeserver"
	"github.com/google/go-tpm-tools/verifier/fake"
	"github.com/google/go-tpm/legacy/tpm2"
)

var (
	socketDir           = flag.String("socket-dir", "/tmp/container_launcher", "Directory in which Unix sockets are created")
	tpmPath             = flag.String("tpm", "/dev/tpmrm0", "Path to the TPM character device")
	useFakeVerifier     = flag.Bool("fake-verifier", false, "Use an in-process fake verifier instead of GCA/ITA (for local testing)")
	dummyTdxCcelQuote   = flag.Bool("dummy-tdx-ccel-quote", false, "Replace attestation quote with a dummy TdxCcelQuote (clients must not validate the quote)")
)

func main() {
	flag.Parse()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	logger := logging.SimpleLogger()
	defer logger.Close()

	if err := os.MkdirAll(*socketDir, 0o755); err != nil {
		log.Fatalf("create socket dir %s: %v", *socketDir, err)
	}

	tpm, err := tpm2.OpenTPM(*tpmPath)
	if err != nil {
		log.Fatalf("open TPM %s: %v", *tpmPath, err)
	}
	defer tpm.Close()

	attestAgent, err := agent.CreateAttestationAgent(
		tpm,
		client.GceAttestationKeyECC,
		nil, // verifier client — only needed for Attest(); AttestationEvidence() works without it
		nil, // principal token fetcher
		nil, // container-signature fetcher
		agent.Experiments{
			EnableAttestationEvidence: true,
			EnableDummyTdxCcelQuote:   *dummyTdxCcelQuote,
		},
		logger,
		nil, // device roots of trust
		nil, // signed image repos
	)
	if err != nil {
		log.Fatalf("create attestation agent: %v", err)
	}
	defer attestAgent.Close()

	// Build verifier clients.  With -fake-verifier both GCA and ITA are
	// replaced by the in-process stub so /v1/token works without a network.
	var attestClients teeserver.AttestClients
	if *useFakeVerifier {
		fc := fake.NewClient(nil)
		attestClients.GCA = fc
		attestClients.ITA = fc
	}

	launchSpec := spec.LaunchSpec{
		Experiments: experiments.Experiments{
			EnableKeyManager: true,
		},
	}

	// WSD: exposes /v1/keys:* endpoints and embeds KPS via Rust FFI.
	wsdServer, err := workloadservice.New(
		ctx,
		filepath.Join(*socketDir, "kmaserver.sock"),
		keymanager.KeyProtectionMechanism_KEY_PROTECTION_VM_EMULATED,
	)
	if err != nil {
		log.Fatalf("create WSD server: %v", err)
	}
	go wsdServer.Serve()
	defer wsdServer.Shutdown(ctx)
	logger.Info("WSD listening", "socket", filepath.Join(*socketDir, "kmaserver.sock"))

	// TEE Server: exposes /v1/token, /v1/evidence, /v1/keys:getEndorsement.
	// wsdServer satisfies the wsd.KeyClaimsProvider interface.
	teeServer, err := teeserver.New(
		ctx,
		filepath.Join(*socketDir, "teeserver.sock"),
		attestAgent,
		logger,
		launchSpec,
		attestClients,
		wsdServer,
	)
	if err != nil {
		log.Fatalf("create TEE server: %v", err)
	}
	go teeServer.Serve()
	defer teeServer.Shutdown(ctx)
	logger.Info("TEE server listening", "socket", filepath.Join(*socketDir, "teeserver.sock"))

	logger.Info("standalone WSD daemon running; send SIGINT or SIGTERM to stop")
	<-ctx.Done()
	logger.Info("shutting down")
}
