// agentsign makes the release key for agent self-update and signs agent builds with it.
//
//	agentsign keygen <key-file>                                    writes the private key, prints the public key to compile in
//	agentsign sign <key-file> <binary> <version> <arch>            prints the sha256 and signature as JSON
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/fx/health-agent-go/update"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: agentsign keygen <key-file> | sign <key-file> <binary> <version> <arch>")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		if _, err := os.Stat(os.Args[2]); err == nil {
			fmt.Fprintln(os.Stderr, "refusing to overwrite an existing key file")
			os.Exit(1)
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		must(err)
		must(os.WriteFile(os.Args[2], []byte(base64.StdEncoding.EncodeToString(priv.Seed())), 0o600))
		fmt.Println(base64.StdEncoding.EncodeToString(pub))
	case "sign":
		if len(os.Args) != 6 {
			fmt.Fprintln(os.Stderr, "usage: agentsign sign <key-file> <binary> <version> <arch>")
			os.Exit(2)
		}
		raw, err := os.ReadFile(os.Args[2])
		must(err)
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		must(err)
		priv := ed25519.NewKeyFromSeed(seed)
		bin, err := os.ReadFile(os.Args[3])
		must(err)
		sum := sha256.Sum256(bin)
		sumHex := hex.EncodeToString(sum[:])
		sig := ed25519.Sign(priv, update.Message(os.Args[4], os.Args[5], sumHex))
		out, _ := json.Marshal(map[string]any{"version": os.Args[4], "arch": os.Args[5], "sha256": sumHex,
			"signature": base64.StdEncoding.EncodeToString(sig), "size": len(bin)})
		fmt.Println(string(out))
	default:
		os.Exit(2)
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
