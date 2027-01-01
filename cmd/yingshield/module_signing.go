package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/mc-yzy15/YingShield/internal/modpkg"
	"github.com/mc-yzy15/YingShield/internal/modstate"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
	"github.com/mc-yzy15/YingShield/internal/modwire"
)

func runModuleSigning(command string, args []string, output io.Writer, verifier *modtrust.Verifier, clock modtrust.Clock) error {
	flags := flag.NewFlagSet("module "+command, flag.ContinueOnError)
	flags.SetOutput(output)
	flags.Usage = func() { fmt.Fprintln(output, moduleUsage) }
	input := flags.String("input", "", "unsigned JSON file")
	keyPath := flags.String("key", "", "PKCS#8 private key file (no default)")
	outputPath := flags.String("output", "", "new signed artifact file")
	passPath := flags.String("passphrase-file", "", "private file containing one passphrase line")
	var leafPath, intermediatePath, payloadDir string
	if command != "sign-revocation" {
		flags.StringVar(&leafPath, "leaf", "", "PEM or DER signing certificate")
		flags.StringVar(&intermediatePath, "intermediate", "", "PEM or DER intermediate certificate")
	}
	if command == "pack" {
		flags.StringVar(&payloadDir, "payload", "", "directory containing only module payload files")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return moduleCLIError(modtrust.Incompatible, moduleUsage)
	}
	if flags.NArg() != 0 || *input == "" || *keyPath == "" || *outputPath == "" ||
		command != "sign-revocation" && (leafPath == "" || intermediatePath == "") || command == "pack" && payloadDir == "" {
		return moduleCLIError(modtrust.Incompatible, moduleUsage)
	}
	if verifier.Status() != modtrust.Wired {
		return moduleCLIError(modtrust.SignerUntrusted, "module trust anchor is unwired")
	}
	limit := modtrust.MaxPolicyBytes
	if command == "pack" {
		limit = modpkg.MaxManifest
	} else if command == "sign-revocation" {
		limit = modtrust.MaxRevocationFile
	}
	raw, err := readSigningFile(*input, limit, false)
	if err != nil {
		return err
	}
	key, err := readModuleKey(*keyPath, *passPath)
	if err != nil {
		return err
	}
	var data []byte
	if command == "sign-revocation" {
		root, ok := key.(*mldsa.PrivateKey)
		if !ok {
			return moduleCLIError(modtrust.SignerUntrusted, "revocation requires the pinned ML-DSA-87 root key")
		}
		data, err = verifier.SignRevocation(raw, root, clock)
	} else {
		leaf, ok := key.(ed25519.PrivateKey)
		if !ok {
			return moduleCLIError(modtrust.SignerUntrusted, "module or policy signing requires an Ed25519 leaf key")
		}
		defer clear(leaf)
		chain, chainErr := readSigningChain(leafPath, intermediatePath)
		if chainErr != nil {
			return chainErr
		}
		if command == "sign-policy" {
			policy, signErr := verifier.SignPolicyDocument(raw, leaf, chain, clock)
			if signErr != nil {
				return signErr
			}
			data, err = modstate.EncodePolicy(policy)
		} else {
			data, err = packModule(raw, leaf, chain, payloadDir, verifier, clock)
		}
	}
	if err != nil {
		return err
	}
	if err := writeSignedArtifact(*outputPath, data); err != nil {
		return err
	}
	fmt.Fprintf(output, "wrote signed artifact %s\n", *outputPath)
	return nil
}

func readSigningFile(path string, limit int, secret bool) ([]byte, error) {
	file, err := openModuleInput(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if secret {
		info, err := file.Stat()
		if err != nil || info.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("private key and passphrase files must not be accessible to group or others")
		}
	}
	return limitedSigningRead(file, limit)
}

func limitedSigningRead(input io.Reader, limit int) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(input, int64(limit)+1))
	if err != nil {
		clear(data)
		return nil, err
	}
	if len(data) > limit {
		clear(data)
		return nil, moduleCLIError(modtrust.PackageLimitExceeded, "signing input exceeds its size limit")
	}
	return data, nil
}

func readSigningChain(leaf, intermediate string) (modtrust.Chain, error) {
	read := func(path string) ([]byte, error) {
		data, err := readSigningFile(path, 2*modtrust.MaxCertificate, false)
		if err != nil {
			return nil, err
		}
		if block, rest := pem.Decode(data); block != nil {
			if block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
				return nil, moduleCLIError(modtrust.ContentMismatch, "expected a single certificate per file")
			}
			data = block.Bytes
		}
		return data, nil
	}
	leafDER, err := read(leaf)
	if err != nil {
		return modtrust.Chain{}, err
	}
	intermediateDER, err := read(intermediate)
	return modtrust.Chain{LeafDER: leafDER, IntermediateDER: intermediateDER}, err
}

func packModule(raw []byte, key ed25519.PrivateKey, chain modtrust.Chain, dir string, verifier *modtrust.Verifier, clock modtrust.Clock) ([]byte, error) {
	var manifest modpkg.Manifest
	if !modwire.Decode(raw, &manifest) {
		return nil, moduleCLIError(modtrust.ContentMismatch, "invalid manifest JSON")
	}
	payload := make(map[string][]byte)
	remaining := modpkg.MaxUnpacked
	if err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == filepath.Clean(dir) && !entry.IsDir() {
			return moduleCLIError(modtrust.ContentMismatch, "payload must be a directory")
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return moduleCLIError(modtrust.ContentMismatch, "payload contains a nonregular file")
		}
		if len(payload) >= modpkg.MaxFiles {
			return moduleCLIError(modtrust.PackageLimitExceeded, "too many payload files")
		}
		name, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		data, err := readSigningFile(path, remaining, false)
		if err != nil {
			return err
		}
		remaining -= len(data)
		payload[filepath.ToSlash(name)] = data
		return nil
	}); err != nil {
		return nil, err
	}
	prepared, err := modpkg.PrepareManifest(manifest, chain, payload)
	if err != nil {
		return nil, err
	}
	signature, err := modtrust.SignManifest(prepared, key)
	if err != nil {
		return nil, err
	}
	if _, err := verifier.VerifyManifest(prepared, signature, chain, clock); err != nil {
		return nil, err
	}
	return modpkg.Pack(prepared, signature, chain, payload)
}

func writeSignedArtifact(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}
