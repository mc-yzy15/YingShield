//go:build !linux

package main

import "errors"

func readModulePassphrase() ([]byte, error) {
	return nil, errors.New("terminal passphrase input is unavailable; supply --passphrase-file")
}
