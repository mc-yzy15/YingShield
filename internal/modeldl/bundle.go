package modeldl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const DefaultDir = "/var/lib/yingshield/models"
const managedBundle = "classifier"

type BundleStatus struct {
	Ready     bool   `json:"ready"`
	ModelPath string `json:"model_path"`
	VocabPath string `json:"vocab_path"`
}

func Directory(dir string) string {
	if override := os.Getenv("YINGSHIELD_LOCAL_MODEL_DIR"); override != "" {
		return override
	}
	if dir == "" {
		return DefaultDir
	}
	return dir
}

func ClassifierStatus(dir string) (BundleStatus, error) {
	dir = Directory(dir)
	managed := filepath.Join(dir, managedBundle)
	if _, err := os.Lstat(managed); err == nil {
		dir = managed
	} else if !errors.Is(err, os.ErrNotExist) {
		return BundleStatus{}, err
	}
	status := BundleStatus{
		ModelPath: filepath.Join(dir, DefaultClassifier.FileName),
		VocabPath: filepath.Join(dir, DefaultClassifierVocab.FileName),
	}
	if override := os.Getenv("YINGSHIELD_LOCAL_MODEL_PATH"); override != "" {
		status.ModelPath = override
	}
	if override := os.Getenv("YINGSHIELD_LOCAL_MODEL_VOCAB_PATH"); override != "" {
		status.VocabPath = override
	}
	return verifyPair(status, DefaultClassifier, DefaultClassifierVocab)
}

func verifyPair(status BundleStatus, model, vocab ModelSpec) (BundleStatus, error) {
	modelErr := Verify(status.ModelPath, model)
	vocabErr := Verify(status.VocabPath, vocab)
	for _, err := range []error{modelErr, vocabErr} {
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return status, err
		}
	}
	status.Ready = modelErr == nil && vocabErr == nil
	return status, nil
}

func DownloadClassifier(ctx context.Context, dir string) (BundleStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	return downloadPair(ctx, Directory(dir), DefaultClassifier, DefaultClassifierVocab)
}

func downloadPair(ctx context.Context, dir string, model, vocab ModelSpec) (BundleStatus, error) {
	target := filepath.Join(dir, managedBundle)
	status := BundleStatus{ModelPath: filepath.Join(target, model.FileName), VocabPath: filepath.Join(target, vocab.FileName)}
	checkPublished := func() (BundleStatus, error) {
		checked, err := verifyPair(status, model, vocab)
		if err == nil && !checked.Ready {
			err = fmt.Errorf("modeldl: incomplete installed bundle at %s", target)
		}
		return checked, err
	}
	if _, err := os.Lstat(target); err == nil {
		return checkPublished()
	} else if !errors.Is(err, os.ErrNotExist) {
		return status, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return status, err
	}
	stage, err := os.MkdirTemp(dir, ".classifier-")
	if err != nil {
		return status, err
	}
	defer os.RemoveAll(stage)
	for _, spec := range []ModelSpec{model, vocab} {
		if _, err := Download(ctx, spec, stage); err != nil {
			return status, err
		}
	}
	if err := ctx.Err(); err != nil {
		return status, err
	}
	if err := os.Rename(stage, target); err != nil {
		if _, statErr := os.Stat(target); statErr == nil {
			return checkPublished()
		}
		return status, err
	}
	status.Ready = true
	return status, nil
}
