package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"path/filepath"
	"time"

	"github.com/mc-yzy15/YingShield/internal/config"
	"github.com/mc-yzy15/YingShield/internal/panel"
	"github.com/mc-yzy15/YingShield/internal/tlspolicy"
)

func protectedHosts(cfg *config.Config) []string {
	var hosts []string
	for _, zone := range cfg.Zones {
		for _, site := range zone.Sites {
			hosts = append(hosts, site.Host)
		}
	}
	return hosts
}

func loadFileTLS(files config.CertificateFiles, hosts []string, policy tlspolicy.Policy, base string) (*tls.Config, *x509.Certificate, error) {
	if !files.Enabled() {
		return nil, nil, nil
	}
	if len(hosts) == 0 {
		return nil, nil, fmt.Errorf("a file certificate requires at least one configured hostname")
	}
	resolve := func(name string) string {
		if filepath.IsAbs(name) {
			return name
		}
		return filepath.Join(base, name)
	}
	pair, err := tls.LoadX509KeyPair(resolve(files.CertFile), resolve(files.KeyFile))
	if err != nil {
		return nil, nil, err
	}
	if pair.Leaf == nil {
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, nil, fmt.Errorf("parse file certificate leaf: %w", err)
		}
	}
	intermediates := make([]*x509.Certificate, 0, len(pair.Certificate)-1)
	for _, encoded := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(encoded)
		if err != nil {
			return nil, nil, fmt.Errorf("parse file certificate chain: %w", err)
		}
		intermediates = append(intermediates, cert)
	}
	for _, host := range hosts {
		if err := tlspolicy.ValidateCertificate(pair.Leaf, intermediates, host, policy, time.Now()); err != nil {
			return nil, nil, err
		}
	}
	return policy.ServerTLSConfig(&tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		now := time.Now()
		if now.Before(pair.Leaf.NotBefore) || now.After(pair.Leaf.NotAfter) {
			return nil, tlspolicy.ErrExpired
		}
		return &pair, nil
	}}), pair.Leaf, nil
}

type fileCertificate struct{ leaf *x509.Certificate }

func (cert fileCertificate) CertificateSnapshot() panel.CertificateSnapshot {
	domains := append([]string(nil), cert.leaf.DNSNames...)
	for _, ip := range cert.leaf.IPAddresses {
		domains = append(domains, ip.String())
	}
	return panel.CertificateSnapshot{Configured: true, Certificates: []panel.CertificateView{{
		Domains: domains, Issuer: cert.leaf.Issuer.String(), NotBefore: cert.leaf.NotBefore, NotAfter: cert.leaf.NotAfter, Source: "file",
	}}}
}
