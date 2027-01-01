package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
)

const maxModulePassphrase = 4096

var (
	oidPBES2      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	errModuleKey  = errors.New("cannot read PKCS#8 key: invalid encoding, unsupported encryption profile, or incorrect passphrase")
)

func readModuleKey(path, passPath string) (any, error) {
	data, err := readSigningFile(path, 32<<10, true)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	der := data
	if block, rest := pem.Decode(data); block != nil {
		defer clear(block.Bytes)
		if len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errModuleKey
		}
		switch block.Type {
		case "PRIVATE KEY":
			der = block.Bytes
		case "ENCRYPTED PRIVATE KEY":
			der = block.Bytes
		default:
			return nil, errModuleKey
		}
	}
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if passPath != "" {
			return nil, errors.New("passphrase file supplied for an unencrypted key")
		}
		return key, nil
	}
	encrypted, err := parseEncryptedModuleKey(der)
	if err != nil {
		return nil, err
	}
	var password []byte
	if passPath == "" {
		password, err = readModulePassphrase()
	} else {
		password, err = readSigningFile(passPath, maxModulePassphrase, true)
	}
	if err != nil {
		return nil, err
	}
	defer clear(password)
	line := bytes.TrimSuffix(bytes.TrimSuffix(password, []byte("\n")), []byte("\r"))
	if len(line) == 0 || bytes.ContainsAny(line, "\r\n\x00") {
		return nil, errors.New("passphrase must contain exactly one nonempty line")
	}
	return encrypted.open(line)
}

type encryptedModuleKey struct {
	iv, salt, ciphertext []byte
	iterations           int
}

func parseEncryptedModuleKey(der []byte) (encryptedModuleKey, error) {
	var envelope struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}
	var pbes2 struct {
		KDF, Cipher pkix.AlgorithmIdentifier
	}
	var pbkdf struct {
		Salt       []byte
		Iterations int
		KeyLength  int `asn1:"optional"`
		PRF        pkix.AlgorithmIdentifier
	}
	var iv []byte
	if !decodeModuleASN1(der, &envelope) || !envelope.Algorithm.Algorithm.Equal(oidPBES2) ||
		!decodeModuleASN1(envelope.Algorithm.Parameters.FullBytes, &pbes2) || !pbes2.KDF.Algorithm.Equal(oidPBKDF2) ||
		!pbes2.Cipher.Algorithm.Equal(oidAES256CBC) || !decodeModuleASN1(pbes2.Cipher.Parameters.FullBytes, &iv) ||
		!decodeModuleASN1(pbes2.KDF.Parameters.FullBytes, &pbkdf) || !pbkdf.PRF.Algorithm.Equal(oidHMACSHA256) ||
		len(pbkdf.PRF.Parameters.FullBytes) != 0 && !bytes.Equal(pbkdf.PRF.Parameters.FullBytes, asn1.NullBytes) ||
		len(iv) != aes.BlockSize || len(envelope.Data) == 0 || len(envelope.Data)%aes.BlockSize != 0 ||
		len(pbkdf.Salt) < 8 || len(pbkdf.Salt) > 128 || pbkdf.Iterations < 1 || pbkdf.Iterations > 10_000_000 ||
		pbkdf.KeyLength != 0 && pbkdf.KeyLength != 32 {
		return encryptedModuleKey{}, errModuleKey
	}
	return encryptedModuleKey{iv, pbkdf.Salt, envelope.Data, pbkdf.Iterations}, nil
}

func decodeModuleASN1(data []byte, output any) bool {
	rest, err := asn1.Unmarshal(data, output)
	return err == nil && len(rest) == 0
}

func (key encryptedModuleKey) open(password []byte) (any, error) {
	derived, err := pbkdf2.Key(sha256.New, string(password), key.salt, key.iterations, 32)
	if err != nil {
		return nil, errModuleKey
	}
	defer clear(derived)
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, errModuleKey
	}
	plain := make([]byte, len(key.ciphertext))
	defer clear(plain)
	cipher.NewCBCDecrypter(block, key.iv).CryptBlocks(plain, key.ciphertext)
	padding := int(plain[len(plain)-1])
	if padding == 0 || padding > aes.BlockSize {
		return nil, errModuleKey
	}
	for _, value := range plain[len(plain)-padding:] {
		if int(value) != padding {
			return nil, errModuleKey
		}
	}
	private, err := x509.ParsePKCS8PrivateKey(plain[:len(plain)-padding])
	if err != nil {
		return nil, errModuleKey
	}
	return private, nil
}
