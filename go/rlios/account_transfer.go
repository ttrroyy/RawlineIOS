package rlios

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"golang.org/x/crypto/pbkdf2"
)

const (
	accountTransferPrefix     = "rawline-acc://v1/"
	accountTransferMagic      = "RWA1"
	accountTransferAAD        = "rawline-acc-v1"
	accountTransferIterations = 100000
	accountTransferMaxBytes   = 256 * 1024
)

// EncryptAccountTransfer encrypts a RAWACC1 JSON bundle ({"v":1,"accounts":[...]}) with a user password.
func EncryptAccountTransfer(bundleJSON, password string) (string, error) {
	if len(password) < 4 {
		return "", errors.New("Пароль должен содержать не менее 4 символов")
	}
	var check struct {
		Version  int               `json:"v"`
		Accounts []json.RawMessage `json:"accounts"`
	}
	if err := json.Unmarshal([]byte(bundleJSON), &check); err != nil || check.Version != 1 || len(check.Accounts) == 0 {
		return "", errors.New("Нет аккаунтов для экспорта")
	}
	var gzBuf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := gz.Write([]byte(bundleJSON)); err != nil {
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	key := pbkdf2.Key([]byte(password), salt, accountTransferIterations, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, gzBuf.Bytes(), []byte(accountTransferAAD))
	out := make([]byte, 0, len(accountTransferMagic)+len(salt)+len(nonce)+len(sealed))
	out = append(out, accountTransferMagic...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return accountTransferPrefix + base64.RawURLEncoding.EncodeToString(out), nil
}

// DecryptAccountTransfer decrypts a RAWACC1 payload back into the inner JSON bundle string.
func DecryptAccountTransfer(payload, password string) (string, error) {
	trimmed := strings.TrimSpace(payload)
	if !strings.HasPrefix(trimmed, accountTransferPrefix) {
		return "", errors.New("Некорректный формат файла или QR-кода привязки")
	}
	encoded := strings.TrimPrefix(trimmed, accountTransferPrefix)
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		data, err = base64.URLEncoding.DecodeString(encoded)
	}
	if err != nil || len(data) < 4+16+12+16 || string(data[:4]) != accountTransferMagic {
		return "", errors.New("Повреждённый пакет привязки")
	}
	salt := data[4:20]
	nonce := data[20:32]
	ciphertext := data[32:]
	key := pbkdf2.Key([]byte(password), salt, accountTransferIterations, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	plainGZ, err := gcm.Open(nil, nonce, ciphertext, []byte(accountTransferAAD))
	if err != nil {
		return "", errors.New("Неверный пароль или повреждённые данные")
	}
	gz, err := gzip.NewReader(bytes.NewReader(plainGZ))
	if err != nil {
		return "", errors.New("Повреждённые сжатые данные")
	}
	defer gz.Close()
	rawJSON, err := io.ReadAll(io.LimitReader(gz, accountTransferMaxBytes))
	if err != nil {
		return "", errors.New("Не удалось распаковать данные")
	}
	return string(rawJSON), nil
}
