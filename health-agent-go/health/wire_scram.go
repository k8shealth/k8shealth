package health

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"hash"
	"strconv"
	"strings"
)

// SCRAM (RFC 5802 / 7677) client, shared by the PostgreSQL (SCRAM-SHA-256) and MongoDB (SCRAM-SHA-1 / -256) readers.
// Written against the standard library so the agent does not need a database driver just to log in.

type scramClient struct {
	newHash     func() hash.Hash
	user        string
	pass        string
	nonce       string
	firstBare   string
	serverFirst string
	saltedPass  []byte
	authMessage string
}

func newScram(newHash func() hash.Hash, user, pass string) *scramClient {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return &scramClient{newHash: newHash, user: user, pass: pass, nonce: base64.StdEncoding.EncodeToString(b)}
}

func scramName(s string) string {
	return strings.NewReplacer("=", "=3D", ",", "=2C").Replace(s)
}

// First returns the client-first message (with the gs2 header).
func (s *scramClient) First(sendUser bool) string {
	u := ""
	if sendUser {
		u = scramName(s.user)
	}
	s.firstBare = "n=" + u + ",r=" + s.nonce
	return "n,," + s.firstBare
}

// Final answers the server-first message and returns the client-final message.
func (s *scramClient) Final(serverFirst string) (string, error) {
	s.serverFirst = serverFirst
	var r, salt string
	iter := 0
	for _, part := range strings.Split(serverFirst, ",") {
		switch {
		case strings.HasPrefix(part, "r="):
			r = part[2:]
		case strings.HasPrefix(part, "s="):
			salt = part[2:]
		case strings.HasPrefix(part, "i="):
			iter, _ = strconv.Atoi(part[2:])
		}
	}
	if !strings.HasPrefix(r, s.nonce) || salt == "" || iter < 1 {
		return "", errors.New("unexpected SCRAM challenge")
	}
	saltBytes, err := base64.StdEncoding.DecodeString(salt)
	if err != nil {
		return "", errors.New("unexpected SCRAM salt")
	}
	s.saltedPass = pbkdf2(s.newHash, []byte(s.pass), saltBytes, iter)
	withoutProof := "c=biws,r=" + r
	s.authMessage = s.firstBare + "," + serverFirst + "," + withoutProof
	clientKey := hmacSum(s.newHash, s.saltedPass, []byte("Client Key"))
	h := s.newHash()
	h.Write(clientKey)
	stored := h.Sum(nil)
	sig := hmacSum(s.newHash, stored, []byte(s.authMessage))
	proof := make([]byte, len(clientKey))
	for i := range proof {
		proof[i] = clientKey[i] ^ sig[i]
	}
	return withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof), nil
}

// VerifyServer checks the server-final message, so a fake server cannot pass as the real one.
func (s *scramClient) VerifyServer(serverFinal string) error {
	if !strings.HasPrefix(serverFinal, "v=") {
		return errors.New("SCRAM server rejected the login")
	}
	serverKey := hmacSum(s.newHash, s.saltedPass, []byte("Server Key"))
	want := base64.StdEncoding.EncodeToString(hmacSum(s.newHash, serverKey, []byte(s.authMessage)))
	if !hmac.Equal([]byte(want), []byte(serverFinal[2:])) {
		return errors.New("SCRAM server signature mismatch")
	}
	return nil
}

func hmacSum(newHash func() hash.Hash, key, msg []byte) []byte {
	m := hmac.New(newHash, key)
	m.Write(msg)
	return m.Sum(nil)
}

// pbkdf2 is PBKDF2 (RFC 8018) with HMAC; one block is enough for SCRAM (key length = hash length).
func pbkdf2(newHash func() hash.Hash, pass, salt []byte, iter int) []byte {
	prf := hmac.New(newHash, pass)
	prf.Write(salt)
	prf.Write([]byte{0, 0, 0, 1})
	u := prf.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < iter; i++ {
		prf.Reset()
		prf.Write(u)
		u = prf.Sum(nil)
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}

var (
	sha256New = sha256.New
	sha1New   = sha1.New
)
