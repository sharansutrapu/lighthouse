package main

import (
	"math"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Environment-variable secret heuristics. They look at the variable name and at
// the shape of the value (entropy, credentials inside a URL) to decide whether
// a variable probably carries a credential. Only the names of matching
// variables ever leave this file: values are inspected in memory and dropped.

// envSecretHit names an environment variable that looks like a credential.
type envSecretHit struct {
	Key    string
	Reason string // "name", "url-credentials" or "entropy"
}

const maxEnvSecretHits = 50

var (
	secretNameLong = []string{"password", "passwd", "passphrase", "secret", "credential", "apikey", "privatekey", "accesskey"}
	secretKeyPrior = map[string]bool{"api": true, "private": true, "access": true, "signing": true, "encryption": true, "master": true, "auth": true}
	// benignNameTokens mark settings about a secret rather than the secret
	// itself: DB_PASSWORD_FILE, PASSWORD_MIN_LENGTH, TOKEN_TTL.
	benignNameTokens = map[string]bool{
		"file": true, "path": true, "dir": true, "ttl": true, "expiry": true, "expires": true, "expiration": true,
		"length": true, "size": true, "min": true, "max": true, "count": true, "timeout": true, "interval": true,
		"enabled": true, "disabled": true, "required": true, "policy": true, "header": true, "name": true,
		"field": true, "claim": true, "algorithm": true, "alg": true, "type": true, "mode": true, "prefix": true,
	}
	benignValues = map[string]bool{"true": true, "false": true, "yes": true, "no": true, "on": true, "off": true, "0": true, "1": true, "none": true, "null": true}
	hexOnly      = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	uuidValue    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

func isNameSeparator(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }

// envNameLooksSecret reports whether a variable name suggests a credential.
func envNameLooksSecret(name string) bool {
	tokens := strings.FieldsFunc(strings.ToLower(name), isNameSeparator)
	secret := false
	for i, t := range tokens {
		if benignNameTokens[t] {
			return false
		}
		for _, long := range secretNameLong {
			if strings.Contains(t, long) {
				secret = true
			}
		}
		switch t {
		case "pwd", "pass", "token", "tokens":
			secret = true
		case "key":
			if i > 0 && secretKeyPrior[tokens[i-1]] {
				secret = true
			}
		}
	}
	return secret
}

// urlHasCredentials reports whether value is a URL carrying a password or a
// token in its user-info part (scheme://user:password@host/...).
func urlHasCredentials(value string) bool {
	_, rest, ok := strings.Cut(value, "://")
	if !ok {
		return false
	}
	authority, _, _ := strings.Cut(rest, "/")
	i := strings.LastIndex(authority, "@")
	if i < 0 {
		return false
	}
	user, pass, hasPass := strings.Cut(authority[:i], ":")
	if hasPass {
		return pass != ""
	}
	return len(user) >= 16
}

func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	total := 0
	for _, r := range s {
		counts[r]++
		total++
	}
	var h float64
	for _, c := range counts {
		p := float64(c) / float64(total)
		h -= p * math.Log2(p)
	}
	return h
}

// looksHighEntropy reports whether value resembles a random credential: long,
// one token, mixing letters and digits, and not a path, URL, UUID or digest.
func looksHighEntropy(value string) bool {
	if len(value) < 24 || len(value) > 512 || strings.ContainsFunc(value, unicode.IsSpace) {
		return false
	}
	if strings.HasPrefix(value, "/") || strings.Contains(value, "://") || hexOnly.MatchString(value) || uuidValue.MatchString(value) {
		return false
	}
	if !strings.ContainsFunc(value, unicode.IsLetter) || !strings.ContainsFunc(value, unicode.IsDigit) {
		return false
	}
	return shannonEntropy(value) >= 4.0
}

// detectSecretEnv returns the environment variables that look like they carry
// credentials, by name only. Variables that merely point at a secrets file are
// not reported.
func detectSecretEnv(env []string) []envSecretHit {
	var hits []envSecretHit
	for _, entry := range env {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || key == "" || value == "" {
			continue
		}
		switch {
		case urlHasCredentials(value):
			hits = append(hits, envSecretHit{Key: key, Reason: "url-credentials"})
		case envNameLooksSecret(key):
			if benignValues[strings.ToLower(value)] || strings.HasPrefix(value, "/run/secrets/") || strings.HasPrefix(value, "/var/run/secrets/") {
				continue
			}
			hits = append(hits, envSecretHit{Key: key, Reason: "name"})
		case looksHighEntropy(value):
			hits = append(hits, envSecretHit{Key: key, Reason: "entropy"})
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].Key < hits[j].Key })
	if len(hits) > maxEnvSecretHits {
		hits = hits[:maxEnvSecretHits]
	}
	return hits
}
