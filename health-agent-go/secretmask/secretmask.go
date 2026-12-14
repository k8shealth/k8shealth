// Package secretmask hides secrets in what an agent reports about its pod (detected config files and Spring datasources)
// before it leaves the pod for the manager or a peer agent. It is a port of the manager's ConfigSecretMasker and
// SecretValueRedactor and must give the same result, so a value masked here is left alone by the manager and the stored
// hash is the same on both sides. The agent keeps the real values for its own work (datasource checks, URL parsing); only
// the copy that is sent is masked.
//
// A line key=value, key: value, "key": "value" or export KEY=value is hidden when the key name says secret or the value looks
// like one. Credentials inside URLs, PEM private key blocks and binary files are removed too. A hidden value keeps a short
// hash, so a rotation still shows up as a change. Placeholders such as ${APP_JDBC_PASSWORD} name where a secret lives and
// are kept. Masking is idempotent.
package secretmask

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode"

	"github.com/fx/health-agent-go/models"
)

// BinaryPlaceholder replaces a binary file (keystore, certificate) that cannot be shown as text.
const BinaryPlaceholder = "[binary file withheld]"

const hiddenPrefix = "[hidden"

var (
	keyValue = regexp.MustCompile(`^(?P<lead>\s*(?:export\s+|-\s+)?["']?)(?P<key>[A-Za-z_][\w.\-\[\]/]*)(?P<mid>["']?\s*[=:]\s*)` +
		`(?P<q>["']?)(?P<val>.*?)(?P<tail>["']?[,;]?\s*)$`)
	jsonPair       = regexp.MustCompile(`("([A-Za-z_][\w.\-]*)"\s*:\s*")([^"\\]*)(")`)
	urlCredentials = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@"']+:)([^/\s@"']+)(@)`)
	urlQuerySecret = regexp.MustCompile(`(?i)([?&](?:token|access_token|api[_-]?key|apikey|key|secret|password|pwd|auth|signature|sig)=)([^&\s"']+)`)
	pem            = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)
	// RE2 has no back reference, so the closing tag name is captured and compared in code.
	xmlElement = regexp.MustCompile(`(<([A-Za-z][\w.\-]*)>)([^<]+)(</([A-Za-z][\w.\-]*)>)`)
	lineBreak  = regexp.MustCompile(`\r?\n`)
	// ${NAME}, ${NAME:default} or $NAME: names where a secret lives, it is not one.
	placeholder = regexp.MustCompile(`^\$\{([A-Za-z0-9_.\-]+)(?::([^}]*))?\}$|^\$[A-Za-z_][A-Za-z0-9_]*$`)

	valueSecret = regexp.MustCompile(`(?s)^(?:` +
		`(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{12,}` +
		`|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}` +
		`|glpat-[\w-]{16,}` +
		`|xox[abprs]-[\w-]{10,}` +
		`|sk[-_](?:live|test|proj|ant)?[-_]?[A-Za-z0-9_-]{16,}` +
		`|AIza[\w-]{30,}` +
		`|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*` +
		`|-----BEGIN [A-Z ]*PRIVATE KEY-----.*` +
		`)$`)
	urlWithCredentials = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`)
	longToken          = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{32,}$`)
	nameSegments       = regexp.MustCompile(`[^A-Z0-9]+`)
)

var (
	nameParts = []string{"SECRET", "PASSWORD", "PASSWD", "TOKEN", "CREDENTIAL", "PRIVATE", "APIKEY", "API_KEY", "ACCESS_KEY",
		"SIGNATURE", "SALT", "COOKIE", "BEARER", "CONNECTION_STRING", "CONNSTR"}
	nameSegmentWords = map[string]bool{"KEY": true, "KEYS": true, "PWD": true, "PASS": true, "AUTH": true, "AUTHORIZATION": true, "JWT": true, "DSN": true}
)

func isHidden(v string) bool { return strings.HasPrefix(v, hiddenPrefix) }

func isSensitiveName(name string) bool {
	if strings.TrimSpace(name) == "" {
		return false
	}
	n := strings.ToUpper(name)
	for _, p := range nameParts {
		if strings.Contains(n, p) {
			return true
		}
	}
	for _, seg := range nameSegments.Split(n, -1) {
		if nameSegmentWords[seg] {
			return true
		}
	}
	return false
}

func looksLikeSecretValue(value string) bool {
	v := strings.TrimSpace(value)
	if len([]rune(v)) < 8 || isHidden(v) {
		return false
	}
	if valueSecret.MatchString(v) || urlWithCredentials.MatchString(v) {
		return true
	}
	if !longToken.MatchString(v) {
		return false
	}
	digit, letter := false, false
	for _, r := range v {
		if unicode.IsDigit(r) {
			digit = true
		}
		if unicode.IsLetter(r) {
			letter = true
		}
	}
	return digit && letter
}

func redactValue(name, value string) string {
	if value == "" || isHidden(value) {
		return value
	}
	if isSensitiveName(name) || looksLikeSecretValue(value) {
		sum := sha256.Sum256([]byte(value))
		return hiddenPrefix + ":" + hex.EncodeToString(sum[:])[:6] + "]"
	}
	return value
}

// maskValue is what to keep of a value for name: a pure placeholder stays, a placeholder default is hidden, a true/false/null
// flag stays, anything else goes through redactValue.
func maskValue(name, value string) string {
	if value == "" {
		return value
	}
	v := strings.TrimSpace(value)
	if strings.EqualFold(v, "true") || strings.EqualFold(v, "false") || strings.EqualFold(v, "null") {
		return value
	}
	if m := placeholder.FindStringSubmatch(v); m != nil {
		if m[2] == "" {
			return value
		}
		return "${" + m[1] + ":" + redactValue(name, m[2]) + "}"
	}
	return redactValue(name, value)
}

func urlCredentialsAreSafe(value string) bool {
	all := urlCredentials.FindAllStringSubmatch(value, -1)
	if len(all) == 0 {
		return false
	}
	for _, m := range all {
		if !(strings.HasPrefix(m[2], hiddenPrefix) || placeholder.MatchString(m[2])) {
			return false
		}
	}
	return true
}

// hide hides the value when the key or the value says secret, but leaves a value that already carries a hidden part.
func hide(key, value string) string {
	sensitive := isSensitiveName(key)
	if strings.Contains(value, hiddenPrefix) && !sensitive {
		return value
	}
	if urlCredentialsAreSafe(value) && !sensitive {
		return value
	}
	return maskValue(key, value)
}

func maskXMLElements(line string) string {
	return xmlElement.ReplaceAllStringFunc(line, func(s string) string {
		m := xmlElement.FindStringSubmatch(s)
		if m[2] != m[5] {
			return s
		}
		return m[1] + hide(m[2], m[3]) + m[4]
	})
}

func maskLine(line string) string {
	l := urlCredentials.ReplaceAllStringFunc(line, func(s string) string {
		m := urlCredentials.FindStringSubmatch(s)
		return m[1] + maskValue("password", m[2]) + m[3]
	})
	l = urlQuerySecret.ReplaceAllStringFunc(l, func(s string) string {
		m := urlQuerySecret.FindStringSubmatch(s)
		return m[1] + maskValue("token", m[2])
	})
	l = jsonPair.ReplaceAllStringFunc(l, func(s string) string {
		m := jsonPair.FindStringSubmatch(s)
		return m[1] + hide(m[2], m[3]) + m[4]
	})
	if m := keyValue.FindStringSubmatch(l); m != nil && m[keyValue.SubexpIndex("val")] != "" {
		key, val := m[keyValue.SubexpIndex("key")], m[keyValue.SubexpIndex("val")]
		if masked := hide(key, val); masked != val {
			l = m[keyValue.SubexpIndex("lead")] + key + m[keyValue.SubexpIndex("mid")] + m[keyValue.SubexpIndex("q")] + masked + m[keyValue.SubexpIndex("tail")]
		}
	} else {
		l = maskXMLElements(l)
	}
	return l
}

// MaskText masks one text file. Blank input is returned unchanged.
func MaskText(text string) string {
	if strings.TrimSpace(text) == "" {
		return text
	}
	s := pem.ReplaceAllLiteralString(text, "[hidden private key]")
	lines := lineBreak.Split(s, -1)
	nl := "\n"
	if strings.Contains(text, "\r\n") {
		nl = "\r\n"
	}
	var out strings.Builder
	out.Grow(len(s))
	for i, ln := range lines {
		if i > 0 {
			out.WriteString(nl)
		}
		out.WriteString(maskLine(ln))
	}
	return out.String()
}

func encode(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// decodeLenient reads base64 the way Java's MIME decoder does: characters outside the alphabet (line breaks) are skipped and
// missing padding is accepted.
func decodeLenient(s string) ([]byte, bool) {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' {
			b.WriteByte(c)
		} else if c == '=' {
			break
		}
	}
	raw, err := base64.RawStdEncoding.DecodeString(b.String())
	return raw, err == nil
}

// MaskBase64 masks a base64 text file. Binary content (keystores, certificates) is replaced by a short placeholder. A file that
// needs no change keeps its original base64 string, so nothing is copied.
func MaskBase64(b64 string) string {
	if strings.TrimSpace(b64) == "" {
		return b64
	}
	raw, ok := decodeLenient(b64)
	if !ok {
		return encode(BinaryPlaceholder)
	}
	for _, b := range raw {
		if b == 0 {
			return encode(BinaryPlaceholder)
		}
	}
	text := string(raw)
	masked := MaskText(text)
	if masked == text {
		return b64
	}
	return encode(masked)
}

// MaskPayload returns a copy of p that is safe to send: file contents and datasource secrets are masked. The slices are new,
// so the registry's own payload (with the real values the agent still needs) is not touched.
func MaskPayload(p models.ScriptPayload) models.ScriptPayload {
	if len(p.Files) > 0 {
		files := make([]models.ConfigFile, len(p.Files))
		for i, f := range p.Files {
			f.Base64 = MaskBase64(f.Base64)
			files[i] = f
		}
		p.Files = files
	}
	if len(p.SpringDatasources) > 0 {
		ds := make([]models.SpringDatasource, len(p.SpringDatasources))
		for i, d := range p.SpringDatasources {
			d.Password = maskValue("password", d.Password)
			d.URL = MaskText(d.URL)
			d.PropertiesBase64 = MaskBase64(d.PropertiesBase64)
			ds[i] = d
		}
		p.SpringDatasources = ds
	}
	return p
}
