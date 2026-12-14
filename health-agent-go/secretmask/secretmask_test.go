package secretmask

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/fx/health-agent-go/models"
)

func b64(s string) string   { return base64.StdEncoding.EncodeToString([]byte(s)) }
func unb64(s string) string { b, _ := base64.StdEncoding.DecodeString(s); return string(b) }

func has(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("expected %q in:\n%s", w, out)
		}
	}
}

func lacks(t *testing.T, out string, bad ...string) {
	t.Helper()
	for _, b := range bad {
		if strings.Contains(out, b) {
			t.Errorf("did not expect %q in:\n%s", b, out)
		}
	}
}

func TestPropertiesKeepKeysAndHarmlessValuesButHideSecrets(t *testing.T) {
	out := MaskText("server.port=8080\nspring.datasource.url=jdbc:mysql://db:3306/app\nspring.datasource.password=hunter2hunter2\n" +
		"mailchimp.api.key=dummy-mailchimp-value\naws.secretKey=dummy/aws/secret/value\n")
	has(t, out, "server.port=8080", "spring.datasource.url=jdbc:mysql://db:3306/app", "spring.datasource.password=[hidden:", "mailchimp.api.key=[hidden:", "aws.secretKey=[hidden:")
	lacks(t, out, "hunter2", "dummy-mailchimp-value", "dummy/aws/secret/value")
}

func TestYamlJsonEnvAndExportFormsAreCovered(t *testing.T) {
	out := MaskText("db:\n  password: \"s3cretpw\"\n  host: db1\n{\"clientSecret\": \"topsecretvalue\", \"name\": \"x\"}\nexport API_TOKEN=dummy-token-value\nDB_PASSWORD='quoted pw'\n")
	lacks(t, out, "s3cretpw", "topsecretvalue", "dummy-token-value", "quoted pw")
	has(t, out, "host: db1", "\"name\": \"x\"", "password: \"[hidden:", "API_TOKEN=[hidden:")
}

func TestMinifiedJsonWithManyPairsOnOneLine(t *testing.T) {
	out := MaskText(`{"a":"1","apiKey":"abcdefghijkl","b":"2","password":"p4ssw0rd99"}`)
	lacks(t, out, "abcdefghijkl", "p4ssw0rd99")
	has(t, out, `"a":"1"`, `"b":"2"`)
}

func TestURLCredentialsAndQueryTokensAreHidden(t *testing.T) {
	out := MaskText("repo=https://ci:Pa55w0rdPa55@git.example.com/x.git\nhook=https://h.example.com/p?token=abcdef123456&a=1\n")
	lacks(t, out, "Pa55w0rdPa55", "abcdef123456")
	has(t, out, "git.example.com/x.git", "a=1")
}

func TestPemPrivateKeyIsRemoved(t *testing.T) {
	out := MaskText("a=1\n-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END " + "PRIVATE KEY-----\nb=2\n")
	lacks(t, out, "MIIEvQIBADANBg")
	has(t, out, "a=1", "b=2")
}

func TestXMLElementsAreCovered(t *testing.T) {
	out := MaskText("<user>app</user>\n<password>xmlpassw0rd</password>\n<a>pass</b>\n")
	lacks(t, out, "xmlpassw0rd")
	has(t, out, "<user>app</user>", "<a>pass</b>")
}

func TestIdempotentAndKeepsLineEndings(t *testing.T) {
	once := MaskText("password=abc12345\r\nport=1\r\n")
	if MaskText(once) != once {
		t.Errorf("not idempotent: %q vs %q", MaskText(once), once)
	}
	has(t, once, "\r\n")
}

func TestRotationShowsAsChangeAndHashMatchesTheManager(t *testing.T) {
	a, b, c := MaskText("password=first-secret-1"), MaskText("password=first-secret-1"), MaskText("password=second-secret-2")
	if a != b || a == c {
		t.Fatalf("a=%q b=%q c=%q", a, b, c)
	}
	// Same marker the manager's SecretValueRedactor produces (first 6 hex of sha256), so the manager leaves it as it is.
	if a != "password=[hidden:c4410e]" {
		t.Errorf("unexpected marker %q", a)
	}
}

func TestEnvironmentPlaceholdersAreKeptButRealValuesAndDefaultsAreHidden(t *testing.T) {
	out := MaskText(strings.Join([]string{
		"spring.datasource.username=${APP_JDBC_USERNAME}",
		"spring.datasource.password=${APP_JDBC_PASSWORD}",
		"mail.password=$MAIL_PW",
		"db.password=${DB_PW:fallbackSecret99}",
		"api.token=${API_TOKEN:}",
		"repo=https://ci:${GIT_TOKEN}@git.example.com/x.git",
		"real.password=RealValue12345",
		"password.required=true",
	}, "\n"))
	has(t, out, "spring.datasource.password=${APP_JDBC_PASSWORD}", "mail.password=$MAIL_PW", "api.token=${API_TOKEN:}",
		"https://ci:${GIT_TOKEN}@git.example.com/x.git", "db.password=${DB_PW:[hidden:", "real.password=[hidden:", "password.required=true")
	lacks(t, out, "fallbackSecret99", "RealValue12345")
}

func TestUnchangedFileKeepsItsOriginalBase64(t *testing.T) {
	plain := b64("server.port=8080\n")
	if MaskBase64(plain) != plain {
		t.Error("unchanged file must keep its base64")
	}
}

func TestBinaryFilesAreWithheld(t *testing.T) {
	bin := base64.StdEncoding.EncodeToString([]byte{0x30, 0x82, 0x00, 0x01, 0x02})
	if got := unb64(MaskBase64(bin)); got != BinaryPlaceholder {
		t.Errorf("got %q", got)
	}
}

func TestLineWrappedBase64IsDecoded(t *testing.T) {
	enc := b64("db.password=leakme1234\nx=1\n")
	wrapped := enc[:8] + "\n" + enc[8:]
	out := unb64(MaskBase64(wrapped))
	lacks(t, out, "leakme1234")
	has(t, out, "x=1")
}

func TestMaskPayloadMasksTheCopyAndLeavesTheOriginalAlone(t *testing.T) {
	orig := models.ScriptPayload{
		Files: []models.ConfigFile{{Path: "/app/a.properties", Type: "properties", Base64: b64("db.password=leakme1234\nx=1\n")}},
		SpringDatasources: []models.SpringDatasource{{
			URL: "jdbc:mysql://db:3306/app", Username: "app", Password: "leakme1234", Profile: "prod",
			PropertiesBase64: b64("spring.datasource.password=leakme1234\n"),
		}},
	}
	got := MaskPayload(orig)
	lacks(t, unb64(got.Files[0].Base64), "leakme1234")
	has(t, unb64(got.Files[0].Base64), "x=1")
	if !strings.HasPrefix(got.SpringDatasources[0].Password, "[hidden:") {
		t.Errorf("password not hidden: %q", got.SpringDatasources[0].Password)
	}
	lacks(t, unb64(got.SpringDatasources[0].PropertiesBase64), "leakme1234")
	if got.SpringDatasources[0].Username != "app" || got.SpringDatasources[0].URL != "jdbc:mysql://db:3306/app" {
		t.Errorf("username/url changed: %+v", got.SpringDatasources[0])
	}
	// The agent still needs the real values locally.
	if orig.SpringDatasources[0].Password != "leakme1234" || !strings.Contains(unb64(orig.Files[0].Base64), "leakme1234") {
		t.Error("original payload was modified")
	}
}

func TestDatasourcePasswordThatIsAPlaceholderIsKept(t *testing.T) {
	got := MaskPayload(models.ScriptPayload{SpringDatasources: []models.SpringDatasource{{Password: "${APP_JDBC_PASSWORD}"}}})
	if got.SpringDatasources[0].Password != "${APP_JDBC_PASSWORD}" {
		t.Errorf("got %q", got.SpringDatasources[0].Password)
	}
}

func TestEmptyInputIsTolerated(t *testing.T) {
	_ = MaskPayload(models.ScriptPayload{})
	if MaskText("") != "" || MaskBase64("") != "" {
		t.Error("empty must stay empty")
	}
}
