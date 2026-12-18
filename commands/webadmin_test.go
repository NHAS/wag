package commands

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func checkWebadmin(t *testing.T, args ...string) (*webadmin, error) {
	t.Helper()

	g := Webadmin()
	if err := g.FlagSet().Parse(args); err != nil {
		t.Fatal(err)
	}

	return g, g.Check()
}

func passwordFile(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestWebadminPasswordFile(t *testing.T) {
	tests := []struct {
		name, content, expected string
	}{
		{"plain", "hunter2", "hunter2"},
		{"trailing newline", "hunter2\n", "hunter2"},
		{"trailing crlf", "hunter2\r\n", "hunter2"},
		{"inner whitespace is kept", " a b \n", " a b "},
	}

	for _, action := range []string{"-add", "-reset"} {
		for _, tt := range tests {
			t.Run(action+" "+tt.name, func(t *testing.T) {
				g, err := checkWebadmin(t, action, "-username", "admin", "-password-file", passwordFile(t, tt.content))
				if err != nil {
					t.Fatal("password file should be accepted: ", err)
				}

				if g.password != tt.expected {
					t.Fatalf("password should be %q, was %q", tt.expected, g.password)
				}
			})
		}
	}
}

func TestWebadminPasswordFlagStillWorks(t *testing.T) {
	g, err := checkWebadmin(t, "-add", "-username", "admin", "-password", "hunter2")
	if err != nil {
		t.Fatal("password flag should be accepted: ", err)
	}

	if g.password != "hunter2" {
		t.Fatalf("password should be %q, was %q", "hunter2", g.password)
	}
}

func TestWebadminPasswordAndFileAreExclusive(t *testing.T) {
	_, err := checkWebadmin(t, "-add", "-username", "admin", "-password", "hunter2", "-password-file", passwordFile(t, "hunter2"))
	if err == nil {
		t.Fatal("supplying both a password and a password file should fail")
	}

	if !strings.Contains(err.Error(), "not both") {
		t.Fatal("error should explain that only one may be used: ", err)
	}
}

func TestWebadminPasswordFileErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")

	_, err := checkWebadmin(t, "-add", "-username", "admin", "-password-file", missing)
	if err == nil {
		t.Fatal("a missing password file should fail")
	}

	if !strings.HasPrefix(err.Error(), "could not read password file: ") || !strings.Contains(err.Error(), missing) {
		t.Fatal("error should say which file could not be read and why: ", err)
	}

	_, err = checkWebadmin(t, "-add", "-username", "admin", "-password-file", passwordFile(t, "\n"))
	if err == nil {
		t.Fatal("an empty password file should be rejected like an empty password")
	}

	_, err = checkWebadmin(t, "-add", "-password-file", passwordFile(t, "hunter2"))
	if err == nil {
		t.Fatal("a username is still required")
	}
}

func TestWebadminPasswordFileIsOnlyReadWhenGiven(t *testing.T) {
	if _, err := checkWebadmin(t, "-list"); err != nil {
		t.Fatal("actions that need no password should not need a file: ", err)
	}

	if _, err := checkWebadmin(t, "-del", "-username", "admin"); err != nil {
		t.Fatal("actions that need no password should not need a file: ", err)
	}
}
