package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func agentConfigYAML(caFile string) string {
	s := "device_id: dev-1\nmqtt:\n  host: broker.example\n  port: 8883\n"
	if caFile != "" {
		s += "  ca_file: " + caFile + "\n"
	}
	return s
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func remover(t *testing.T, homes ...string) configRemover {
	t.Helper()
	passwd := filepath.Join(t.TempDir(), "passwd")
	var b strings.Builder
	b.WriteString("root:x:0:0:root:/root:/bin/sh\n")
	for i, h := range homes {
		b.WriteString("u" + string(rune('a'+i)) + ":x:1000:1000::" + h + ":/bin/sh\n")
	}
	write(t, passwd, b.String())
	return configRemover{passwdPath: passwd}
}

func TestUninstallRemovesDedicatedDir(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "zenstier")
	write(t, filepath.Join(dir, "config.yaml"), agentConfigYAML(filepath.Join(dir, "ca.crt")))
	write(t, filepath.Join(dir, "ca.crt"), "cert")
	write(t, filepath.Join(dir, "something-a-later-release-adds"), "x")

	res, err := remover(t).remove(filepath.Join(dir, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if exists(dir) {
		t.Fatalf("dedicated dir %s still exists", dir)
	}
	if len(res.Removed) != 1 || res.Removed[0] != dir {
		t.Fatalf("removed = %v", res.Removed)
	}
	if !exists(root) {
		t.Fatal("parent of the dedicated dir was removed")
	}
}

func TestUninstallRemovesCorruptConfigInDedicatedDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "zenstier")
	write(t, filepath.Join(dir, "config.yaml"), "not: [valid")
	if _, err := remover(t).remove(filepath.Join(dir, "config.yaml")); err != nil {
		t.Fatal(err)
	}
	if exists(dir) {
		t.Fatal("dedicated dir with a corrupt config was kept")
	}
}

// The reported bug: `uninstall --config /etc/x.yaml` removed /etc.
func TestUninstallSharedDirOnlyRemovesAgentFiles(t *testing.T) {
	etc := filepath.Join(t.TempDir(), "etc")
	cfg := filepath.Join(etc, "x.yaml")
	write(t, cfg, agentConfigYAML(filepath.Join(etc, "zenstier-ca.crt")))
	write(t, cfg+".tmp", "leftover")
	write(t, filepath.Join(etc, "zenstier-ca.crt"), "cert")
	write(t, filepath.Join(etc, "ca.crt"), "someone else's CA")
	write(t, filepath.Join(etc, "passwd"), "root:x:0:0::/root:/bin/sh\n")

	res, err := remover(t).remove(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{cfg, cfg + ".tmp", filepath.Join(etc, "zenstier-ca.crt")} {
		if exists(gone) {
			t.Errorf("%s was not removed", gone)
		}
	}
	for _, kept := range []string{etc, filepath.Join(etc, "ca.crt"), filepath.Join(etc, "passwd")} {
		if !exists(kept) {
			t.Errorf("%s was removed", kept)
		}
	}
	if res.Kept == "" {
		t.Error("expected a reason for keeping the directory")
	}
}

func TestUninstallRefusesNonAgentFile(t *testing.T) {
	etc := filepath.Join(t.TempDir(), "etc")
	passwd := filepath.Join(etc, "passwd")
	write(t, passwd, "root:x:0:0::/root:/bin/sh\n")
	if _, err := remover(t).remove(passwd); err == nil {
		t.Fatal("removed a file that is not an agent config")
	}
	if !exists(passwd) {
		t.Fatal("passwd was removed")
	}
}

func TestUninstallMissingConfigTouchesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "zenstier")
	write(t, filepath.Join(dir, "unrelated"), "x")
	res, err := remover(t).remove(filepath.Join(dir, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Removed) != 0 || !exists(filepath.Join(dir, "unrelated")) {
		t.Fatalf("removed %v without a config present", res.Removed)
	}
}

func TestUninstallKeepsDirWithSubdirectories(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "zenstier")
	cfg := filepath.Join(dir, "config.yaml")
	write(t, cfg, agentConfigYAML(""))
	write(t, filepath.Join(dir, "spool", "entry"), "x")

	if _, err := remover(t).remove(cfg); err != nil {
		t.Fatal(err)
	}
	if exists(cfg) {
		t.Error("config was not removed")
	}
	if !exists(filepath.Join(dir, "spool", "entry")) {
		t.Error("a subdirectory enrollment never creates was removed")
	}
}

func TestUninstallKeepsHomeDirectory(t *testing.T) {
	home := filepath.Join(t.TempDir(), "zenstier")
	cfg := filepath.Join(home, "config.yaml")
	write(t, cfg, agentConfigYAML(""))
	write(t, filepath.Join(home, ".bash_history"), "x")

	if _, err := remover(t, home).remove(cfg); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(home, ".bash_history")) {
		t.Fatal("home directory named zenstier was removed")
	}
}

func TestUninstallRefusesSymlinkedConfig(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "precious")
	write(t, target, agentConfigYAML(""))
	dir := filepath.Join(root, "conf")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "config.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := remover(t).remove(link); err == nil {
		t.Fatal("followed a symlinked config")
	}
	if !exists(target) {
		t.Fatal("symlink target was removed")
	}
}

func TestUninstallResolvesSymlinkedDir(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real", "zenstier")
	write(t, filepath.Join(real, "config.yaml"), agentConfigYAML(""))
	link := filepath.Join(root, "zenstier")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := remover(t).remove(filepath.Join(link, "config.yaml")); err != nil {
		t.Fatal(err)
	}
	if exists(real) {
		t.Fatal("resolved dedicated dir was not removed")
	}
}

func TestProtectedDirsNeverDedicated(t *testing.T) {
	r := remover(t)
	for _, d := range []string{"/", "/etc", "/usr", "/var/lib", "/root"} {
		if ok, _ := r.dedicatedDir(d); ok {
			t.Errorf("%s treated as a dedicated agent dir", d)
		}
	}
}
