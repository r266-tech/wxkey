package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContainerDocumentsForRoot(t *testing.T) {
	docs := "/Users/u/Library/Containers/com.tencent.xinWeChat/Data/Documents"
	if got, ok := containerDocumentsForRoot(docs + "/xwechat_files/wxid_a"); !ok || got != docs {
		t.Fatalf("container root: got %q ok=%v", got, ok)
	}
	for _, root := range []string{
		"/tmp/xwechat_files/wxid_a",
		"/Users/u/Library/Containers/com.tencent.xinWeChat/Data/Library/Application Support/com.tencent.xinWeChat/4.0.5/wxid_a",
	} {
		if _, ok := containerDocumentsForRoot(root); ok {
			t.Fatalf("non-container root %q should not be cloned", root)
		}
	}
}

func TestCloneContainerDocumentsKeepsKeyDataAndSkipsMedia(t *testing.T) {
	src := filepath.Join(t.TempDir(), "Documents")
	dst := filepath.Join(t.TempDir(), "clone", "Documents")
	files := map[string]bool{ // path -> expected in clone
		"xwechat_files/wxid_a/db_storage/message/message_0.db": true,
		"xwechat_files/wxid_a/config/c":                        true,
		"xwechat_files/wxid_a/msg/attach/big.dat":              false,
		"xwechat_files/wxid_a/cache/x":                         false,
		"xwechat_files/all_users/login/wxid_a/key_info.db":     true,
		"app_data/login/state":                                 true,
		"app_data/log/mm.xlog":                                 false,
		"app_data/radium/blob":                                 false,
		"other/file":                                           true,
	}
	for rel := range files {
		path := filepath.Join(src, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(rel), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := cloneContainerDocuments(src, dst); err != nil {
		t.Fatal(err)
	}
	for rel, want := range files {
		_, err := os.Stat(filepath.Join(dst, rel))
		if got := err == nil; got != want {
			t.Errorf("%s present=%v want %v (err=%v)", rel, got, want, err)
		}
	}
	if data, err := os.ReadFile(filepath.Join(dst, "xwechat_files/wxid_a/db_storage/message/message_0.db")); err != nil || string(data) != "xwechat_files/wxid_a/db_storage/message/message_0.db" {
		t.Fatalf("cloned DB content mismatch: %q %v", data, err)
	}
}

func TestShadowHomePathStaysOutsideLibrary(t *testing.T) {
	t.Setenv("WXKEY_ORIG_HOME", "/Users/u")
	home := shadowHomePath()
	if want := "/Users/u/.cache/wx-mcp/WeChat-shadow-home"; home != want {
		t.Fatalf("shadowHomePath() = %q, want %q", home, want)
	}
}

func TestPrepareShadowHomeBuildsOutsideLibrary(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WXKEY_ORIG_HOME", home)
	docs := filepath.Join(home, "Library", "Containers", "com.tencent.xinWeChat", "Data", "Documents")
	src := filepath.Join(docs, "xwechat_files", "wxid_a", "db_storage", "message", "message_0.db")
	if err := os.MkdirAll(filepath.Dir(src), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	shadowHome, cleanup, err := prepareShadowHome(filepath.Join(docs, "xwechat_files", "wxid_a"))
	if err != nil {
		t.Fatalf("prepareShadowHome: %v", err)
	}
	if want := filepath.Join(home, ".cache", "wx-mcp", "WeChat-shadow-home"); shadowHome != want {
		t.Fatalf("shadow home = %q, want %q", shadowHome, want)
	}
	rel := filepath.Join("Library", "Containers", "com.tencent.xinWeChat", "Data", "Documents", "xwechat_files", "wxid_a", "db_storage", "message", "message_0.db")
	if data, err := os.ReadFile(filepath.Join(shadowHome, rel)); err != nil || string(data) != "db" {
		t.Fatalf("cloned DB missing under shadow home: %q %v", data, err)
	}
	if target, err := os.Readlink(filepath.Join(shadowHome, "Documents")); err != nil || target != shadowHomeRelDocuments() {
		t.Fatalf("Documents link = %q, %v", target, err)
	}
	for _, forbidden := range []string{"Library/Application Support/", "Library/Containers/"} {
		if strings.HasPrefix(shadowHome+"/", home+"/"+forbidden) {
			t.Fatalf("shadow home %s is under ~/%s, where the shadow's data got relocated or adopted", shadowHome, forbidden)
		}
	}
	cleanup()
	cleanup() // must be safe to call twice
	if _, err := os.Lstat(shadowHome); !os.IsNotExist(err) {
		t.Fatalf("shadow home still exists after cleanup: %v", err)
	}
	if data, err := os.ReadFile(src); err != nil || string(data) != "db" {
		t.Fatalf("real container file changed: %q %v", data, err)
	}
}

func TestRemoveShadowHomeRefusesSymlink(t *testing.T) {
	home := t.TempDir()
	t.Setenv("WXKEY_ORIG_HOME", home)
	outside := filepath.Join(home, "keep")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, ".cache", "wx-mcp")); err != nil {
		t.Fatal(err)
	}
	if err := removeShadowHome(); err == nil {
		t.Fatalf("removeShadowHome accepted a symlinked parent")
	}
}

func TestPidsUnderAppIncludesHelpers(t *testing.T) {
	app := "/Users/u/Library/Application Support/wx-mcp/WeChat-shadow.app"
	ps := "  101 " + app + "/Contents/MacOS/WeChat\n" +
		"  102 " + app + "/Contents/Frameworks/crashpad_handler\n" +
		"  103 " + app + "/Contents/MacOS/WeChatAppEx.app/Contents/Frameworks/WeChatAppEx Framework.framework/Versions/C/Helpers/WeChatAppEx Helper (GPU).app/Contents/MacOS/WeChatAppEx Helper (GPU)\n" +
		"  104 /Applications/WeChat.app/Contents/MacOS/WeChat\n" +
		"  105 /Users/u/Library/Application Support/wx-mcp/WeChat-shadow.app.bak/Contents/MacOS/WeChat\n"
	got := pidsUnderApp(ps, app)
	if len(got) != 3 || got[0] != 101 || got[1] != 102 || got[2] != 103 {
		t.Fatalf("pidsUnderApp = %v, want [101 102 103]", got)
	}
}

func TestLSASNsParsesFindOutput(t *testing.T) {
	got := lsASNs("ASN:0x0-0x245245-\"微信\": ASN:0x0-0x253253-\"微信\":\n")
	if len(got) != 2 || got[0] != "ASN:0x0-0x245245:" || got[1] != "ASN:0x0-0x253253:" {
		t.Fatalf("lsASNs = %v", got)
	}
	if got := lsASNs(""); len(got) != 0 {
		t.Fatalf("empty output parsed as %v", got)
	}
}
