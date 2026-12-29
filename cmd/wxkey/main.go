// wxkey extracts WeChat 4.x WCDB master keys from the live WeChat process on
// macOS. Pure Go (purego + Mach VM syscalls). Passively scans WeChat's heap
// for the SQL literal `x'<hex>'` that WCDB constructs when forwarding keys to
// sqlite3_key_v2, then verifies each candidate via SQLCipher 4 page-1 HMAC.
package main

import (
	"bytes"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	userpkg "os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/r266-tech/wxkey/internal/dbfiles"
	"github.com/r266-tech/wxkey/internal/scan"
)

const usage = `wxkey - extract WeChat 4.x WCDB master keys (macOS)

Usage:
  wxkey bootstrap  [--root /path/to/xwechat_files/<wxid>] [--config ~/.config/wxcli/config.json]
  wxkey scan       [--pid N] [--root /path/to/xwechat_files/<wxid>] [--quiet] [--image-key]
  wxkey image-key  [--pid N] [--root /path/to/xwechat_files/<wxid>] [--quiet]
  wxkey setup      [--pid N] [--root ...] [--config ~/.config/wxcli/config.json]
  wxkey doctor     [--pid N] [--root ...] [--config ...] [--quiet] [--scan]
  wxkey resign-wechat
  wxkey list-pids
  wxkey -h | --help

Subcommands:
  bootstrap   One-command first-run setup for humans/agents: checks existing
              config, prepares an ad-hoc signed wechat-cli shadow copy of WeChat
              when needed, runs setup, and only prints a summary (not key
              material). Existing DB-key config still continues when image_key
              is missing, so local image decode can be repaired.
  scan        Scan WeChat memory and print JSON: {pid, root, stats, results[]}.
              results[] entries map a DB salt to its 64-hex master key.
  image-key   Derive the WeChat V4 local image_key from macOS kvcomm cache and
              a local *_t.dat validation sample; falls back to memory scan if
              disk derivation cannot verify a key. This does not read/write DB keys.
  setup       Like scan, but also writes ~/.config/wxcli/config.json so wechat-cli
              can pick up the key on next start. Picks the most populated DB
              under root to publish (typically contact.db or message db).
              Also best-effort scans a WeChat V4 image_key when a *_t.dat
              validation sample exists, so wechat-cli can decode local image .dat.
  doctor      Read-only health check: WeChat process, account dir, DB count,
              libWCDB.dylib presence, and cached key coverage from config.
              It does not scan memory by default; pass --scan for the slower
              live task_for_pid + key coverage check.
  resign-wechat
              Operator diagnostic path: quit WeChat, ad-hoc re-sign
              /Applications/WeChat.app, then reopen it. Bootstrap uses a
              wechat-cli shadow copy by default to avoid App Store app-management
              prompts.
  list-pids   Print one WeChat PID per line (or empty if not running).

Notes:
  - WeChat must be running and have opened at least one DB this session.
  - SIP stays enabled. First-time key extraction uses one route only:
    ad-hoc-signed WeChat + sudo privileges. Bootstrap signs a wechat-cli-managed
    shadow copy when the installed WeChat cannot be modified. wxkey asks for
    the admin password once and stores it in the user's macOS Keychain for
    later unattended refreshes.
  - wxkey will re-launch itself through sudo -S when direct attach fails (set
    WXKEY_NO_ELEVATE=1 to disable that auto-relaunch).
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	startOrphanWatchdog()
	switch os.Args[1] {
	case "-h", "--help", "help":
		fmt.Print(usage)
	case "bootstrap":
		runBootstrap(os.Args[2:])
	case "scan":
		runScan(os.Args[2:], false)
	case "image-key":
		runImageKey(os.Args[2:])
	case "setup":
		runScan(os.Args[2:], true)
	case "doctor":
		runDoctor(os.Args[2:])
	case "resign-wechat":
		runResignWeChat()
	case "list-pids":
		runListPids()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n\n", os.Args[1])
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

type scanFlags struct {
	pid            int
	root           string
	quiet          bool
	config         string
	includeBareHex bool
	liveScan       bool
	imageKey       bool
}

func parseFlags(args []string) scanFlags {
	var f scanFlags
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--quiet":
			f.quiet = true
		case a == "--bare-hex":
			f.includeBareHex = true
		case a == "--image-key":
			f.imageKey = true
		case a == "--scan":
			f.liveScan = true
		case strings.HasPrefix(a, "--pid="):
			n, err := strconv.Atoi(strings.TrimPrefix(a, "--pid="))
			if err != nil {
				dieUsage("invalid --pid: %v", err)
			}
			f.pid = n
		case a == "--pid":
			i++
			if i >= len(args) {
				dieUsage("--pid requires a value")
			}
			n, err := strconv.Atoi(args[i])
			if err != nil {
				dieUsage("invalid --pid: %v", err)
			}
			f.pid = n
		case strings.HasPrefix(a, "--root="):
			f.root = strings.TrimPrefix(a, "--root=")
		case a == "--root":
			i++
			if i >= len(args) {
				dieUsage("--root requires a value")
			}
			f.root = args[i]
		case strings.HasPrefix(a, "--config="):
			f.config = strings.TrimPrefix(a, "--config=")
		case a == "--config":
			i++
			if i >= len(args) {
				dieUsage("--config requires a value")
			}
			f.config = args[i]
		default:
			dieUsage("unknown flag: %s", a)
		}
	}
	if f.config != "" && configWriteIsElevated() {
		validated, err := validateConfigPathForWrite(f.config, true)
		if err != nil {
			dieUsage("unsafe elevated --config: %v", err)
		}
		f.config = validated
	}
	return f
}

type scanOutput struct {
	PID           int             `json:"pid"`
	Root          string          `json:"scan_root"`
	WxID          string          `json:"wxid"`
	Stats         scan.Stats      `json:"stats"`
	Results       []scan.Result   `json:"results"`
	ImageKey      *imageKeyOutput `json:"image_key,omitempty"`
	ImageKeyError string          `json:"image_key_error,omitempty"`
}

type setupOutput struct {
	scanOutput
	ConfigPath string `json:"config_path,omitempty"`
}

type imageKeyCommandOutput struct {
	PID      int             `json:"pid"`
	Root     string          `json:"scan_root"`
	WxID     string          `json:"wxid"`
	ImageKey *imageKeyOutput `json:"image_key,omitempty"`
}

// wxcliConfig is the on-disk schema written to ~/.config/wxcli/config.json
// after a successful `wxkey setup`. The "keys" map carries one per-DB
// SQLCipher 4 enc_key (post-PBKDF2) per file salt. wechat-cli passes them to
// sqlite3_key_v2 as 96-hex `x'<key><salt>'` SQL literals (raw-key path),
// avoiding the 256000-round PBKDF2 on every DB open.
type wxcliConfig struct {
	SchemaVersion int               `json:"schema_version"`
	WxID          string            `json:"wxid"`
	DBRoot        string            `json:"db_root"`
	Keys          map[string]string `json:"keys"`
	ImageKey      string            `json:"image_key,omitempty"`
	ImageXORKey   *int              `json:"image_xor_key,omitempty"`
	KeyEpoch      int64             `json:"key_epoch"`
	// KeyStore is set by wechat-cli 2.x after `wechat-cli keychain migrate`
	// (keys then live in macOS Keychain, not in this file). wxkey only reads it.
	KeyStore string `json:"key_store,omitempty"`
}

func runScan(args []string, doSetup bool) {
	f := parseFlags(args)
	pid := f.pid
	if pid == 0 {
		p, err := pickWeChatPID()
		if err != nil {
			fail("%v", err)
		}
		pid = p
	}
	root := f.root
	if root == "" {
		r, err := pickAccountRoot()
		if err != nil {
			fail("%v", err)
		}
		root = r
	}

	dbs, saltIdx, err := dbfiles.Collect(root)
	if err != nil {
		fail("collect dbs: %v", err)
	}
	logf(f.quiet, "[wxkey] scanning pid=%d root=%s (%d dbs, %d unique salts)\n",
		pid, root, len(dbs), len(saltIdx))

	// Setup uses a two-pass scan: first the fast wrapped SQL literal pattern
	// used by wx-cli/wechat-decrypt, then a slower bare-hex fallback within the
	// same timeout budget. The standalone scan command keeps --bare-hex explicit
	// for diagnostics.
	includeBareHex := f.includeBareHex || doSetup
	var results map[string]scan.Result
	var stats scan.Stats
	if doSetup {
		results, stats, err = runSetupKeyScan(pid, dbs, saltIdx, setupTimeout(), f.quiet)
	} else {
		results, stats, err = runKeyScan(pid, dbs, saltIdx, scan.Options{IncludeReadOnlyRegions: true, IncludeSaltNeighborhood: true, IncludeBareHex: includeBareHex}, 0, f.quiet)
	}
	if err != nil {
		if errors.Is(err, scan.ErrDeadlineExceeded) && doSetup && len(results) > 0 {
			fmt.Fprintf(os.Stderr, "[wxkey] WARNING: scan timed out after %s; writing partial key coverage (%d/%d). Rerun `wxkey setup` after opening missing chats/pages in WeChat.\n",
				stats.Elapsed.Round(time.Second), len(results), len(saltIdx))
		} else {
			// Auto-elevate on permission failure.
			if isPermissionErr(err) && !pidAlive(pid) {
				fail("WeChat process %d exited before wxkey could read it (not a permission problem). Make sure WeChat opens and stays logged in, then rerun `wxkey bootstrap`.", pid)
			}
			if isPermissionErr(err) && !envTrue("WXKEY_NO_ELEVATE") && !envTrue("WXKEY_ELEVATED") {
				logf(f.quiet, "[wxkey] task_for_pid denied; re-launching via stored sudo credential...\n")
				if reErr := reExecElevated(); reErr != nil {
					fail("%s", buildElevateFailHint(reErr, err))
				}
				return // child handled it
			}
			if isPermissionErr(err) {
				printPermissionAdvice(f.quiet, err)
			}
			fail("scan: %v", err)
		}
	}

	wxid := filepath.Base(root)

	out := scanOutput{
		PID:     pid,
		Root:    root,
		WxID:    wxid,
		Stats:   stats,
		Results: collapseResults(results),
	}

	if doSetup || f.imageKey {
		img, err := scanImageKey(pid, root, f.quiet, scanImageKeyTimeout)
		if err != nil {
			out.ImageKeyError = err.Error()
			logf(f.quiet, "[wxkey] image_key scan skipped/failed: %v\n", err)
		} else {
			out.ImageKey = img
		}
	}

	if !doSetup {
		writeJSON(out)
		return
	}

	if len(out.Results) == 0 {
		fail("no keys found — make sure WeChat is logged in and has opened a chat this session")
	}

	cfgPath := f.config
	if cfgPath == "" {
		cfgPath = defaultConfigPath()
	}
	if err := writeKeyConfig(cfgPath, wxid, root, out.Results, out.ImageKey); err != nil {
		fail("write config: %v", err)
	}
	if len(out.Results) < len(saltIdx) {
		fmt.Fprintf(os.Stderr, "[wxkey] WARNING: 部分 key 缺失 (%d/%d). Agent 应继续跑 `wxkey doctor` 轻量定位缺失 DB；只让用户在 WeChat 里打开对应聊天/页面，然后由 agent 重跑 `wxkey setup`。\n",
			len(out.Results), len(saltIdx))
	}
	writeJSON(setupOutput{scanOutput: out, ConfigPath: cfgPath})
}

func writeKeyConfig(cfgPath, wxid, root string, results []scan.Result, imageKey *imageKeyOutput) error {
	return withConfigWriteLock(cfgPath, func(cfgPath string) error {
		keysMap := make(map[string]string, len(results))
		for _, r := range results {
			if r.SaltHex == "" || r.KeyHex == "" {
				continue
			}
			keysMap[r.SaltHex] = r.KeyHex
		}
		existingCfg, hadExistingCfg := readWxcliConfig(cfgPath)
		if hadExistingCfg && sameAccountConfig(existingCfg, wxid, root) {
			for salt, key := range existingCfg.Keys {
				if _, ok := keysMap[salt]; !ok {
					keysMap[salt] = key
				}
			}
		}

		cfg := wxcliConfig{
			SchemaVersion: 2,
			WxID:          wxid,
			DBRoot:        root,
			Keys:          keysMap,
			KeyEpoch:      time.Now().Unix(),
		}
		if imageKey != nil && imageKey.Key != "" {
			cfg.ImageKey = imageKey.Key
			cfg.ImageXORKey = imageKey.XORKey
		} else if hadExistingCfg && sameAccountConfig(existingCfg, wxid, root) {
			cfg.ImageKey = existingCfg.ImageKey
			cfg.ImageXORKey = existingCfg.ImageXORKey
		}
		data, _ := json.MarshalIndent(cfg, "", "  ")
		data = append(data, '\n')
		return writeConfigBytes(cfgPath, data)
	})
}

const defaultSetupTimeout = 3 * time.Minute
const pbkdfEarlyBootstrapScanTimeout = 30 * time.Second
const defaultPBKDFProbeTimeout = 5 * time.Minute

type wechatVersionInfo struct {
	ShortVersion string
	Build        string
	Parts        [3]int
	Parsed       bool
	Err          error
}

type bootstrapKeyStrategy struct {
	Name           string
	Reason         string
	ScanTimeout    time.Duration
	PBKDFPreferred bool
	Version        wechatVersionInfo
}

func runSetupKeyScan(pid int, dbs []dbfiles.DB, saltIdx map[string][]int, timeout time.Duration, quiet bool) (map[string]scan.Result, scan.Stats, error) {
	start := time.Now()
	deadline := time.Time{}
	if timeout > 0 {
		deadline = start.Add(timeout)
	}

	logf(quiet, "[wxkey] pass 1/5: wrapped SQL literal scan\n")
	results, stats, err := runKeyScan(pid, dbs, saltIdx, scan.Options{IncludeReadOnlyRegions: true, Deadline: deadline}, 0, quiet)
	if err != nil && !errors.Is(err, scan.ErrDeadlineExceeded) {
		return results, stats, err
	}
	if len(results) == len(saltIdx) || errors.Is(err, scan.ErrDeadlineExceeded) {
		return results, stats, err
	}

	remainingBudget := remainingScanBudget(deadline, start)
	if !deadline.IsZero() && remainingBudget <= 0 {
		return results, stats, fmt.Errorf("%w after %s", scan.ErrDeadlineExceeded, time.Since(start).Round(time.Second))
	}

	logf(quiet, "[wxkey] pass 2/5: salt-neighborhood raw-key scan (remaining %s)\n", remainingBudget.Round(time.Second))
	saltResults, saltStats, saltErr := runKeyScan(pid, dbs, saltIdx, scan.Options{
		IncludeReadOnlyRegions:  true,
		IncludeSaltNeighborhood: true,
		Deadline:                deadline,
	}, stats.Elapsed, quiet)
	merged := mergeScanResults(results, saltResults)
	cumulativeStats := combineScanStats(stats, saltStats, len(merged), start)
	if saltErr != nil && !errors.Is(saltErr, scan.ErrDeadlineExceeded) {
		return merged, cumulativeStats, saltErr
	}
	if len(merged) == len(saltIdx) || errors.Is(saltErr, scan.ErrDeadlineExceeded) {
		return merged, cumulativeStats, saltErr
	}

	remainingBudget = remainingScanBudget(deadline, start)
	if !deadline.IsZero() && remainingBudget <= 0 {
		return merged, cumulativeStats, fmt.Errorf("%w after %s", scan.ErrDeadlineExceeded, time.Since(start).Round(time.Second))
	}

	logf(quiet, "[wxkey] pass 3/5: binary-layout strong-pattern scan (remaining %s)\n", remainingBudget.Round(time.Second))
	patternResults, patternStats, patternErr := runKeyScan(pid, dbs, saltIdx, scan.Options{
		IncludeBinaryPatterns: true,
		BinaryPatternMode:     scan.BinaryPatternsStrong,
		Deadline:              deadline,
	}, cumulativeStats.Elapsed, quiet)
	merged = mergeScanResults(merged, patternResults)
	cumulativeStats = combineScanStats(cumulativeStats, patternStats, len(merged), start)
	if patternErr != nil && !errors.Is(patternErr, scan.ErrDeadlineExceeded) {
		return merged, cumulativeStats, patternErr
	}
	if len(merged) == len(saltIdx) || errors.Is(patternErr, scan.ErrDeadlineExceeded) {
		return merged, cumulativeStats, patternErr
	}

	remainingBudget = remainingScanBudget(deadline, start)
	if !deadline.IsZero() {
		if remainingBudget <= 0 {
			return merged, cumulativeStats, fmt.Errorf("%w after %s", scan.ErrDeadlineExceeded, time.Since(start).Round(time.Second))
		}
	}
	logf(quiet, "[wxkey] pass 4/5: binary-layout zero-run scan (remaining %s)\n", remainingBudget.Round(time.Second))
	weakResults, weakStats, weakErr := runKeyScan(pid, dbs, saltIdx, scan.Options{
		IncludeBinaryPatterns: true,
		BinaryPatternMode:     scan.BinaryPatternsWeak,
		Deadline:              deadline,
	}, cumulativeStats.Elapsed, quiet)
	merged = mergeScanResults(merged, weakResults)
	cumulativeStats = combineScanStats(cumulativeStats, weakStats, len(merged), start)
	if weakErr != nil && !errors.Is(weakErr, scan.ErrDeadlineExceeded) {
		return merged, cumulativeStats, weakErr
	}
	if len(merged) == len(saltIdx) || errors.Is(weakErr, scan.ErrDeadlineExceeded) {
		return merged, cumulativeStats, weakErr
	}

	remainingBudget = remainingScanBudget(deadline, start)
	if !deadline.IsZero() {
		if remainingBudget <= 0 {
			return merged, cumulativeStats, fmt.Errorf("%w after %s", scan.ErrDeadlineExceeded, time.Since(start).Round(time.Second))
		}
	}
	logf(quiet, "[wxkey] pass 5/5: bare-hex fallback scan (remaining %s)\n", remainingBudget.Round(time.Second))
	fallbackResults, fallbackStats, fallbackErr := runKeyScan(pid, dbs, saltIdx, scan.Options{IncludeReadOnlyRegions: true, IncludeBareHex: true, Deadline: deadline}, cumulativeStats.Elapsed, quiet)
	merged = mergeScanResults(merged, fallbackResults)
	fallbackStats = combineScanStats(cumulativeStats, fallbackStats, len(merged), start)
	return merged, fallbackStats, fallbackErr
}

func runKeyScan(pid int, dbs []dbfiles.DB, saltIdx map[string][]int, opts scan.Options, elapsedOffset time.Duration, quiet bool) (map[string]scan.Result, scan.Stats, error) {
	return scan.RunWithOptions(int32(pid), dbs, saltIdx, opts, offsetProgressFn(quiet, elapsedOffset))
}

func remainingScanBudget(deadline time.Time, start time.Time) time.Duration {
	if deadline.IsZero() {
		return 0
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return 0
	}
	return remaining
}

func combineScanStats(base, next scan.Stats, found int, start time.Time) scan.Stats {
	next.PriorityRegions += base.PriorityRegions
	next.BytesScanned += base.BytesScanned
	next.HexMatches += base.HexMatches
	next.SaltMatches += base.SaltMatches
	next.BinaryPatternMatches += base.BinaryPatternMatches
	next.BareHexMatches += base.BareHexMatches
	next.Verifications += base.Verifications
	next.Found = found
	next.Elapsed = time.Since(start)
	return next
}

func mergeScanResults(base, overlay map[string]scan.Result) map[string]scan.Result {
	out := make(map[string]scan.Result, len(base)+len(overlay))
	for salt, result := range base {
		out[salt] = result
	}
	for salt, result := range overlay {
		out[salt] = result
	}
	return out
}

func runListPids() {
	pids, err := wechatPIDs()
	if err != nil {
		fail("list pids: %v", err)
	}
	for _, p := range pids {
		fmt.Println(p)
	}
}

func runImageKey(args []string) {
	f := parseFlags(args)
	pid := f.pid
	root := f.root
	if root == "" {
		r, err := pickAccountRoot()
		if err != nil {
			fail("%v", err)
		}
		root = r
	}
	img, err := scanImageKey(pid, root, f.quiet, imageKeyScanTimeout())
	if err != nil {
		if isPermissionErr(err) && !pidAlive(pid) {
			fail("WeChat process %d exited before wxkey could read it (not a permission problem). Make sure WeChat opens and stays logged in, then rerun `wxkey bootstrap`.", pid)
		}
		if isPermissionErr(err) && !envTrue("WXKEY_NO_ELEVATE") && !envTrue("WXKEY_ELEVATED") {
			logf(f.quiet, "[wxkey] task_for_pid denied; re-launching via stored sudo credential...\n")
			if reErr := reExecElevated(); reErr != nil {
				fail("%s", buildElevateFailHint(reErr, err))
			}
			return
		}
		if isPermissionErr(err) {
			printPermissionAdvice(f.quiet, err)
		}
		fail("image-key scan: %v", err)
	}
	writeJSON(imageKeyCommandOutput{
		PID:      pid,
		Root:     root,
		WxID:     filepath.Base(root),
		ImageKey: img,
	})
}

func runBootstrap(args []string) {
	f := parseFlags(args)
	cfgPath := f.config
	if cfgPath == "" {
		cfgPath = defaultConfigPath()
	}
	fmt.Println("=== wxkey bootstrap ===")

	existingCfg, existingReady := configReady(cfgPath)
	priorCfg, _ := readWxcliConfig(cfgPath)
	missingKeys, totalSalts := 0, 0
	if existingReady {
		if f.root == "" {
			f.root = existingCfg.DBRoot
		}
		if _, saltIdx, err := dbfiles.Collect(f.root); err == nil {
			totalSalts = len(saltIdx)
			missingKeys = totalSalts - len(cachedFoundSalts(existingCfg.Keys, saltIdx))
		}
	}
	needKeys := !existingReady || missingKeys > 0
	needImage := !existingReady || !configHasImageKey(existingCfg)

	_, sudoErr := readStoredSudoPassword()
	if needKeys || needImage {
		printBootstrapUserNotice(sudoErr != nil)
	}
	if err := ensureStoredSudoPassword(); err != nil {
		fail("prepare stored sudo credential: %v", err)
	}
	if existingReady {
		fmt.Printf("[OK] key config already exists: %s\n", cfgPath)
		fmt.Printf("     wxid=%s db_root=%s keys=%d\n", existingCfg.WxID, existingCfg.DBRoot, len(existingCfg.Keys))
		fmt.Println("     sudo credential is stored in macOS Keychain; wechat-cli can refresh keys without SIP.")
		if !needKeys && !needImage {
			return
		}
		if needKeys {
			fmt.Printf("[INFO] %d/%d local DBs have no cached key; continuing bootstrap to capture them.\n", missingKeys, totalSalts)
			fmt.Println("[INFO] Goal: add missing DB keys to existing config with SIP enabled.")
		} else {
			fmt.Println("[INFO] image_key is missing; continuing bootstrap to refresh image decoding key.")
			fmt.Println("[INFO] Goal: refresh image_key in existing config with SIP enabled.")
		}
	} else {
		fmt.Println("[INFO] Goal: prepare ~/.config/wxcli/config.json with SIP enabled.")
	}
	fmt.Println("[INFO] Admin password is stored once in macOS Keychain for unattended future setup/refresh.")

	if _, err := os.Stat(wechatAppPath); err != nil {
		fail("WeChat app not found at %s: %v", wechatAppPath, err)
	}

	sig := inspectWeChatSignature()
	officialRuntime := sig.Err == nil && sig.Runtime && !sig.AdHoc && !envTrue("WXKEY_BOOTSTRAP_ORIGINAL_WECHAT")
	strategy := selectBootstrapKeyStrategy(wechatAppPath)
	if needKeys && officialRuntime && strategy.PBKDFPreferred {
		printBootstrapStrategy(strategy)
		fmt.Println("[INFO] WeChat has official Hardened Runtime; capturing the account key from a shadow copy running on a cloned data home.")
		res, err := runPBKDFProbeCaptured(f, cfgPath)
		if err != nil {
			fail("%v", err)
		}
		if needImage {
			refreshImageKeyBestEffort(f, cfgPath)
		}
		printBootstrapKeySummary(res, priorCfg)
		return
	}

	setupFlags := f
	var cleanup func()
	if sig.Err != nil {
		fmt.Fprintf(os.Stderr, "[WARN] WeChat signature check failed: %v\n", sig.Err)
		if sig.Raw != "" {
			fmt.Fprintf(os.Stderr, "       codesign output: %s\n", sig.Raw)
		}
	} else if sig.Runtime && !sig.AdHoc {
		if envTrue("WXKEY_BOOTSTRAP_ORIGINAL_WECHAT") {
			fmt.Println("[INFO] WeChat has official Hardened Runtime; applying explicit original-app resign route.")
			if err := runSelfPassthrough("resign-wechat"); err != nil {
				fail("resign-wechat failed: %v", err)
			}
		} else {
			fmt.Println("[INFO] WeChat has official Hardened Runtime; using wechat-cli shadow copy for no-SIP bootstrap.")
			pid, done, err := prepareShadowWeChat(setupFlags.root)
			if err != nil {
				fail("prepare shadow WeChat: %v", err)
			}
			setupFlags.pid = pid
			cleanup = done
		}
	} else if sig.AdHoc {
		fmt.Println("[OK]   WeChat is already ad-hoc signed.")
	} else {
		fmt.Println("[INFO] WeChat signature state is not recognized; trying setup directly.")
	}
	if cleanup != nil {
		defer cleanup()
	}

	if err := ensureWeChatReady(setupFlags.root, setupFlags.pid, 90*time.Second); err != nil {
		fail("%v", err)
	}

	if !needKeys {
		fmt.Println("[INFO] Extracting image_key and updating config...")
		res, err := waitForImageKey(setupFlags, imageKeyWait(), cleanup != nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[wxkey] image_key refresh failed during bootstrap.\n")
			fmt.Fprintf(os.Stderr, "        Open an image in WeChat so a *_t.dat sample exists, then rerun `wxkey bootstrap`.\n")
			fail("%v", err)
		}
		if res.ImageKey == nil || res.ImageKey.Key == "" {
			fail("image-key command returned no image_key")
		}
		if err := writeImageKeyToConfig(cfgPath, res.ImageKey.Key, res.ImageKey.XORKey); err != nil {
			fail("write image_key config: %v", err)
		}
		fmt.Println("[OK]   image_key config updated")
		fmt.Printf("       config: %s\n", cfgPath)
		fmt.Printf("       wxid: %s\n", existingCfg.WxID)
		fmt.Printf("       db_root: %s\n", existingCfg.DBRoot)
		fmt.Println("")
		fmt.Println("Done. wechat-cli can now decode local WeChat V4 image .dat into readable image paths.")
		return
	}

	printBootstrapStrategy(strategy)
	fmt.Printf("[INFO] Extracting keys and writing config (initial scan timeout %s; PBKDF fallback %s)...\n",
		formatDuration(strategy.ScanTimeout), formatDuration(pbkdfProbeTimeout()))
	res, err := runSetupCaptured(setupFlags, strategy.ScanTimeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[wxkey] initial passive scan did not capture DB keys before its deadline.\n")
		fmt.Fprintf(os.Stderr, "        Trying PBKDF breakpoint fallback for WeChat 4.1.x...\n")
		if setupFlags.pid > 0 {
			_ = syscall.Kill(setupFlags.pid, syscall.SIGTERM)
			time.Sleep(1 * time.Second)
		}
		res, err = runPBKDFProbeCaptured(setupFlags, cfgPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "        If WeChat just reopened, wait until it is fully logged in, open one chat, then rerun `wxkey bootstrap`.\n")
			fail("%v", err)
		}
	} else if needsPBKDFFallback, reason := bootstrapNeedsPBKDFFallback(res, strategy); needsPBKDFFallback {
		fmt.Fprintf(os.Stderr, "[wxkey] initial setup produced partial coverage (%s); trying PBKDF breakpoint fallback...\n", reason)
		pbkdfRes, pbkdfErr := runPBKDFProbeCaptured(setupFlags, cfgPath)
		if pbkdfErr != nil {
			fmt.Fprintf(os.Stderr, "[wxkey] PBKDF fallback skipped after partial setup: %v\n", pbkdfErr)
		} else if len(pbkdfRes.Results) > len(res.Results) {
			res = pbkdfRes
		}
	}
	printBootstrapKeySummary(res, priorCfg)
}

// printBootstrapUserNotice tells the human, before anything pops up, what
// bootstrap will do to their WeChat and what (little) they need to do.
func printBootstrapUserNotice(needsAdminPassword bool) {
	fmt.Println("")
	fmt.Println("【请先看】wxkey 接下来会：")
	if needsAdminPassword {
		fmt.Println("  · 弹出一次 Mac 管理员密码框：输入开机密码即可，wxkey 会把它存进你的钥匙串，以后刷新不再询问。")
	}
	fmt.Println("  · 暂时退出你正在用的微信，然后弹出一个“影子微信”窗口。它用你本机数据的副本启动，不会改动你的聊天记录。")
	fmt.Println("  · 影子微信窗口里通常什么都不用做：不用扫码、不用点击，保持它打开，几秒到一两分钟后会自动关闭。")
	fmt.Println("  · 只有当它显示“进入微信”按钮或登录二维码时，才点“进入微信”并在手机上确认登录。")
	fmt.Println("  · 结束后（成功或失败）你的微信会自动重新打开。")
	fmt.Println("")
}

func printBootstrapStrategy(strategy bootstrapKeyStrategy) {
	if strategy.Version.ShortVersion != "" {
		fmt.Printf("[INFO] WeChat version: %s", strategy.Version.ShortVersion)
		if strategy.Version.Build != "" {
			fmt.Printf(" (build %s)", strategy.Version.Build)
		}
		fmt.Println("")
	} else if strategy.Version.Err != nil {
		fmt.Printf("[INFO] WeChat version: unknown (%v)\n", strategy.Version.Err)
	}
	fmt.Printf("[INFO] Key strategy: %s (%s)\n", strategy.Name, strategy.Reason)
}

func printBootstrapKeySummary(res *setupOutput, prior wxcliConfig) {
	fmt.Println("[OK]   key config written")
	fmt.Printf("       config: %s\n", res.ConfigPath)
	fmt.Printf("       wxid: %s\n", res.WxID)
	fmt.Printf("       db_root: %s\n", res.Root)
	fmt.Printf("       keys: %d\n", len(res.Results))
	fmt.Println("")
	fmt.Println("Done. Start wechat-cli now; future key refresh uses stored sudo while SIP stays enabled.")
	if prior.KeyStore == "keychain" {
		fmt.Println("[INFO] 你的 wechat-cli 原本把 key 存在 macOS 钥匙串里；本次新 key 先写进了 config.json。")
		fmt.Println("       wechat-cli 2.0.3+ 下一次读取会自动把它们存回钥匙串，不需要额外操作；")
		fmt.Println("       更早的版本请运行 `wechat-cli keychain migrate`。")
	}
}

// refreshImageKeyBestEffort derives image_key (kvcomm cache first) after a
// PBKDF bootstrap; a failure only warns because DB keys are already saved.
func refreshImageKeyBestEffort(f scanFlags, cfgPath string) {
	res, err := runImageKeyCaptured(f)
	if err != nil || res.ImageKey == nil || res.ImageKey.Key == "" {
		fmt.Fprintf(os.Stderr, "[WARN] image_key not refreshed (%v); open one image in WeChat, then rerun `wxkey bootstrap`.\n", err)
		return
	}
	if err := writeImageKeyToConfig(cfgPath, res.ImageKey.Key, res.ImageKey.XORKey); err != nil {
		fmt.Fprintf(os.Stderr, "[WARN] write image_key config: %v\n", err)
		return
	}
	fmt.Println("[OK]   image_key config updated")
}

// --- helpers ---

func defaultConfigPath() string {
	return filepath.Join(effectiveUserHome(), ".config", "wxcli", "config.json")
}

func configWriteIsElevated() bool {
	return os.Geteuid() == 0 || envTrue("WXKEY_ELEVATED")
}

func validateConfigPathForWrite(path string, elevated bool) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("config path is empty")
	}
	clean, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	if elevated {
		defaultPath, err := filepath.Abs(filepath.Clean(defaultConfigPath()))
		if err != nil {
			return "", err
		}
		if clean != defaultPath {
			return "", fmt.Errorf("elevated wxkey may only write the invoking user's default config %s", defaultPath)
		}
		home, err := filepath.Abs(filepath.Clean(effectiveUserHome()))
		if err != nil {
			return "", err
		}
		rel, err := filepath.Rel(home, clean)
		if err != nil || rel == "." || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return "", fmt.Errorf("elevated config path escapes invoking user's home")
		}
		root, err := os.OpenRoot(home)
		if err != nil {
			return "", fmt.Errorf("open invoking user's home: %w", err)
		}
		defer root.Close()
		if err := rejectRootSymlinkComponents(root, rel, true); err != nil {
			return "", fmt.Errorf("unsafe elevated config path: %w", err)
		}
		return clean, nil
	}
	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("config path must not be a symbolic link")
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("config path is not a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return clean, nil
}

func rejectRootSymlinkComponents(root *os.Root, rel string, allowMissing bool) error {
	current := ""
	parts := strings.Split(filepath.Clean(rel), string(os.PathSeparator))
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("invalid path component")
		}
		current = filepath.Join(current, part)
		info, err := root.Lstat(current)
		if errors.Is(err, os.ErrNotExist) && allowMissing {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("path component %s is a symbolic link", current)
		}
		if i < len(parts)-1 && !info.IsDir() {
			return fmt.Errorf("path component %s is not a directory", current)
		}
		if i == len(parts)-1 && !info.Mode().IsRegular() {
			return fmt.Errorf("config path is not a regular file")
		}
	}
	return nil
}

func openConfigWriteRoot(path string, elevated bool) (string, *os.Root, string, error) {
	clean, err := validateConfigPathForWrite(path, elevated)
	if err != nil {
		return "", nil, "", err
	}
	rootPath := filepath.Dir(clean)
	rel := filepath.Base(clean)
	if elevated {
		rootPath, err = filepath.Abs(filepath.Clean(effectiveUserHome()))
		if err != nil {
			return "", nil, "", err
		}
		rel, err = filepath.Rel(rootPath, clean)
		if err != nil {
			return "", nil, "", err
		}
	} else {
		if err := os.MkdirAll(rootPath, 0o700); err != nil {
			return "", nil, "", fmt.Errorf("mkdir config dir: %w", err)
		}
		if info, err := os.Lstat(rootPath); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", nil, "", fmt.Errorf("config parent is not a trusted directory")
		}
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return "", nil, "", err
	}
	parent := filepath.Dir(rel)
	if err := root.MkdirAll(parent, 0o700); err != nil {
		_ = root.Close()
		return "", nil, "", fmt.Errorf("mkdir config dir: %w", err)
	}
	if err := rejectRootSymlinkComponents(root, rel, true); err != nil {
		_ = root.Close()
		return "", nil, "", fmt.Errorf("unsafe config path: %w", err)
	}
	return clean, root, rel, nil
}

func withConfigWriteLock(path string, fn func(string) error) error {
	elevated := configWriteIsElevated()
	clean, root, rel, err := openConfigWriteRoot(path, elevated)
	if err != nil {
		return err
	}
	defer root.Close()
	if elevated {
		if uid, gid, ok := invokingUserIDs(); ok {
			if err := chownRootParents(root, filepath.Dir(rel), uid, gid); err != nil {
				return err
			}
		}
	}
	lockRel := filepath.Join(filepath.Dir(rel), "."+filepath.Base(rel)+".lock")
	if info, err := root.Lstat(lockRel); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("config lock path is not a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	lockFile, err := root.OpenFile(lockRel, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer lockFile.Close()
	lockInfo, err := lockFile.Stat()
	if err != nil || !lockInfo.Mode().IsRegular() {
		return fmt.Errorf("config lock is not a regular file")
	}
	pathInfo, err := root.Lstat(lockRel)
	if err != nil || pathInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(pathInfo, lockInfo) {
		return fmt.Errorf("config lock path changed during validation")
	}
	if elevated {
		if uid, gid, ok := invokingUserIDs(); ok {
			if err := lockFile.Chown(uid, gid); err != nil {
				return err
			}
		}
	}
	if err := lockFile.Chmod(0o600); err != nil {
		return err
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN) }()
	return fn(clean)
}

func writeConfigBytes(path string, data []byte) error {
	elevated := configWriteIsElevated()
	_, root, rel, err := openConfigWriteRoot(path, elevated)
	if err != nil {
		return err
	}
	defer root.Close()
	parent := filepath.Dir(rel)
	var random [8]byte
	if _, err := cryptorand.Read(random[:]); err != nil {
		return fmt.Errorf("generate config temporary name: %w", err)
	}
	tmpRel := filepath.Join(parent, "."+filepath.Base(rel)+".tmp-"+hex.EncodeToString(random[:]))
	file, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	keepTemp := true
	defer func() {
		_ = file.Close()
		if keepTemp {
			_ = root.Remove(tmpRel)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	if elevated {
		if uid, gid, ok := invokingUserIDs(); ok {
			if err := file.Chown(uid, gid); err != nil {
				return err
			}
			if err := chownRootParents(root, parent, uid, gid); err != nil {
				return err
			}
		}
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := root.Rename(tmpRel, rel); err != nil {
		return err
	}
	keepTemp = false
	return nil
}

func invokingUserIDs() (int, int, bool) {
	info, err := os.Stat(effectiveUserHome())
	if err != nil {
		return 0, 0, false
	}
	sys, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(sys.Uid), int(sys.Gid), true
}

func chownRootParents(root *os.Root, rel string, uid, gid int) error {
	if rel == "." || rel == "" {
		return nil
	}
	current := ""
	for _, part := range strings.Split(filepath.Clean(rel), string(os.PathSeparator)) {
		current = filepath.Join(current, part)
		if err := root.Chown(current, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

func configReady(path string) (wxcliConfig, bool) {
	var cfg wxcliConfig
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, false
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, false
	}
	return cfg, cfg.DBRoot != "" && len(cfg.Keys) > 0
}

func configHasImageKey(cfg wxcliConfig) bool {
	return strings.TrimSpace(cfg.ImageKey) != "" && cfg.ImageXORKey != nil
}

func readWxcliConfig(path string) (wxcliConfig, bool) {
	var cfg wxcliConfig
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, false
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, false
	}
	return cfg, true
}

func sameAccountConfig(cfg wxcliConfig, wxid, root string) bool {
	return cfg.WxID == wxid && filepath.Clean(cfg.DBRoot) == filepath.Clean(root)
}

func runSelfPassthrough(args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

func shadowWeChatPath() string {
	if p := strings.TrimSpace(os.Getenv("WXKEY_SHADOW_WECHAT_APP")); p != "" {
		return p
	}
	return filepath.Join(effectiveUserHome(), "Library", "Application Support", "wx-mcp", "WeChat-shadow.app")
}

func validateShadowWeChatPath(path string) (string, string, string, error) {
	if strings.TrimSpace(path) == "" {
		return "", "", "", fmt.Errorf("shadow WeChat path is empty")
	}
	home, err := filepath.Abs(filepath.Clean(effectiveUserHome()))
	if err != nil {
		return "", "", "", err
	}
	rootPath := filepath.Join(home, "Library", "Application Support", "wx-mcp")
	clean, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", "", "", err
	}
	name := filepath.Base(clean)
	if filepath.Dir(clean) != rootPath || name == "." || name == string(os.PathSeparator) || !strings.HasSuffix(strings.ToLower(name), ".app") {
		return "", "", "", fmt.Errorf("shadow WeChat path must be an .app directly under %s", rootPath)
	}
	return clean, rootPath, name, nil
}

func safeRemoveShadowWeChat(path string) error {
	_, rootPath, name, err := validateShadowWeChatPath(path)
	if err != nil {
		return err
	}
	shadowRoot, err := openManagedShadowRoot(rootPath)
	if err != nil {
		return err
	}
	defer shadowRoot.Close()
	if info, err := shadowRoot.Lstat(name); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("shadow WeChat path must not be a symbolic link")
		}
		if !info.IsDir() {
			return fmt.Errorf("shadow WeChat path is not an app directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return shadowRoot.RemoveAll(name)
}

func openManagedShadowRoot(rootPath string) (*os.Root, error) {
	home, err := filepath.Abs(filepath.Clean(effectiveUserHome()))
	if err != nil {
		return nil, err
	}
	homeRoot, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	defer homeRoot.Close()
	relRoot, err := filepath.Rel(home, rootPath)
	if err != nil || relRoot == "." || filepath.IsAbs(relRoot) || relRoot == ".." || strings.HasPrefix(relRoot, ".."+string(os.PathSeparator)) {
		return nil, fmt.Errorf("shadow root escapes invoking user's home")
	}
	if err := homeRoot.MkdirAll(relRoot, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir shadow parent: %w", err)
	}
	if err := rejectRootDirectorySymlinks(homeRoot, relRoot); err != nil {
		return nil, fmt.Errorf("unsafe shadow parent: %w", err)
	}
	shadowRoot, err := homeRoot.OpenRoot(relRoot)
	if err != nil {
		return nil, err
	}
	openedDir, err := shadowRoot.Open(".")
	if err != nil {
		_ = shadowRoot.Close()
		return nil, err
	}
	openedInfo, statErr := openedDir.Stat()
	_ = openedDir.Close()
	if statErr != nil {
		_ = shadowRoot.Close()
		return nil, statErr
	}
	if err := rejectRootDirectorySymlinks(homeRoot, relRoot); err != nil {
		_ = shadowRoot.Close()
		return nil, fmt.Errorf("shadow parent changed during validation: %w", err)
	}
	pathInfo, err := homeRoot.Lstat(relRoot)
	if err != nil || pathInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(pathInfo, openedInfo) {
		_ = shadowRoot.Close()
		return nil, fmt.Errorf("shadow parent changed during validation")
	}
	return shadowRoot, nil
}

func stageAndPublishShadowWeChat(path string, build func(string) error) error {
	_, rootPath, finalName, err := validateShadowWeChatPath(path)
	if err != nil {
		return err
	}
	root, err := openManagedShadowRoot(rootPath)
	if err != nil {
		return err
	}
	defer root.Close()
	var nonce [12]byte
	if _, err := cryptorand.Read(nonce[:]); err != nil {
		return err
	}
	stageName := ".wxkey-shadow-stage-" + hex.EncodeToString(nonce[:])
	if err := root.Mkdir(stageName, 0o700); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		uid, gid, ok := invokingUserIDs()
		if !ok || uid == 0 {
			_ = root.RemoveAll(stageName)
			return fmt.Errorf("refusing elevated shadow staging without a verified invoking user")
		}
		if err := root.Chown(stageName, uid, gid); err != nil {
			_ = root.RemoveAll(stageName)
			return err
		}
	}
	defer func() { _ = root.RemoveAll(stageName) }()
	stagedRel := filepath.Join(stageName, finalName)
	stagedPath := filepath.Join(rootPath, stagedRel)
	if err := build(stagedPath); err != nil {
		return err
	}
	info, err := root.Lstat(stagedRel)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("staged shadow WeChat is not a real app directory")
	}
	if err := root.RemoveAll(finalName); err != nil {
		return err
	}
	return root.Rename(stagedRel, finalName)
}

func rejectRootDirectorySymlinks(root *os.Root, rel string) error {
	current := ""
	for _, part := range strings.Split(filepath.Clean(rel), string(os.PathSeparator)) {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("invalid directory component")
		}
		current = filepath.Join(current, part)
		info, err := root.Lstat(current)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("directory component %s is a symbolic link", current)
		}
		if !info.IsDir() {
			return fmt.Errorf("directory component %s is not a directory", current)
		}
	}
	return nil
}

func prepareShadowWeChat(root string) (int, func(), error) {
	shadowPath, hadWeChatRunning, err := prepareShadowWeChatCopy()
	if err != nil {
		return 0, nil, err
	}
	restoreOriginal := atFail(func() {
		if hadWeChatRunning {
			reopenOriginalWeChatAfterPBKDF()
		}
	})
	if root == "" {
		if r, err := pickAccountRoot(); err == nil {
			root = r
		}
	}
	home, removeHome, err := prepareShadowHome(root)
	if err != nil {
		restoreOriginal()
		return 0, nil, fmt.Errorf("prepare shadow WeChat home: %w", err)
	}
	removeHome = atFail(removeHome)

	fmt.Println("[INFO] Opening wechat-cli WeChat shadow copy...")
	openArgs := []string{"-n"}
	for _, kv := range shadowHomeEnv(home) {
		openArgs = append(openArgs, "--env", kv)
	}
	openArgs = append(openArgs, shadowPath)
	if err := exec.Command("/usr/bin/open", openArgs...).Run(); err != nil {
		removeHome()
		restoreOriginal()
		return 0, nil, fmt.Errorf("open shadow WeChat: %w", err)
	}
	pid, err := waitForWeChatPIDUnderApp(shadowPath, 90*time.Second)
	if err != nil {
		removeHome()
		restoreOriginal()
		return 0, nil, err
	}

	cleanup := atFail(func() {
		if envTrue("WXKEY_KEEP_SHADOW_WECHAT") {
			return
		}
		_ = exec.Command("/bin/kill", "-TERM", strconv.Itoa(pid)).Run()
		time.Sleep(1 * time.Second)
		killWeChatProcessesUnderApp(shadowPath, syscall.SIGKILL)
		clearStaleLaunchServicesEntries(shadowPath)
		removeHome()
		restoreOriginal()
	})
	return pid, cleanup, nil
}

func prepareShadowWeChatCopy() (string, bool, error) {
	shadowPath, _, _, err := validateShadowWeChatPath(shadowWeChatPath())
	if err != nil {
		return "", false, err
	}
	hadWeChatRunning := false
	if pids, _ := wechatPIDs(); len(pids) > 0 {
		hadWeChatRunning = true
	}

	fmt.Println("[INFO] Preparing wechat-cli WeChat shadow copy...")
	if err := exec.Command("/usr/bin/killall", "WeChat").Run(); err != nil {
		// killall exits non-zero when WeChat is not running. That is fine here.
	}
	time.Sleep(2 * time.Second)

	if err := safeRemoveShadowWeChat(shadowPath); err != nil {
		return "", hadWeChatRunning, fmt.Errorf("remove stale shadow copy %s: %w", shadowPath, err)
	}
	if err := stageAndPublishShadowWeChat(shadowPath, func(stagedPath string) error {
		if out, err := combinedOutputAsInvokingUser("/bin/cp", "-R", wechatAppPath, stagedPath); err != nil {
			return fmt.Errorf("copy WeChat to staged shadow path: %w\n%s", err, strings.TrimSpace(string(out)))
		}
		if out, err := combinedOutputAsInvokingUser("/usr/bin/codesign", "--force", "--deep", "--sign", "-", stagedPath); err != nil {
			return fmt.Errorf("codesign staged shadow WeChat failed: %w\n%s", err, strings.TrimSpace(string(out)))
		}
		sig := inspectAppSignature(stagedPath)
		if sig.Err != nil {
			return fmt.Errorf("inspect staged shadow WeChat signature: %w\n%s", sig.Err, sig.Raw)
		}
		if !sig.AdHoc {
			return fmt.Errorf("staged shadow WeChat is not ad-hoc signed after codesign:\n%s", sig.Raw)
		}
		return nil
	}); err != nil {
		return "", hadWeChatRunning, err
	}
	return shadowPath, hadWeChatRunning, nil
}

func waitForWeChatPIDUnderApp(appPath string, timeout time.Duration) (int, error) {
	deadline := time.Now().Add(timeout)
	for {
		pids, err := wechatPIDs()
		if err != nil {
			return 0, err
		}
		sort.Sort(sort.Reverse(sort.IntSlice(pids)))
		for _, pid := range pids {
			procPath, err := commandPathForPID(pid)
			if err != nil {
				continue
			}
			if pathInsideApp(procPath, appPath) {
				fmt.Printf("[OK]   shadow WeChat PID: %d\n", pid)
				return pid, nil
			}
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("shadow WeChat did not start from %s; open WeChat, finish login, open one chat, then rerun `wxkey bootstrap`", appPath)
		}
		time.Sleep(2 * time.Second)
	}
}

func commandPathForPID(pid int) (string, error) {
	out, err := exec.Command("/bin/ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func pathInsideApp(procPath, appPath string) bool {
	procPath = filepath.Clean(procPath)
	appPath = filepath.Clean(appPath)
	rel, err := filepath.Rel(appPath, procPath)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}

func ensureWeChatReady(root string, pid int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	if pid == 0 {
		if pids, _ := wechatPIDs(); len(pids) == 0 {
			fmt.Println("[INFO] Opening WeChat...")
			_ = exec.Command("/usr/bin/open", wechatAppPath).Run()
		}
	} else if !pidAlive(pid) {
		fmt.Println("[INFO] Opening WeChat...")
		_ = exec.Command("/usr/bin/open", wechatAppPath).Run()
	}
	for {
		readyPID := false
		if pid > 0 {
			readyPID = pidAlive(pid)
		} else if _, err := pickWeChatPID(); err == nil {
			readyPID = true
		}
		if readyPID {
			if root != "" {
				if st, statErr := os.Stat(root); statErr == nil && st.IsDir() {
					return nil
				}
			} else if _, err := pickAccountRoot(); err == nil {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("WeChat is not ready yet; open WeChat, finish login, open one chat, then rerun `wxkey bootstrap`")
		}
		time.Sleep(2 * time.Second)
	}
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return exec.Command("/bin/kill", "-0", strconv.Itoa(pid)).Run() == nil
}

func selectBootstrapKeyStrategy(appPath string) bootstrapKeyStrategy {
	version := detectWeChatVersion(appPath)
	pbkdfPreferred := version.Parsed && versionAtLeast(version.Parts, 4, 1, 10)
	if d, ok := durationEnv("WXKEY_BOOTSTRAP_SCAN_TIMEOUT"); ok {
		return bootstrapKeyStrategy{
			Name:           "env-override",
			Reason:         "WXKEY_BOOTSTRAP_SCAN_TIMEOUT was set",
			ScanTimeout:    d,
			PBKDFPreferred: pbkdfPreferred,
			Version:        version,
		}
	}
	if d, name, ok := firstDurationEnv("WXKEY_SETUP_TIMEOUT", "WXKEY_SCAN_TIMEOUT"); ok {
		return bootstrapKeyStrategy{
			Name:           "env-override",
			Reason:         name + " was set",
			ScanTimeout:    d,
			PBKDFPreferred: pbkdfPreferred,
			Version:        version,
		}
	}

	strategy := bootstrapKeyStrategy{
		Name:        "passive-scan",
		Reason:      "default compatibility path for versions where passive memory scan may still expose DB keys",
		ScanTimeout: defaultSetupTimeout,
		Version:     version,
	}
	if pbkdfPreferred {
		strategy.Name = "pbkdf-early"
		strategy.Reason = "WeChat 4.1.10+ is better served by a short passive probe followed by PBKDF breakpoint capture"
		strategy.ScanTimeout = pbkdfEarlyBootstrapScanTimeout
		strategy.PBKDFPreferred = true
	}
	return strategy
}

func bootstrapNeedsPBKDFFallback(res *setupOutput, strategy bootstrapKeyStrategy) (bool, string) {
	if !strategy.PBKDFPreferred || res == nil || res.Root == "" {
		return false, ""
	}
	_, saltIdx, err := dbfiles.Collect(res.Root)
	if err != nil || len(saltIdx) == 0 {
		return false, ""
	}
	if len(res.Results) >= len(saltIdx) {
		return false, ""
	}
	return true, fmt.Sprintf("%d/%d salts", len(res.Results), len(saltIdx))
}

func detectWeChatVersion(appPath string) wechatVersionInfo {
	infoPath := filepath.Join(appPath, "Contents", "Info.plist")
	shortVersion, err := plistValue(infoPath, "CFBundleShortVersionString")
	if err != nil {
		return wechatVersionInfo{Err: err}
	}
	build, _ := plistValue(infoPath, "CFBundleVersion")
	parts, parsed := parseVersionParts(shortVersion)
	return wechatVersionInfo{
		ShortVersion: shortVersion,
		Build:        build,
		Parts:        parts,
		Parsed:       parsed,
	}
}

func plistValue(infoPath, key string) (string, error) {
	out, err := exec.Command("/usr/libexec/PlistBuddy", "-c", "Print "+key, infoPath).Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func parseVersionParts(raw string) ([3]int, bool) {
	var parts [3]int
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r < '0' || r > '9'
	})
	if len(fields) == 0 {
		return parts, false
	}
	for i := 0; i < len(parts) && i < len(fields); i++ {
		n, err := strconv.Atoi(fields[i])
		if err != nil {
			return parts, false
		}
		parts[i] = n
	}
	return parts, true
}

func versionAtLeast(parts [3]int, major, minor, patch int) bool {
	want := [3]int{major, minor, patch}
	for i := range parts {
		if parts[i] > want[i] {
			return true
		}
		if parts[i] < want[i] {
			return false
		}
	}
	return true
}

func formatDuration(d time.Duration) string {
	if d <= 0 {
		return "none"
	}
	return d.Round(time.Second).String()
}

func runSetupCaptured(f scanFlags, timeout time.Duration) (*setupOutput, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	args := []string{exe, "setup"}
	if f.pid > 0 {
		args = append(args, "--pid", strconv.Itoa(f.pid))
	}
	if f.root != "" {
		args = append(args, "--root", f.root)
	}
	if f.config != "" {
		args = append(args, "--config", f.config)
	}
	commandTimeout := time.Duration(0)
	if timeout > 0 {
		args = append([]string{"WXKEY_SETUP_TIMEOUT=" + timeout.String()}, args...)
		commandTimeout = timeout + 30*time.Second
	}
	out, stderr, err := runChildCaptured(commandTimeout, "/usr/bin/env", args...)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg != "" {
			return nil, fmt.Errorf("setup command failed: %w\n%s", err, msg)
		}
		return nil, fmt.Errorf("setup command failed: %w", err)
	}
	payload := string(out)
	if i := strings.IndexByte(payload, '{'); i >= 0 {
		payload = payload[i:]
	}
	var res setupOutput
	if err := json.Unmarshal([]byte(payload), &res); err != nil {
		return nil, fmt.Errorf("parse setup output: %w (stdout %d bytes)", err, len(out))
	}
	return &res, nil
}

func runImageKeyCaptured(f scanFlags) (*imageKeyCommandOutput, error) {
	return runImageKeyCapturedTo(os.Stderr, f)
}

// runImageKeyCapturedTo is runImageKeyCaptured with the command's stderr, as
// it runs, also written to echo. A failed command's stderr goes with the
// error either way.
func runImageKeyCapturedTo(echo io.Writer, f scanFlags) (*imageKeyCommandOutput, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	args := []string{"image-key", "--quiet"}
	if f.pid > 0 {
		args = append(args, "--pid", strconv.Itoa(f.pid))
	}
	if f.root != "" {
		args = append(args, "--root", f.root)
	}
	out, stderr, err := runChildCapturedTo(echo, imageKeyCommandTimeout(), exe, args...)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg != "" {
			return nil, fmt.Errorf("image-key command failed: %w\n%s", err, msg)
		}
		return nil, fmt.Errorf("image-key command failed: %w", err)
	}
	payload := string(out)
	if i := strings.IndexByte(payload, '{'); i >= 0 {
		payload = payload[i:]
	}
	var res imageKeyCommandOutput
	if err := json.Unmarshal([]byte(payload), &res); err != nil {
		return nil, fmt.Errorf("parse image-key output: %w (stdout %d bytes)", err, len(out))
	}
	return &res, nil
}

// imageKeyCommandTimeout bounds the whole image-key command: its memory scan's
// own limit, plus time for finding the validation sample and for the sudo
// rerun that does the scan on SIP machines.
func imageKeyCommandTimeout() time.Duration {
	return imageKeyScanTimeout() + 15*time.Second
}

// defaultImageKeyWait retries for as long as the PBKDF probe runs, which is
// how long bootstrap already asks a human to wait for a click.
const defaultImageKeyWait = defaultPBKDFProbeTimeout

// imageKeyWait is how long bootstrap keeps retrying the image-key command;
// WXKEY_IMAGE_KEY_WAIT overrides it. 0 means a single attempt.
func imageKeyWait() time.Duration {
	if d, ok := durationEnv("WXKEY_IMAGE_KEY_WAIT"); ok {
		return d
	}
	return defaultImageKeyWait
}

// waitForImageKey runs the image-key command until it returns image_key,
// retrying for up to wait. shadow says whether bootstrap launched a shadow
// copy (otherwise it reads the user's own WeChat); it only picks the wording.
//
// On WeChat 4.2.2 the shadow copy always opens on its "进入微信" lock screen.
// ensureWeChatReady returns a few seconds after launch, long before anyone has
// clicked it, and image_key is not in that process's memory until the shadow
// signs in. The single attempt bootstrap used to make right then could not
// succeed, and the cleanup after it closed the shadow before there was any
// chance to click.
func waitForImageKey(f scanFlags, wait time.Duration, shadow bool) (*imageKeyCommandOutput, error) {
	target := "WeChat"
	if shadow {
		target = "the shadow WeChat"
	}
	echo := imageKeyEcho(wait)
	try := func(toRead scanFlags) (*imageKeyCommandOutput, error) {
		return runImageKeyCapturedTo(echo, toRead)
	}
	return imageKeyWaiter{
		try:    try,
		alive:  imageKeyTargetAlive,
		now:    time.Now,
		sleep:  time.Sleep,
		printf: fmt.Printf,
		target: target,
	}.run(f, wait)
}

// imageKeyEcho is where the image-key command's stderr goes while bootstrap
// waits for image_key: nowhere until the wait is over, because the notice is
// what the person at the Mac should read meanwhile. The command's error block
// ends in "Rerun `wxkey bootstrap`", the one thing not to do while wxkey is
// still waiting. A failed command's stderr goes with the error that ends the
// wait, so nothing is lost. Without a wait there is one attempt, and it
// reports as bootstrap always did.
func imageKeyEcho(wait time.Duration) io.Writer {
	if wait > 0 {
		return io.Discard
	}
	return os.Stderr
}

// imageKeyTargetAlive reports whether the WeChat process image_key is read
// from is still running: the one bootstrap pinned with --pid, or any WeChat
// when the command picks one itself.
func imageKeyTargetAlive(f scanFlags) bool {
	if f.pid > 0 {
		return pidAlive(f.pid)
	}
	pids, err := wechatPIDs()
	return err == nil && len(pids) > 0
}

// imageKeyWaiter retries the image-key command until WeChat holds image_key.
// The funcs exist so tests can stand in for the command, the process, the
// clock and stdout.
type imageKeyWaiter struct {
	try    func(scanFlags) (*imageKeyCommandOutput, error)
	alive  func(scanFlags) bool
	now    func() time.Time
	sleep  func(time.Duration)
	printf func(format string, args ...any) (int, error)
	// target names the process being read: "the shadow WeChat" or "WeChat".
	target string
}

const imageKeyWaitNoticeEvery = 30 * time.Second

// imageKeyWaitLastTry is how long before the deadline the last attempt starts,
// so that it begins in time; it may finish after the deadline.
const imageKeyWaitLastTry = time.Second

const imageKeyWaitNotice = "[INFO] image_key is not in %s's memory yet. If its window shows “进入微信”, click it now (confirm on the phone if WeChat asks); wxkey keeps retrying for up to %s.\n"

// run makes the first attempt at once, so a WeChat that is ready right away is
// handled as before, then retries "not found" results until the deadline of
// wait (wait <= 0: no retry). The last attempt starts up to a second before
// the deadline and may finish after it; none starts later. It only returns
// errors; the caller owns cleanup.
func (w imageKeyWaiter) run(f scanFlags, wait time.Duration) (*imageKeyCommandOutput, error) {
	var deadline time.Time
	if wait > 0 {
		deadline = w.now().Add(wait)
	}
	attempts := 0
	var lastNotice time.Time
	lastTry := false // the coming attempt starts inside the last second, so it is the last
	for {
		attempts++
		res, err := w.try(f)
		if err == nil {
			if res == nil || res.ImageKey == nil || res.ImageKey.Key == "" {
				return nil, errors.New("image-key command returned no image_key")
			}
			return res, nil
		}
		// A single attempt, or a failure another attempt cannot fix, is final.
		if wait <= 0 || !isImageKeyNotFound(err) {
			return nil, err
		}
		if !w.alive(f) {
			return nil, w.exitedErr(f)
		}
		now := w.now()
		remaining := deadline.Sub(now)
		if remaining <= 0 || lastTry {
			return nil, w.gaveUpErr(wait, attempts, err)
		}
		if remaining >= time.Second && (attempts == 1 || now.Sub(lastNotice) >= imageKeyWaitNoticeEvery) {
			w.printf(imageKeyWaitNotice, w.target, formatDuration(remaining))
			lastNotice = now
		}
		pause := imageKeyWaitPause(attempts)
		if pause >= remaining-imageKeyWaitLastTry {
			// The pause would leave no time for another attempt before the
			// deadline: shorten it and make that attempt the last.
			pause, lastTry = max(remaining-imageKeyWaitLastTry, 0), true
		}
		if pause > 0 {
			w.sleep(pause)
			if now := w.now(); !now.Before(deadline) {
				return nil, w.gaveUpErr(wait, attempts, err)
			}
			if !w.alive(f) {
				return nil, w.exitedErr(f)
			}
		}
	}
}

// imageKeyWaitPause is how long to wait after the n-th consecutive "not
// found": short at first, because people click within seconds, then backing
// off so a long wait does not pile up attempts.
func imageKeyWaitPause(failures int) time.Duration {
	pause := 3 * time.Second
	for i := 1; i < failures && pause < 15*time.Second; i++ {
		pause *= 2
	}
	return min(pause, 15*time.Second)
}

func (w imageKeyWaiter) gaveUpErr(wait time.Duration, attempts int, last error) error {
	return fmt.Errorf("image_key did not appear within %s: %s never signed in, or image_key never showed up in its memory. Last of %d attempts: %w",
		formatDuration(wait), w.target, attempts, last)
}

func (w imageKeyWaiter) exitedErr(f scanFlags) error {
	if f.pid > 0 {
		return fmt.Errorf("%s (pid %d) exited before image_key appeared in its memory; rerun `wxkey bootstrap` and keep its window open until wxkey finishes", w.target, f.pid)
	}
	return fmt.Errorf("%s exited before image_key appeared in its memory; rerun `wxkey bootstrap` and keep its window open until wxkey finishes", w.target)
}

// isImageKeyNotFound reports whether err is the image-key command failing
// only because WeChat does not hold image_key yet, which a later attempt can
// find once it signs in. The command reports through its stderr, so this is an
// allowlist of its error lines: the scan ending without the key ("image_key
// not found after N candidates", or "not found within" its time limit) and
// the wrapper the command prints around the error of its elevated rerun. Any
// other error line it printed (no validation sample, task_for_pid refused, a
// killed scan, ...) makes the failure final.
func isImageKeyNotFound(err error) bool {
	if err == nil {
		return false
	}
	const failLine = "[wxkey] ERROR: "
	notFound, notFoundLine := false, failLine+"image-key scan: "+errImageKeyNotFound.Error()+" "
	elevatedLine := failLine + "elevated wxkey run failed: "
	for _, line := range strings.Split(err.Error(), "\n") {
		if !strings.HasPrefix(line, failLine) || strings.HasPrefix(line, elevatedLine) {
			continue
		}
		if !strings.HasPrefix(line, notFoundLine) {
			return false
		}
		notFound = true
	}
	return notFound
}

type pbkdfProbeFile struct {
	Found         map[string]pbkdfProbeFound `json:"found"`
	FoundCount    int                        `json:"found_count"`
	SeenSaltCount int                        `json:"seen_salt_count"`
	DBCount       int                        `json:"db_count"`
	UniqueSalts   int                        `json:"unique_salts"`
	Counters      map[string]int             `json:"counters"`
}

type pbkdfProbeFound struct {
	KeyHex  string `json:"key_hex"`
	SaltHex string `json:"salt_hex"`
	Mode    string `json:"mode"`
	Rounds  int    `json:"rounds"`
	PRF     int    `json:"prf"`
}

type pbkdfProbeTarget struct {
	AppPath string
	ExePath string
	Mode    string
	// StoppedWeChat is set when preparing the shadow copy quit the user's
	// WeChat, so the caller still reopens it afterwards.
	StoppedWeChat bool
}

func runPBKDFProbeCaptured(f scanFlags, cfgPath string) (*setupOutput, error) {
	root := f.root
	if root == "" {
		r, err := pickAccountRoot()
		if err != nil {
			return nil, err
		}
		root = r
	}
	dbs, saltIdx, err := dbfiles.Collect(root)
	if err != nil {
		return nil, fmt.Errorf("collect dbs: %w", err)
	}
	wxid := filepath.Base(root)

	target, err := pbkdfProbeTargetForBootstrap()
	if err != nil {
		return nil, err
	}
	hadWeChatRunning := stopWeChatForPBKDF(target.AppPath) || target.StoppedWeChat
	restoreOriginal := atFail(func() {
		killWeChatProcessesUnderApp(target.AppPath, syscall.SIGKILL)
		if hadWeChatRunning {
			reopenOriginalWeChatAfterPBKDF()
		}
	})
	defer restoreOriginal()
	time.Sleep(1 * time.Second)

	childHome := ""
	if target.Mode == "shadow" {
		home, removeHome, err := prepareShadowHome(root)
		if err != nil {
			return nil, fmt.Errorf("prepare shadow WeChat home: %w", err)
		}
		defer atFail(removeHome)()
		childHome = home
		logf(f.quiet, "[wxkey] shadow home: %s\n", home)
	}

	tmpDir, err := os.MkdirTemp("", "wxkey-pbkdf-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)
	scriptPath := filepath.Join(tmpDir, "probe.py")
	outPath := filepath.Join(tmpDir, "keys.json")
	if err := os.WriteFile(scriptPath, []byte(pbkdfProbePython), 0o700); err != nil {
		return nil, err
	}

	lldbPy, err := exec.Command("/usr/bin/lldb", "-P").Output()
	if err != nil {
		return nil, fmt.Errorf("lldb python path unavailable: %w", err)
	}
	lldbPyPath := strings.TrimSpace(string(lldbPy))
	if lldbPyPath == "" {
		return nil, fmt.Errorf("lldb python path is empty")
	}

	timeout := pbkdfProbeTimeout()
	args := []string{
		"PYTHONPATH=" + lldbPyPath,
		"/usr/bin/python3", scriptPath,
		"--exe", target.ExePath,
		"--root", root,
		"--out", outPath,
		"--timeout", strconv.Itoa(int(timeout.Seconds())),
	}
	if envTrue("WXKEY_PBKDF_EARLY_STOP") {
		args = append(args, "--early-stop")
	}
	if childHome != "" {
		args = append(args, "--child-home", childHome)
	}
	logf(f.quiet, "[wxkey] PBKDF fallback: launching %s WeChat under LLDB (timeout %s)\n", target.Mode, timeout.Round(time.Second))
	commandTimeout := time.Duration(0)
	if timeout > 0 {
		commandTimeout = timeout + 15*time.Second
	}
	_, stderr, runErr := runChildCaptured(commandTimeout, "/usr/bin/env", args...)
	killWeChatProcessesUnderApp(target.AppPath, syscall.SIGKILL)
	if target.Mode == "shadow" {
		clearStaleLaunchServicesEntries(target.AppPath)
	}

	probe, parseErr := readPBKDFProbeFile(outPath)
	if parseErr != nil {
		if runErr != nil {
			return nil, fmt.Errorf("PBKDF fallback failed: %w\n%s", runErr, strings.TrimSpace(stderr))
		}
		return nil, parseErr
	}
	if len(probe.Found) == 0 {
		if runErr != nil {
			return nil, fmt.Errorf("PBKDF fallback found no keys: %w\n%s\n%s", runErr, strings.TrimSpace(stderr), pbkdfNoKeyDiagnosis(probe, root))
		}
		return nil, fmt.Errorf("PBKDF fallback found no keys\n%s", pbkdfNoKeyDiagnosis(probe, root))
	}

	results := pbkdfProbeResults(root, probe, dbs)
	if len(results) == 0 {
		return nil, fmt.Errorf("PBKDF fallback returned keys, but none mapped to local DB salts")
	}
	if err := writeKeyConfig(cfgPath, wxid, root, results, nil); err != nil {
		return nil, fmt.Errorf("write PBKDF config: %w", err)
	}
	if len(results) < len(saltIdx) {
		fmt.Fprintf(os.Stderr, "[wxkey] WARNING: PBKDF fallback got partial key coverage (%d/%d). Core opened DBs are usable; rerun bootstrap after opening missing pages if needed.\n",
			len(results), len(saltIdx))
	}
	return &setupOutput{
		scanOutput: scanOutput{
			PID:     0,
			Root:    root,
			WxID:    wxid,
			Stats:   scan.Stats{Found: len(results), Verifications: probe.Counters["hits"]},
			Results: results,
		},
		ConfigPath: cfgPath,
	}, nil
}

func pbkdfProbeTargetForBootstrap() (pbkdfProbeTarget, error) {
	if appPath := strings.TrimSpace(os.Getenv("WXKEY_PBKDF_WECHAT_APP")); appPath != "" {
		exePath := filepath.Join(appPath, "Contents", "MacOS", "WeChat")
		if _, err := os.Stat(exePath); err != nil {
			return pbkdfProbeTarget{}, fmt.Errorf("PBKDF target executable not found under WXKEY_PBKDF_WECHAT_APP: %w", err)
		}
		return pbkdfProbeTarget{AppPath: appPath, ExePath: exePath, Mode: "custom"}, nil
	}

	originalExe := filepath.Join(wechatAppPath, "Contents", "MacOS", "WeChat")
	sig := inspectWeChatSignature()
	if sig.Err == nil && sig.AdHoc {
		if _, err := os.Stat(originalExe); err != nil {
			return pbkdfProbeTarget{}, fmt.Errorf("original WeChat executable not found: %w", err)
		}
		return pbkdfProbeTarget{AppPath: wechatAppPath, ExePath: originalExe, Mode: "original ad-hoc"}, nil
	}

	shadowPath := shadowWeChatPath()
	shadowExe := filepath.Join(shadowPath, "Contents", "MacOS", "WeChat")
	stopped := false
	if _, err := os.Stat(shadowExe); err != nil || shadowWeChatStale(shadowPath) {
		// Preparing the copy quits the user's WeChat; report that so it is
		// reopened. Dropping it left WeChat closed after a first install or
		// a WeChat update.
		var prepErr error
		shadowPath, stopped, prepErr = prepareShadowWeChatCopy()
		if prepErr != nil {
			if stopped {
				reopenOriginalWeChatAfterPBKDF()
			}
			return pbkdfProbeTarget{}, prepErr
		}
		shadowExe = filepath.Join(shadowPath, "Contents", "MacOS", "WeChat")
	}
	return pbkdfProbeTarget{AppPath: shadowPath, ExePath: shadowExe, Mode: "shadow", StoppedWeChat: stopped}, nil
}

// shadowWeChatStale reports whether the shadow copy was built from a different
// WeChat build than the installed one (WeChat auto-updates in place).
func shadowWeChatStale(shadowPath string) bool {
	installed := detectWeChatVersion(wechatAppPath)
	shadow := detectWeChatVersion(shadowPath)
	if installed.Err != nil || shadow.Err != nil {
		return installed.Err == nil
	}
	return installed.ShortVersion != shadow.ShortVersion || installed.Build != shadow.Build
}

func stopWeChatForPBKDF(targetAppPath string) bool {
	pids, _ := wechatPIDs()
	if len(pids) == 0 {
		return false
	}
	fmt.Println("[INFO] Stopping existing WeChat before PBKDF fallback so LLDB owns the decrypting instance...")
	for _, pid := range pids {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	time.Sleep(2 * time.Second)
	killWeChatProcessesUnderApp(targetAppPath, syscall.SIGKILL)
	for _, pid := range pids {
		if pidAlive(pid) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	return true
}

func reopenOriginalWeChatAfterPBKDF() {
	if envTrue("WXKEY_NO_REOPEN_ORIGINAL_WECHAT") {
		return
	}
	_ = exec.Command("/usr/bin/open", wechatAppPath).Run()
}

func pbkdfProbeTimeout() time.Duration {
	if d, ok := durationEnv("WXKEY_PBKDF_PROBE_TIMEOUT"); ok {
		return d
	}
	return defaultPBKDFProbeTimeout
}

func pbkdfNoKeyDiagnosis(probe pbkdfProbeFile, root string) string {
	hits := probe.Counters["hits"]
	stops := probe.Counters["stops"]
	kdfHits := probe.Counters["kdf_256k_salt_hits"]
	macHits := probe.Counters["mac_kdf_salt_hits"]
	summary := fmt.Sprintf("PBKDF diagnostics: dbs=%d unique_salts=%d breakpoint_stops=%d pbkdf_calls=%d matching_db_salt_calls=%d matching_mac_salt_calls=%d root=%s",
		probe.DBCount, probe.UniqueSalts, stops, hits, kdfHits, macHits, root)
	switch {
	case hits == 0:
		return summary + "\n影子微信没有登录成功，所以没有解密数据库。请重跑 `wxkey bootstrap`，在弹出的影子微信窗口点“进入微信”，并在手机上确认登录。" +
			"\nNo PBKDF calls were observed. Keep the LLDB-launched WeChat window logged in, open one normal chat so WeChat decrypts DBs, then rerun `wxkey bootstrap`. On slow machines use `WXKEY_PBKDF_PROBE_TIMEOUT=5m wxkey bootstrap`."
	case kdfHits == 0 && macHits == 0:
		return summary + "\nPBKDF ran, but none of its salts matched this DB root. This usually means wxkey selected the wrong WeChat account directory; pass the correct `--root .../xwechat_files/<wxid>` or set WECHAT_CLI_DB_ROOT." +
			" If the shadow's own data path (the WeChatAppEx --wechat-files-path shown by ps) is not under the shadow home printed above, macOS relocated that HOME and the shadow opened fresh, empty DBs there instead of the cloned ones."
	default:
		return summary + "\nPBKDF ran and matched local DB salts, but no derived key verified page-1 HMAC. This WeChat build may have changed key derivation; update wechat-cli/wxkey and send this diagnostic line to the maintainer."
	}
}

func firstDurationEnv(names ...string) (time.Duration, string, bool) {
	for _, name := range names {
		if d, ok := durationEnv(name); ok {
			return d, name, true
		}
	}
	return 0, "", false
}

func durationEnv(name string) (time.Duration, bool) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 0, false
	}
	if d, err := time.ParseDuration(raw); err == nil {
		return d, true
	}
	if sec, err := strconv.Atoi(raw); err == nil {
		return time.Duration(sec) * time.Second, true
	}
	return 0, false
}

func readPBKDFProbeFile(path string) (pbkdfProbeFile, error) {
	var out pbkdfProbeFile
	data, err := os.ReadFile(path)
	if err != nil {
		return out, fmt.Errorf("read PBKDF result: %w", err)
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return out, fmt.Errorf("parse PBKDF result: %w", err)
	}
	return out, nil
}

func pbkdfProbeResults(root string, probe pbkdfProbeFile, dbs []dbfiles.DB) []scan.Result {
	bySalt := make(map[string]dbfiles.DB, len(dbs))
	for _, db := range dbs {
		bySalt[hex.EncodeToString(db.Salt)] = db
	}
	results := make([]scan.Result, 0, len(probe.Found))
	for rel, hit := range probe.Found {
		salt := strings.ToLower(strings.TrimSpace(hit.SaltHex))
		key := strings.ToLower(strings.TrimSpace(hit.KeyHex))
		if len(salt) != 32 || len(key) != 64 {
			continue
		}
		db, ok := bySalt[salt]
		if !ok {
			db = dbfiles.DB{Rel: rel, Path: filepath.Join(root, rel)}
		}
		mode := hit.Mode
		if mode == "" {
			mode = "password"
		}
		results = append(results, scan.Result{
			DBRel:    db.Rel,
			DBPath:   db.Path,
			SaltHex:  salt,
			KeyHex:   key,
			VerifyAs: mode,
		})
	}
	sort.SliceStable(results, func(i, j int) bool {
		return results[i].DBRel < results[j].DBRel
	})
	return results
}

// killWeChatProcessesUnderApp signals every process whose executable lives
// inside appPath: the main WeChat plus its helpers (crashpad_handler,
// WeChatAppEx*, XPlayer, WeApp...), which otherwise outlive a killed shadow.
// clearStaleLaunchServicesEntries drops LaunchServices records left behind by
// a shadow WeChat that died without telling LaunchServices. The shadow shares
// the bundle id com.tencent.xinWeChat, and while such a record exists the
// real WeChat sees "another instance" at launch and exits with status 255.
func clearStaleLaunchServicesEntries(appPath string) {
	out, err := exec.Command("/usr/bin/lsappinfo", "find", "bundlepath="+appPath).Output()
	if err != nil {
		return
	}
	for _, asn := range lsASNs(string(out)) {
		_ = exec.Command("/usr/bin/lsappinfo", "quit", "-asn", asn, "-exitstatus", "0").Run()
	}
}

var lsASNPattern = regexp.MustCompile(`ASN:(0x[0-9a-fA-F]+-0x[0-9a-fA-F]+)`)

func lsASNs(out string) []string {
	var asns []string
	for _, m := range lsASNPattern.FindAllStringSubmatch(out, -1) {
		asns = append(asns, "ASN:"+m[1]+":")
	}
	return asns
}

func killWeChatProcessesUnderApp(appPath string, sig syscall.Signal) {
	out, err := exec.Command("/bin/ps", "-axo", "pid=,comm=").Output()
	if err != nil {
		return
	}
	for _, pid := range pidsUnderApp(string(out), appPath) {
		if pid != os.Getpid() {
			_ = syscall.Kill(pid, sig)
		}
	}
}

func pidsUnderApp(psOutput, appPath string) []int {
	var pids []int
	for _, line := range strings.Split(psOutput, "\n") {
		fields := strings.SplitN(strings.TrimSpace(line), " ", 2)
		if len(fields) != 2 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 0 {
			continue
		}
		if pathInsideApp(strings.TrimSpace(fields[1]), appPath) {
			pids = append(pids, pid)
		}
	}
	return pids
}

const pbkdfProbePython = `
import argparse
import hashlib
import hmac
import json
import os
import time

import lldb

PAGE_SIZE = 4096
SALT_SIZE = 16
KEY_SIZE = 32
HMAC_SIZE = 64
KDF_ITER = 256000
CORE_DB_RELS = (
    "db_storage/contact/contact.db",
    "db_storage/session/session.db",
    "db_storage/message/message_0.db",
)

def build_db_maps(root):
    dbs = []
    salt_to_db = {}
    macsalt_to_db = {}
    db_storage = os.path.join(root, "db_storage")
    for dirpath, dirnames, names in os.walk(db_storage):
        # Skip WCDB repair backups (<name>.db.factory/<ts>/<name>.db); see dbfiles.Collect.
        dirnames[:] = [d for d in dirnames if not d.endswith(".factory")]
        for name in names:
            if not name.endswith(".db") or name.endswith("-wal") or name.endswith("-shm"):
                continue
            path = os.path.join(dirpath, name)
            if os.path.getsize(path) < PAGE_SIZE:
                continue
            with open(path, "rb") as f:
                page1 = f.read(PAGE_SIZE)
            salt = page1[:SALT_SIZE]
            rel = os.path.relpath(path, root)
            rec = {"rel": rel, "path": path, "page1": page1, "salt": salt}
            dbs.append(rec)
            salt_to_db.setdefault(salt, []).append(rec)
            macsalt = bytes([b ^ 0x3A for b in salt])
            macsalt_to_db.setdefault(macsalt, []).append(rec)
    return dbs, salt_to_db, macsalt_to_db

def verify_enc_key(enc_key, page1):
    if len(enc_key) != KEY_SIZE or len(page1) < PAGE_SIZE:
        return False
    salt = page1[:SALT_SIZE]
    macsalt = bytes([b ^ 0x3A for b in salt])
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, macsalt, 2, KEY_SIZE)
    body = page1[SALT_SIZE:PAGE_SIZE - HMAC_SIZE] + (1).to_bytes(4, "little")
    digest = hmac.new(mac_key, body, hashlib.sha512).digest()
    return hmac.compare_digest(digest, page1[PAGE_SIZE - HMAC_SIZE:PAGE_SIZE])

def read_mem(process, addr, size):
    err = lldb.SBError()
    data = process.ReadMemory(addr, size, err)
    if not err.Success() or len(data) != size:
        return b""
    return bytes(data)

def reg_u(frame, name):
    return frame.FindRegister(name).GetValueAsUnsigned()

def pbkdf_args(process, frame):
    arch = process.GetTarget().GetTriple().split("-", 1)[0]
    if arch in ("arm64", "arm64e", "aarch64"):
        return tuple(reg_u(frame, name) for name in ("x1", "x2", "x3", "x4", "x5", "x6"))
    if arch == "x86_64":
        # The seventh SysV argument is at the caller's stack pointer (CFA).
        rounds = read_mem(process, frame.GetCFA(), 4)
        if len(rounds) != 4:
            raise RuntimeError("cannot read PBKDF rounds argument")
        return tuple(reg_u(frame, name) for name in ("rsi", "rdx", "rcx", "r8", "r9")) + (int.from_bytes(rounds, "little"),)
    raise RuntimeError("unsupported PBKDF target architecture: " + arch)

def write_result(path, dbs, salt_to_db, found, seen, counters):
    result = {
        "found": found,
        "found_count": len(found),
        "seen_salt_count": len(seen),
        "db_count": len(dbs),
        "unique_salts": len(salt_to_db),
        "counters": counters,
    }
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(result, f, indent=2)
    os.replace(tmp, path)

def should_stop_early(found, seen, salt_to_db, early_stop, counters):
    if len(seen) >= len(salt_to_db):
        return True
    if counters.get("master_key"):
        # Every key derivable from the master password is already derived;
        # waiting for more PBKDF calls cannot add coverage.
        return True
    if not early_stop:
        return False
    core_salts = {
        salt
        for salt, records in salt_to_db.items()
        for rec in records
        if rec["rel"] in CORE_DB_RELS
    }
    if core_salts and not core_salts.issubset(seen):
        return False
    target = max(len(core_salts), (len(salt_to_db) * 9 + 9) // 10)
    if target <= 0:
        target = 1
    return bool(found) and len(seen) >= target

def derive_all_from_master(password, prf, salt_to_db, found, seen, counters):
    # WeChat 4.x derives every DB key from one per-account 32-byte password:
    # enc_key = PBKDF2-HMAC-SHA512(password, db_salt, 256000). Once one call
    # verifies, derive the rest offline, including DBs WeChat never opens.
    changed = False
    for salt, records in salt_to_db.items():
        pending = [db for db in records if db["rel"] not in found]
        if not pending:
            continue
        enc_key = hashlib.pbkdf2_hmac("sha512", password, salt, KDF_ITER, KEY_SIZE)
        for db in pending:
            if verify_enc_key(enc_key, db["page1"]):
                found[db["rel"]] = {"key_hex": enc_key.hex(), "salt_hex": db["salt"].hex(), "mode": "password", "rounds": KDF_ITER, "prf": prf}
                seen.add(db["salt"])
                changed = True
    counters["found"] = len(found)
    counters["master_key"] = 1
    return changed

def handle_hit(process, frame, salt_to_db, macsalt_to_db, found, seen, counters):
    password_ptr, password_len, salt_ptr, salt_len, prf, rounds = pbkdf_args(process, frame)
    counters["hits"] += 1
    if salt_len != SALT_SIZE or password_len == 0 or password_len > 256:
        return False
    salt_arg = read_mem(process, salt_ptr, SALT_SIZE)
    if len(salt_arg) != SALT_SIZE:
        return False
    changed = False
    if rounds == KDF_ITER and salt_arg in salt_to_db:
        password = read_mem(process, password_ptr, password_len)
        if len(password) != password_len:
            return False
        counters["kdf_256k_salt_hits"] += 1
        enc_key = hashlib.pbkdf2_hmac("sha512", password, salt_arg, KDF_ITER, KEY_SIZE)
        verified = False
        for db in salt_to_db[salt_arg]:
            if not verify_enc_key(enc_key, db["page1"]):
                continue
            verified = True
            if db["rel"] in found:
                continue
            found[db["rel"]] = {"key_hex": enc_key.hex(), "salt_hex": db["salt"].hex(), "mode": "password", "rounds": rounds, "prf": prf}
            seen.add(db["salt"])
            counters["found"] = len(found)
            changed = True
        if verified and not counters.get("master_key") and password_len == KEY_SIZE:
            changed = derive_all_from_master(password, prf, salt_to_db, found, seen, counters) or changed
        return changed
    if rounds == 2 and salt_arg in macsalt_to_db and password_len == KEY_SIZE:
        enc_key = read_mem(process, password_ptr, KEY_SIZE)
        if len(enc_key) != KEY_SIZE:
            return False
        counters["mac_kdf_salt_hits"] += 1
        for db in macsalt_to_db[salt_arg]:
            if db["rel"] in found:
                continue
            if verify_enc_key(enc_key, db["page1"]):
                found[db["rel"]] = {"key_hex": enc_key.hex(), "salt_hex": db["salt"].hex(), "mode": "enc_key", "rounds": rounds, "prf": prf}
                seen.add(db["salt"])
                counters["found"] = len(found)
                changed = True
    return changed

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--timeout", type=float, default=90)
    ap.add_argument("--early-stop", action="store_true")
    ap.add_argument("--child-home", default="")
    args = ap.parse_args()
    dbs, salt_to_db, macsalt_to_db = build_db_maps(args.root)
    debugger = lldb.SBDebugger.Create()
    # Async mode: a synchronous Continue() blocks until the next stop, so a
    # shadow that never reaches PBKDF (e.g. waiting on its login screen) would
    # hang past --timeout and get SIGKILLed while still traced, leaving a stale
    # LaunchServices entry that stops the user's real WeChat from launching.
    debugger.SetAsync(True)
    target = debugger.CreateTarget(args.exe)
    if not target.IsValid():
        raise RuntimeError("invalid target")
    bp = target.BreakpointCreateByName("CCKeyDerivationPBKDF")
    if not bp.IsValid() or bp.GetNumLocations() == 0:
        raise RuntimeError("CCKeyDerivationPBKDF breakpoint did not resolve")
    launch_info = lldb.SBLaunchInfo([])
    if args.child_home:
        # Run the shadow on a cloned home: macOS App Data protection blocks it
        # from the official WeChat container. CFFIXED_USER_HOME drives
        # NSHomeDirectory(); HOME covers POSIX callers.
        launch_info.SetEnvironmentEntries(["HOME=" + args.child_home, "CFFIXED_USER_HOME=" + args.child_home], True)
    listener = debugger.GetListener()
    process = target.Launch(launch_info, lldb.SBError())
    if not process.IsValid():
        raise RuntimeError("launch failed")
    found = {}
    seen = set()
    counters = {"hits": 0, "kdf_256k_salt_hits": 0, "mac_kdf_salt_hits": 0, "stops": 0, "found": 0, "early_stop": 0, "master_key": 0, "exited": 0}
    deadline = time.time() + args.timeout
    event = lldb.SBEvent()
    try:
        while time.time() < deadline:
            if not listener.WaitForEvent(1, event):
                continue
            if not lldb.SBProcess.EventIsProcessEvent(event):
                continue
            state = lldb.SBProcess.GetStateFromEvent(event)
            if state in (lldb.eStateExited, lldb.eStateCrashed, lldb.eStateDetached):
                counters["exited"] = 1
                break
            if state != lldb.eStateStopped or lldb.SBProcess.GetRestartedFromEvent(event):
                continue
            counters["stops"] += 1
            changed = False
            for i in range(process.GetNumThreads()):
                thread = process.GetThreadAtIndex(i)
                if thread.GetStopReason() != lldb.eStopReasonBreakpoint:
                    continue
                changed = handle_hit(process, thread.GetFrameAtIndex(0), salt_to_db, macsalt_to_db, found, seen, counters) or changed
            if changed:
                write_result(args.out, dbs, salt_to_db, found, seen, counters)
            if should_stop_early(found, seen, salt_to_db, args.early_stop, counters):
                counters["early_stop"] = 1
                break
            process.Continue()
    finally:
        write_result(args.out, dbs, salt_to_db, found, seen, counters)
        # Kill through the debugger so debugserver reaps the shadow and macOS
        # sees a normal exit; the shadow has nothing left to do either way.
        try:
            if process.GetState() not in (lldb.eStateExited, lldb.eStateDetached):
                process.Kill()
                end = time.time() + 5
                while time.time() < end and process.GetState() != lldb.eStateExited:
                    listener.WaitForEvent(1, event)
        except Exception:
            pass

if __name__ == "__main__":
    main()
`

func setupTimeout() time.Duration {
	if d, _, ok := firstDurationEnv("WXKEY_SETUP_TIMEOUT", "WXKEY_SCAN_TIMEOUT"); ok {
		return d
	}
	return defaultSetupTimeout
}

func setupCommandTimeout() time.Duration {
	scanTimeout := setupTimeout()
	if scanTimeout <= 0 {
		return 0
	}
	return scanTimeout + 30*time.Second
}

func runChildCaptured(timeout time.Duration, exe string, args ...string) ([]byte, string, error) {
	return runChildCapturedTo(os.Stderr, timeout, exe, args...)
}

// runChildCapturedTo is runChildCaptured with the command's stderr, as it
// runs, also written to echo. The stderr is returned either way.
func runChildCapturedTo(echo io.Writer, timeout time.Duration, exe string, args ...string) ([]byte, string, error) {
	cmd := exec.Command(exe, args...)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = io.MultiWriter(echo, &stderr)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, "", err
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	if timeout <= 0 {
		err := <-done
		return stdout.Bytes(), stderr.String(), err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case err := <-done:
		return stdout.Bytes(), stderr.String(), err
	case <-timer.C:
		killProcessGroup(cmd.Process.Pid)
		err := <-done
		if err == nil {
			err = fmt.Errorf("command exited after timeout")
		}
		return stdout.Bytes(), stderr.String(), fmt.Errorf("timed out after %s: %w", timeout.Round(time.Second), err)
	}
}

func killProcessGroup(pid int) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	time.Sleep(750 * time.Millisecond)
	_ = syscall.Kill(-pid, syscall.SIGKILL)
}

func writeImageKeyToConfig(path, key string, xorKey *int) error {
	return withConfigWriteLock(path, func(path string) error {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var cfg wxcliConfig
		if err := json.Unmarshal(data, &cfg); err != nil {
			return err
		}
		cfg.ImageKey = strings.TrimSpace(key)
		cfg.ImageXORKey = xorKey
		out, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return err
		}
		out = append(out, '\n')
		return writeConfigBytes(path, out)
	})
}

func effectiveUserHome() string {
	// reExecElevated forwards the invoking user's HOME explicitly when it
	// spawns the elevated (root) child via sudo. Trust that first —
	// stat /dev/console and SUDO_USER are both unreliable in non-sudo paths
	// (e.g. GUI prompts under fast user switching / locked screen /
	// headless sessions).
	if h := strings.TrimSpace(os.Getenv("WXKEY_ORIG_HOME")); h != "" {
		return h
	}
	if u := strings.TrimSpace(os.Getenv("SUDO_USER")); u != "" && u != "root" {
		return filepath.Join("/Users", u)
	}
	if os.Geteuid() == 0 {
		if out, err := exec.Command("/usr/bin/stat", "-f", "%Su", "/dev/console").Output(); err == nil {
			u := strings.TrimSpace(string(out))
			if u != "" && u != "root" && u != "loginwindow" {
				return filepath.Join("/Users", u)
			}
		}
	}
	home, _ := os.UserHomeDir()
	return home
}

func wechatPIDs() ([]int, error) {
	out, err := exec.Command("/usr/bin/pgrep", "-x", "WeChat").Output()
	if err != nil {
		// pgrep returns exit 1 when no match - treat as empty list, not error.
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 {
			return nil, nil
		}
		return nil, err
	}
	var pids []int
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(line))
		if err == nil && n > 0 {
			pids = append(pids, n)
		}
	}
	return pids, nil
}

func pickWeChatPID() (int, error) {
	pids, err := wechatPIDs()
	if err != nil {
		return 0, err
	}
	if len(pids) == 0 {
		return 0, fmt.Errorf("WeChat process not running")
	}
	// pick highest pid (most recent main process)
	max := pids[0]
	for _, p := range pids[1:] {
		if p > max {
			max = p
		}
	}
	return max, nil
}

// pickAccountRoot finds an active WeChat account directory under one of the
// known WeChat 4.x storage roots. Returns the directory whose db_storage
// has the most recently-modified file (i.e., the live account).
func pickAccountRoot() (string, error) {
	home := effectiveUserHome()
	roots := []string{
		filepath.Join(home, "Library", "Containers", "com.tencent.xinWeChat", "Data", "Documents", "xwechat_files"),
	}
	// WeChat 4.0.5+: Application Support/com.tencent.xinWeChat/<version>/<wxid>/
	asRoot := filepath.Join(home, "Library", "Containers", "com.tencent.xinWeChat", "Data", "Library", "Application Support", "com.tencent.xinWeChat")
	if entries, err := os.ReadDir(asRoot); err == nil {
		for _, e := range entries {
			if e.IsDir() && (strings.Contains(e.Name(), "b") || strings.Count(e.Name(), ".") >= 2) {
				roots = append(roots, filepath.Join(asRoot, e.Name()))
			}
		}
	}

	type cand struct {
		path  string
		mtime int64
	}
	var cands []cand
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			name := e.Name()
			if isBoringDir(name) {
				continue
			}
			account := filepath.Join(root, name)
			dbStore := filepath.Join(account, "db_storage")
			if st, err := os.Stat(dbStore); err == nil && st.IsDir() {
				cands = append(cands, cand{account, st.ModTime().Unix()})
			}
		}
	}
	if len(cands) == 0 {
		return "", buildNoAccountDirError(roots)
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].mtime > cands[j].mtime })
	return cands[0].path, nil
}

func isBoringDir(name string) bool {
	switch strings.ToLower(name) {
	case "xwechat_files", "all_users", "backup", "wmpf", "app_data":
		return true
	}
	return false
}

func collapseResults(results map[string]scan.Result) []scan.Result {
	out := make([]scan.Result, 0, len(results))
	for _, r := range results {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DBRel < out[j].DBRel })
	return out
}

func progressFn(quiet bool) scan.ProgressFn {
	return offsetProgressFn(quiet, 0)
}

func offsetProgressFn(quiet bool, elapsedOffset time.Duration) scan.ProgressFn {
	if quiet {
		return nil
	}
	last := time.Now()
	return func(s scan.Stats) {
		if time.Since(last) < 500*time.Millisecond {
			return
		}
		last = time.Now()
		s.Elapsed += elapsedOffset
		fmt.Fprintf(os.Stderr, "[wxkey] scanned %.0f MB / %d regions, %d wrapped + %d salt + %d binary + %d bare hits, %d candidate_checks, found=%d\n",
			float64(s.BytesScanned)/1024/1024, s.Regions, s.HexMatches, s.SaltMatches, s.BinaryPatternMatches,
			s.BareHexMatches, s.Verifications, s.Found)
	}
}

func writeJSON(v any) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fail("marshal json: %v", err)
	}
	fmt.Println(string(data))
}

// failCleanups run (newest first) when fail() exits, so an aborted bootstrap
// still stops the shadow WeChat, removes its cloned home and reopens the
// user's WeChat. Deferred cleanups do not run on os.Exit.
var failCleanups []func()

// atFail registers fn for fail() and returns an idempotent wrapper that the
// caller should also run (or defer) on its normal path.
func atFail(fn func()) func() {
	var once sync.Once
	wrapped := func() { once.Do(fn) }
	failCleanups = append(failCleanups, wrapped)
	return wrapped
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[wxkey] ERROR: "+format+"\n", args...)
	for i := len(failCleanups) - 1; i >= 0; i-- {
		failCleanups[i]()
	}
	os.Exit(1)
}

func dieUsage(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n\n", args...)
	fmt.Fprint(os.Stderr, usage)
	os.Exit(2)
}

func logf(quiet bool, format string, args ...any) {
	if quiet {
		return
	}
	fmt.Fprintf(os.Stderr, format, args...)
}

func envTrue(name string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
	return v == "1" || v == "true" || v == "yes"
}

func isPermissionErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "task_for_pid") &&
		(strings.Contains(msg, "kr=5") || strings.Contains(msg, "kr=4"))
}

const sudoKeychainService = "r266.wx-mcp.sudo"

func sudoKeychainAccount() string {
	if u := strings.TrimSpace(os.Getenv("WXKEY_ORIG_USER")); u != "" && u != "root" {
		return u
	}
	if u := strings.TrimSpace(os.Getenv("SUDO_USER")); u != "" && u != "root" {
		return u
	}
	if cu, err := userpkg.Current(); err == nil {
		if cu.Username != "" && cu.Username != "root" {
			return cu.Username
		}
	}
	if u := strings.TrimSpace(os.Getenv("USER")); u != "" {
		return u
	}
	return "wx-mcp"
}

func ensureStoredSudoPassword() error {
	if os.Geteuid() == 0 {
		return nil
	}
	reason := "first"
	if pw, err := readStoredSudoPassword(); err == nil {
		verr := sudoValidatePassword(pw)
		if verr == nil {
			return nil
		}
		if !isSudoPasswordRejected(verr) {
			// The stored password may be fine; sudo failed for another reason.
			// Asking the user again would not help, so report instead of prompting.
			return fmt.Errorf("stored sudo credential could not be verified (not asking for the password again): %v", verr)
		}
		reason = "rejected"
		fmt.Fprintf(os.Stderr, "[wxkey] stored admin password was rejected by sudo (%s); asking once for the current one.\n", strings.TrimSpace(verr.Error()))
	} else {
		fmt.Fprintf(os.Stderr, "[wxkey] no stored admin password (%v); asking once.\n", err)
	}
	pw, err := promptSudoPasswordGUI(reason)
	if err != nil {
		return err
	}
	if err := sudoValidatePassword(pw); err != nil {
		return fmt.Errorf("sudo password rejected: %w", err)
	}
	if err := storeSudoPassword(pw); err != nil {
		return err
	}
	return nil
}

func readStoredSudoPassword() (string, error) {
	cmd := exec.Command("/usr/bin/security", "find-generic-password",
		"-a", sudoKeychainAccount(),
		"-s", sudoKeychainService,
		"-w")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	pw := strings.TrimRight(string(out), "\r\n")
	if pw == "" {
		return "", fmt.Errorf("stored sudo password is empty")
	}
	return pw, nil
}

func storeSudoPassword(password string) error {
	script := fmt.Sprintf("add-generic-password -a %s -s %s -l %s -j %s -U -X %s\n",
		securityArgQuote(sudoKeychainAccount()),
		securityArgQuote(sudoKeychainService),
		securityArgQuote("wechat-cli sudo password"),
		securityArgQuote("Stored by wxkey for unattended no-SIP WeChat DB key refresh"),
		hex.EncodeToString([]byte(password)),
	)
	cmd := exec.Command("/usr/bin/security", "-i")
	cmd.Stdin = strings.NewReader(script)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("store sudo password in Keychain: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func securityArgQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return `"` + s + `"`
}

// isSudoPasswordRejected reports whether sudo refused the password itself, as
// opposed to failing for an unrelated reason (no sudo rights, PAM error, ...).
// Only a rejected password justifies asking the user again.
func isSudoPasswordRejected(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "incorrect password") ||
		strings.Contains(msg, "sorry, try again") ||
		strings.Contains(msg, "password is required")
}

func sudoPromptText(reason string) string {
	if reason == "rejected" {
		return "钥匙串里保存的 Mac 开机密码已失效（可能改过开机密码）。请重新输入一次当前的开机密码，之后刷新微信密钥不再询问。"
	}
	return "wechat-cli 需要你的 Mac 开机密码，只问这一次。它会保存在你的钥匙串里，之后刷新微信密钥不再询问，也不需要关闭 SIP。"
}

func promptSudoPasswordGUI(reason string) (string, error) {
	script := `display dialog "` + sudoPromptText(reason) + `" default answer "" with hidden answer buttons {"取消", "保存"} default button "保存" cancel button "取消" with title "wechat-cli 设置"`
	cmd := exec.Command("/usr/bin/osascript", "-e", script, "-e", "text returned of result")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("sudo password prompt cancelled or failed: %w", err)
	}
	pw := strings.TrimRight(string(out), "\r\n")
	if pw == "" {
		return "", fmt.Errorf("empty sudo password")
	}
	return pw, nil
}

func sudoValidatePassword(password string) error {
	cmd := exec.Command("/usr/bin/sudo", "-S", "-p", "", "-v")
	cmd.Stdin = strings.NewReader(password + "\n")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func sudoCommandWithPassword(password string, args ...string) *exec.Cmd {
	cmd := exec.Command("/usr/bin/sudo", append([]string{"-S", "-p", ""}, args...)...)
	cmd.Stdin = strings.NewReader(password + "\n")
	return cmd
}

// buildElevateFailHint composes an actionable hint when stored-sudo
// auto-elevation fails.
func buildElevateFailHint(reErr, origErr error) string {
	if strings.Contains(reErr.Error(), "scan deadline exceeded") || strings.Contains(reErr.Error(), "no keys found") {
		var b strings.Builder
		fmt.Fprintf(&b, "elevated key scan failed: %v\n", reErr)
		fmt.Fprintln(&b, "")
		fmt.Fprintln(&b, "       The stored-sudo/task_for_pid route worked, but wxkey did not find a")
		fmt.Fprintln(&b, "       usable DB key before the scan finished. Keep WeChat open, open one")
		fmt.Fprintln(&b, "       chat/page that needs decrypting, then rerun `wxkey setup` or")
		fmt.Fprintln(&b, "       `wxkey bootstrap`. Do not disable SIP.")
		return b.String()
	}
	var b strings.Builder
	if !isSudoPasswordRejected(reErr) {
		fmt.Fprintf(&b, "elevated wxkey run failed: %v\n", reErr)
		fmt.Fprintln(&b, "       The stored admin password worked; the failure is in the elevated run")
		fmt.Fprintln(&b, "       itself (see the log above). Do not ask the user for the password again.")
		fmt.Fprintln(&b, "       Rerun `wxkey bootstrap`; it prepares the shadow WeChat route automatically.")
		return b.String()
	}
	fmt.Fprintf(&b, "auto-elevate via stored sudo credential failed: %v\n", reErr)
	fmt.Fprintf(&b, "       original permission error: %v\n", origErr)
	fmt.Fprintln(&b, "")
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_CLIENT") != "" || os.Getenv("SSH_TTY") != "" {
		fmt.Fprintln(&b, "       You appear to be on SSH. Run `wxkey bootstrap` once from the Mac's")
		fmt.Fprintln(&b, "       desktop session so wxkey can collect and store the sudo password in")
		fmt.Fprintln(&b, "       Keychain. Later setup runs can be unattended.")
	} else {
		fmt.Fprintln(&b, "       Re-run `wxkey bootstrap` once and enter the Mac admin password in the")
		fmt.Fprintln(&b, "       wechat-cli hidden prompt. wxkey will verify it and store it in Keychain.")
	}
	return b.String()
}

// buildNoAccountDirError lists each scanned root and the subdirectories
// observed, marking why each was skipped, so the user can see whether their
// account dir is missing entirely (WeChat not installed/logged in) or merely
// missing db_storage/ (logged in but never synced messages).
func buildNoAccountDirError(roots []string) error {
	var b strings.Builder
	fmt.Fprintln(&b, "no WeChat 4.x account directory with db_storage/ found.")
	for _, root := range roots {
		fmt.Fprintf(&b, "       scanned: %s\n", root)
		entries, err := os.ReadDir(root)
		if err != nil {
			fmt.Fprintf(&b, "         (read failed: %v)\n", err)
			continue
		}
		anyDir := false
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			anyDir = true
			name := e.Name()
			if isBoringDir(name) {
				fmt.Fprintf(&b, "         %s/   (skipped: not an account dir)\n", name)
				continue
			}
			dbStore := filepath.Join(root, name, "db_storage")
			if _, err := os.Stat(dbStore); err != nil {
				fmt.Fprintf(&b, "         %s/   (no db_storage/ subdirectory yet)\n", name)
			} else {
				fmt.Fprintf(&b, "         %s/   (has db_storage but not picked — please file a bug)\n", name)
			}
		}
		if !anyDir {
			fmt.Fprintln(&b, "         (empty)")
		}
	}
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "       Hint: open WeChat 4.x, finish login, then send or receive at least one")
	fmt.Fprintln(&b, "       message. WeChat creates db_storage/ only after the first DB write. Then")
	fmt.Fprintln(&b, "       re-run `wxkey bootstrap`.")
	return fmt.Errorf("%s", b.String())
}

const wechatAppPath = "/Applications/WeChat.app"

type wechatSignatureStatus struct {
	Raw     string
	AdHoc   bool
	Runtime bool
	Err     error
}

func classifyWeChatSignature(raw string) wechatSignatureStatus {
	low := strings.ToLower(raw)
	return wechatSignatureStatus{
		Raw:     strings.TrimSpace(raw),
		AdHoc:   strings.Contains(low, "signature=adhoc") || strings.Contains(low, "(adhoc)"),
		Runtime: strings.Contains(low, "(runtime)") || strings.Contains(low, "flags=0x10000"),
	}
}

func inspectWeChatSignature() wechatSignatureStatus {
	return inspectAppSignature(wechatAppPath)
}

func inspectAppSignature(appPath string) wechatSignatureStatus {
	out, err := combinedOutputAsInvokingUser("/usr/bin/codesign", "-dv", appPath)
	st := classifyWeChatSignature(string(out))
	st.Err = err
	return st
}

func combinedOutputAsInvokingUser(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	if os.Geteuid() != 0 {
		return cmd.CombinedOutput()
	}
	uid, gid, ok := invokingUserIDs()
	if !ok || uid == 0 {
		return nil, fmt.Errorf("refusing to run %s as root without a verified invoking user", name)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)},
	}
	cmd.Env = invokingUserCommandEnv(os.Environ())
	return cmd.CombinedOutput()
}

func invokingUserCommandEnv(env []string) []string {
	home := effectiveUserHome()
	user := strings.TrimSpace(os.Getenv("WXKEY_ORIG_USER"))
	if user == "" {
		if uid, _, ok := invokingUserIDs(); ok {
			if owner, err := userpkg.LookupId(strconv.Itoa(uid)); err == nil {
				user = owner.Username
			}
		}
	}
	values := map[string]string{"HOME": home}
	if user != "" {
		values["USER"] = user
		values["LOGNAME"] = user
	}
	out := make([]string, 0, len(env)+len(values))
	seen := map[string]bool{}
	for _, item := range env {
		key, _, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		if value, replace := values[key]; replace {
			out = append(out, key+"="+value)
			seen[key] = true
			continue
		}
		out = append(out, item)
	}
	for key, value := range values {
		if !seen[key] {
			out = append(out, key+"="+value)
		}
	}
	return out
}

func printPermissionAdvice(quiet bool, original error) {
	if quiet {
		fmt.Fprintln(os.Stderr, "wxkey: task_for_pid denied. Run `wxkey bootstrap`; it prepares the no-SIP shadow WeChat route automatically.")
		return
	}

	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "[FAIL] task_for_pid 被拒, 暂时无法读取 WeChat 进程内存拿 key.")
	if original != nil {
		fmt.Fprintf(os.Stderr, "       原始错误: %v\n", original)
	}
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "       wechat-cli 的运行时解密不需要关闭 SIP; 取 key 只需要 no-SIP 重签 + 已存储的 sudo 凭据.")

	if disabled, raw := sipDisabled(); raw != "" {
		if disabled {
			fmt.Fprintln(os.Stderr, "       SIP: 已关闭. 如果仍失败, 多半是未以管理员运行、WeChat 未登录、或 TCC/签名限制.")
		} else {
			fmt.Fprintf(os.Stderr, "       SIP: 已启用 (%s). 这是支持状态; 不要进 Recovery 关 SIP.\n", raw)
		}
	}

	sig := inspectWeChatSignature()
	if sig.Err != nil {
		fmt.Fprintf(os.Stderr, "       WeChat 签名检测失败: %v\n", sig.Err)
		if sig.Raw != "" {
			fmt.Fprintf(os.Stderr, "       codesign 输出: %s\n", sig.Raw)
		}
	} else if sig.AdHoc {
		fmt.Fprintln(os.Stderr, "       WeChat 签名: ad-hoc, 已是推荐状态. 请先跑 `wxkey bootstrap` 存储 sudo 凭据")
	} else if sig.Runtime {
		fmt.Fprintln(os.Stderr, "       WeChat 签名: 官方 Hardened Runtime. 运行一次:")
		fmt.Fprintln(os.Stderr, "         wxkey bootstrap")
		fmt.Fprintln(os.Stderr, "       它会自动准备影子微信取 key, 不改动原版微信.")
	} else {
		fmt.Fprintln(os.Stderr, "       WeChat 签名: 未识别. 可先跑 `wxkey doctor` 查看详情.")
	}

	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "       不支持通过关闭 SIP 作为安装路径; 修复 no-SIP sudo/Keychain 路径.")
}

// sipDisabled parses `csrutil status`. Returns disabled=true only if csrutil
// runs cleanly AND output explicitly says disabled. Indeterminate cases
// (csrutil missing / output unparseable) return (false, "") so the caller
// knows to skip the soft block — we'd rather let the real task_for_pid
// syscall fail loudly than risk a false-positive prompt to disable SIP.
func sipDisabled() (disabled bool, raw string) {
	out, err := exec.Command("/usr/bin/csrutil", "status").CombinedOutput()
	if err != nil {
		return false, ""
	}
	raw = strings.TrimSpace(string(out))
	low := strings.ToLower(raw)
	if strings.Contains(low, "disabled") {
		return true, raw
	}
	if strings.Contains(low, "enabled") {
		return false, raw
	}
	return false, ""
}

// reExecElevated re-launches this binary under sudo with administrator
// privileges, blocking until it exits, and forwards stdout/stderr. It also
// forwards the invoking user's HOME and USER so the elevated (root) child
// can locate `~/Library/Containers/com.tencent.xinWeChat/...` belonging to
// the desktop user — `stat /dev/console` alone is unreliable (e.g. fast
// user switching, screen locked, headless sessions all break it).
func reExecElevated() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	pw, err := readStoredSudoPassword()
	if err != nil {
		if err := ensureStoredSudoPassword(); err != nil {
			return err
		}
		pw, err = readStoredSudoPassword()
		if err != nil {
			return err
		}
	}
	origHome, _ := os.UserHomeDir()
	origUser := os.Getenv("USER")
	if origUser == "" {
		if cu, err := userpkg.Current(); err == nil {
			origUser = cu.Username
		}
	}
	args := []string{"env",
		"WXKEY_ELEVATED=1",
		"WXKEY_ORIG_HOME=" + origHome,
		"WXKEY_ORIG_USER=" + origUser,
	}
	for _, name := range []string{"WXKEY_SETUP_TIMEOUT", "WXKEY_SCAN_TIMEOUT", "WXKEY_BOOTSTRAP_SCAN_TIMEOUT", "WXKEY_PBKDF_PROBE_TIMEOUT", "WXKEY_PBKDF_EARLY_STOP", "WXKEY_IMAGE_KEY_SCAN_TIMEOUT"} {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			args = append(args, name+"="+value)
		}
	}
	args = append(args, exe)
	args = append(args, os.Args[1:]...)
	cmd := sudoCommandWithPassword(pw, args...)
	cmd.Stdout = os.Stdout
	var stderr strings.Builder
	cmd.Stderr = io.MultiWriter(os.Stderr, &stderr)
	if err := cmd.Run(); err != nil {
		if tail := tailLines(stderr.String(), 8); tail != "" {
			return fmt.Errorf("%w\n%s", err, tail)
		}
		return err
	}
	return nil
}

func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) == 0 || (len(lines) == 1 && strings.TrimSpace(lines[0]) == "") {
		return ""
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func runResignWeChat() {
	if os.Geteuid() != 0 && !envTrue("WXKEY_NO_ELEVATE") && !envTrue("WXKEY_ELEVATED") {
		fmt.Fprintln(os.Stderr, "[wxkey] re-launching resign-wechat via stored sudo credential...")
		if err := reExecElevated(); err != nil {
			fail("re-elevate resign-wechat: %v", err)
		}
		return
	}
	if os.Geteuid() != 0 {
		fail("resign-wechat requires administrator privileges; run `wxkey bootstrap` once to store sudo credentials")
	}

	fmt.Println("=== wxkey resign-wechat ===")
	if _, err := os.Stat(wechatAppPath); err != nil {
		fail("WeChat app not found at %s: %v", wechatAppPath, err)
	}

	fmt.Println("[1/4] Quitting WeChat if it is running...")
	_ = exec.Command("/usr/bin/killall", "WeChat").Run()
	time.Sleep(2 * time.Second)

	fmt.Println("[2/4] Ad-hoc signing /Applications/WeChat.app...")
	out, err := runCodesignWeChat()
	if err != nil && strings.Contains(string(out), "signature in use") {
		plugin := filepath.Join(wechatAppPath, "Contents", "Frameworks", "vlc_plugins", "librtp_mpeg4_plugin.dylib")
		if _, statErr := os.Stat(plugin); statErr == nil {
			fmt.Println("      codesign reported signature in use; removing nested plugin signature and retrying...")
			rmOut, rmErr := exec.Command("/usr/bin/codesign", "--remove-signature", plugin).CombinedOutput()
			if rmErr != nil {
				fail("remove nested signature failed: %v\n%s", rmErr, strings.TrimSpace(string(rmOut)))
			}
			out, err = runCodesignWeChat()
		}
	}
	if err != nil {
		fail("codesign WeChat failed: %v\n%s", err, strings.TrimSpace(string(out)))
	}

	fmt.Println("[3/4] Verifying signature state...")
	sig := inspectWeChatSignature()
	if sig.Err != nil {
		fail("inspect WeChat signature after resign failed: %v\n%s", sig.Err, sig.Raw)
	}
	if !sig.AdHoc {
		fail("WeChat signature is still not ad-hoc after codesign:\n%s", sig.Raw)
	}
	fmt.Println("      WeChat signature is ad-hoc.")

	fmt.Println("[4/4] Reopening WeChat...")
	if err := exec.Command("/usr/bin/open", wechatAppPath).Run(); err != nil {
		fmt.Fprintf(os.Stderr, "[WARN] open WeChat failed: %v\n", err)
		fmt.Fprintln(os.Stderr, "       Ask the user to open WeChat manually and wait for login; then the agent should run `wxkey setup`.")
		return
	}

	fmt.Println("")
	fmt.Println("Done. After WeChat is fully logged in and you have opened at least one chat, run:")
	fmt.Println("  wxkey setup")
}

func runCodesignWeChat() ([]byte, error) {
	if os.Geteuid() == 0 {
		return exec.Command("/usr/bin/codesign", "--force", "--deep", "--sign", "-", wechatAppPath).CombinedOutput()
	}
	pw, err := readStoredSudoPassword()
	if err != nil {
		return nil, err
	}
	cmd := sudoCommandWithPassword(pw, "/usr/bin/codesign", "--force", "--deep", "--sign", "-", wechatAppPath)
	return cmd.CombinedOutput()
}

// startOrphanWatchdog runs only in elevated children spawned via sudo.
// reExecElevated chains user → sudo → root wxkey. If anyone above
// dies (parent CC kill, user cancels admin prompt, TaskStop on the unprivileged
// wxkey), the root child gets reparented to launchd (PPID=1). Without this,
// it keeps holding task_for_pid + scanning, can't be killed by the user, and
// blocks every subsequent setup invocation.
func startOrphanWatchdog() {
	if os.Getenv("WXKEY_ELEVATED") != "1" {
		return
	}
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if os.Getppid() == 1 {
				fmt.Fprintln(os.Stderr, "[wxkey] elevated parent died (PPID=1), exiting to avoid leaking root scan")
				os.Exit(130)
			}
		}
	}()
}

// runDoctor is a read-only health check. By default it compares the cached key
// config against local DB salts, so partial-coverage diagnosis does not trigger
// another slow memory scan. Pass --scan for the live task_for_pid/key check.
// Does not write any config — safe to run any time.
func runDoctor(args []string) {
	f := parseFlags(args)
	logf := func(format string, a ...any) {
		if !f.quiet {
			fmt.Printf(format, a...)
		}
	}

	logf("=== wxkey doctor ===\n")

	if disabled, raw := sipDisabled(); !disabled && raw != "" {
		logf("[INFO] SIP 已启用: %s\n", raw)
		logf("       这不是硬性失败; 推荐路线是 ad-hoc 重签 WeChat 后用管理员权限取 key.\n")
	} else if disabled {
		logf("[OK]   SIP 已关闭\n")
	} else {
		logf("[INFO] csrutil 不可用, 跳过 SIP 预检\n")
	}

	sig := inspectWeChatSignature()
	if sig.Err != nil {
		logf("[WARN] WeChat 签名检测失败: %v\n", sig.Err)
		if sig.Raw != "" {
			logf("       codesign 输出: %s\n", sig.Raw)
		}
	} else if sig.AdHoc {
		logf("[OK]   WeChat 签名: ad-hoc (推荐的 no-SIP 取 key 状态)\n")
	} else if sig.Runtime {
		logf("[WARN] WeChat 签名: 官方 Hardened Runtime\n")
		logf("       若 task_for_pid 被拒, 跑 `wxkey bootstrap` 存储 sudo 凭据并重签 WeChat, 不要关闭 SIP.\n")
	} else {
		logf("[INFO] WeChat 签名: 未识别\n")
		if sig.Raw != "" {
			logf("       %s\n", sig.Raw)
		}
	}

	pids, _ := wechatPIDs()
	if len(pids) == 0 {
		logf("[FAIL] WeChat 进程未在运行\n")
		logf("       请先启动 WeChat 并登录账号，再重跑 doctor\n")
		os.Exit(1)
	}
	pid := pids[0]
	for _, p := range pids[1:] {
		if p > pid {
			pid = p
		}
	}
	if f.pid > 0 {
		pid = f.pid
	}
	logf("[OK]   WeChat 进程: PID %d\n", pid)

	root := f.root
	if root == "" {
		r, err := pickAccountRoot()
		if err != nil {
			logf("[FAIL] WeChat 账号目录未找到: %v\n", err)
			logf("       请确认 WeChat 已登录\n")
			os.Exit(1)
		}
		root = r
	}
	wxid := filepath.Base(root)
	logf("[OK]   WeChat 账号: %s\n", wxid)
	logf("       db_root: %s\n", root)

	dbs, saltIdx, err := dbfiles.Collect(root)
	if err != nil {
		logf("[FAIL] DB 枚举失败: %v\n", err)
		os.Exit(1)
	}
	logf("[OK]   DB 文件: %d 个 (unique salts: %d)\n", len(dbs), len(saltIdx))

	if dylib := findBundledDylib(); dylib != "" {
		logf("[OK]   libWCDB.dylib: %s\n", dylib)
	} else {
		logf("[WARN] libWCDB.dylib 未找到 — wechat-cli 启动时会失败\n")
		logf("       放到 wechat-cli 旁边或 ~/.config/wxcli/lib/\n")
	}

	cfgPath := f.config
	if cfgPath == "" {
		cfgPath = defaultConfigPath()
	}
	cfg, cfgOK := configReady(cfgPath)
	if cfgOK {
		logf("[OK]   key config: %s\n", cfgPath)
		logf("       wxid=%s db_root=%s cached_keys=%d\n", cfg.WxID, cfg.DBRoot, len(cfg.Keys))
		if cfg.DBRoot != "" && cfg.DBRoot != root {
			logf("[WARN] key config db_root 与当前账号目录不同; cached coverage 可能不适用\n")
		}
		foundSalts := cachedFoundSalts(cfg.Keys, saltIdx)
		if len(foundSalts) == len(saltIdx) {
			logf("[OK]   Cached key 覆盖率: %d/%d (100%%) — 当前 DB salts 都有缓存 key\n",
				len(foundSalts), len(saltIdx))
		} else {
			coverage := float64(len(foundSalts)) / float64(len(saltIdx)) * 100
			logf("[WARN] Cached key 覆盖率: %d/%d (%.0f%%) — %d 个 DB salt 没有缓存 key\n",
				len(foundSalts), len(saltIdx), coverage, len(saltIdx)-len(foundSalts))
			printMissingDBs(logf, dbs, saltIdx, foundSalts)
		}
	} else {
		logf("[WARN] key config 不存在或为空: %s\n", cfgPath)
		logf("       Agent 应先跑 `wxkey bootstrap`; 若已存 sudo 凭据, 可跑 `wxkey setup` 写 config.\n")
	}

	if !f.liveScan {
		logf("\n[INFO] 默认跳过实际内存 scan，避免重复等待。需要验证 task_for_pid/当前 heap 覆盖率时再跑 `wxkey doctor --scan`。\n")
		return
	}

	if os.Geteuid() != 0 {
		logf("\n[INFO] 未以 root 运行，跳过实际 scan\n")
		logf("       完整 live-scan 诊断请先跑: wxkey bootstrap; 然后重试 wxkey doctor --scan\n")
		return
	}

	logf("\n[INFO] 跑实际内存 scan (~2 分钟，验证 task_for_pid + key 覆盖率)...\n")
	results, stats, err := scan.RunWithOptions(int32(pid), dbs, saltIdx,
		scan.Options{IncludeReadOnlyRegions: true, IncludeSaltNeighborhood: true, IncludeBareHex: true}, progressFn(f.quiet))
	if err != nil {
		logf("[FAIL] Memory scan 失败: %v\n", err)
		if isPermissionErr(err) {
			printPermissionAdvice(f.quiet, err)
		}
		os.Exit(1)
	}

	logf("[OK]   task_for_pid + mach_vm_read 工作正常\n")
	logf("       %d regions, %d MB scanned, %d wrapped + %d salt + %d binary + %d bare-hex matches, %d verifies\n",
		stats.Regions, stats.BytesScanned/1024/1024, stats.HexMatches, stats.SaltMatches, stats.BinaryPatternMatches,
		stats.BareHexMatches, stats.Verifications)
	logf("       elapsed: %s\n", stats.Elapsed.Round(time.Second))

	foundSalts := make(map[string]bool, len(results))
	for s := range results {
		foundSalts[s] = true
	}

	if len(results) == len(saltIdx) {
		logf("[OK]   Key 覆盖率: %d/%d (100%%) — 所有 DB 都拿到了 key\n",
			len(results), len(saltIdx))
		logf("\n=== 全部就绪 ===\n")
		logf("Agent 跑 `wxkey setup` 写 config, 然后启动 wechat-cli\n")
		return
	}

	coverage := float64(len(results)) / float64(len(saltIdx)) * 100
	logf("[WARN] Key 覆盖率: %d/%d (%.0f%%) — %d 个 DB 没拿到 key\n",
		len(results), len(saltIdx), coverage, len(saltIdx)-len(results))
	printMissingDBs(logf, dbs, saltIdx, foundSalts)
	logf("\n=== 部分覆盖 ===\n")
	logf("Agent 下一步: 提示用户只在 WeChat 里打开缺的聊天/朋友圈/收藏，触发 WCDB 加载那些 DB key，然后由 agent 重跑 `wxkey setup`\n")
	logf("也可以暂时接受部分覆盖: 已拿到 key 的 DB 可继续支持大部分 wechat-cli 功能\n")
}

func cachedFoundSalts(keys map[string]string, saltIdx map[string][]int) map[string]bool {
	found := make(map[string]bool)
	for salt := range saltIdx {
		if _, ok := keys[hex.EncodeToString([]byte(salt))]; ok {
			found[salt] = true
		}
	}
	return found
}

func printMissingDBs(logf func(string, ...any), dbs []dbfiles.DB, saltIdx map[string][]int, foundSalts map[string]bool) {
	logf("\n       缺 key 的 DB (最常见原因: WeChat 里还没打开过这个聊天/页面):\n")
	var missing []string
	for salt, idxs := range saltIdx {
		if foundSalts[salt] {
			continue
		}
		for _, i := range idxs {
			missing = append(missing, dbs[i].Rel)
		}
	}
	sort.Strings(missing)
	for _, p := range missing {
		logf("         - %s\n", p)
	}
}

// findBundledDylib hunts libWCDB.dylib in the same locations wechat-cli does.
// Used by `wxkey doctor` for human reporting (not for actually loading the
// dylib — wxkey itself doesn't link against WCDB).
func findBundledDylib() string {
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		if exe, err = filepath.EvalSymlinks(exe); err == nil {
			dir := filepath.Dir(exe)
			candidates = append(candidates,
				filepath.Join(dir, "lib", "libWCDB.dylib"),
				filepath.Join(dir, "libWCDB.dylib"),
				filepath.Join(dir, "..", "wx-mcp", "lib", "libWCDB.dylib"),
			)
		}
	}
	home := effectiveUserHome()
	candidates = append(candidates,
		filepath.Join(home, ".config", "wxcli", "lib", "libWCDB.dylib"),
	)
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}
