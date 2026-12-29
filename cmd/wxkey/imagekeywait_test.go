package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

var imageKeyFound = &imageKeyCommandOutput{ImageKey: &imageKeyOutput{Key: "0123456789abcdef"}}

// imageKeyAttempt is one scripted outcome of the image-key command in
// fakeImageKeyWait: what it returns and how long it takes.
type imageKeyAttempt struct {
	res   *imageKeyCommandOutput
	err   error
	takes time.Duration
}

// fakeImageKeyWait stands in for everything waitForImageKey touches: the
// image-key command, the WeChat process, the clock, sleep and stdout.
type fakeImageKeyWait struct {
	now       time.Time
	results   []imageKeyAttempt // one per attempt; the last one repeats
	exitsIn   time.Duration     // when WeChat exits, counted from the start; 0: never
	overshoot time.Duration     // how much longer than asked every sleep takes
	attempts  int
	starts    []time.Time // when each attempt began
	alive     int         // process checks made
	sleeps    []time.Duration
	sleptAt   []time.Time
	notices   []string
	noticed   []time.Time
}

var imageKeyWaitStart = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

func newFakeImageKeyWait(results ...imageKeyAttempt) *fakeImageKeyWait {
	return &fakeImageKeyWait{now: imageKeyWaitStart, results: results}
}

// run stands in for the image-key command.
func (fk *fakeImageKeyWait) run() (*imageKeyCommandOutput, error) {
	i := min(fk.attempts, len(fk.results)-1)
	fk.attempts++
	fk.starts = append(fk.starts, fk.now)
	fk.now = fk.now.Add(fk.results[i].takes)
	return fk.results[i].res, fk.results[i].err
}

func (fk *fakeImageKeyWait) waiter(target string) imageKeyWaiter {
	return imageKeyWaiter{
		try: func(scanFlags) (*imageKeyCommandOutput, error) { return fk.run() },
		alive: func(scanFlags) bool {
			fk.alive++
			return fk.exitsIn == 0 || fk.now.Before(imageKeyWaitStart.Add(fk.exitsIn))
		},
		now: func() time.Time { return fk.now },
		sleep: func(d time.Duration) {
			fk.sleeps = append(fk.sleeps, d)
			fk.sleptAt = append(fk.sleptAt, fk.now)
			fk.now = fk.now.Add(d + fk.overshoot)
		},
		printf: func(format string, args ...any) (int, error) {
			fk.noticed = append(fk.noticed, fk.now)
			fk.notices = append(fk.notices, fmt.Sprintf(format, args...))
			return 0, nil
		},
		target: target,
	}
}

// imageKeyChildErr is what runImageKeyCaptured returns when the image-key
// command exited with status 1 after writing stderr.
func imageKeyChildErr(stderr string) error {
	return fmt.Errorf("image-key command failed: %w\n%s", errors.New("exit status 1"), stderr)
}

// imageKeyScanNotFoundStderr is what `wxkey image-key` writes to stderr when
// its scan ends without the key: the unprivileged command is refused
// task_for_pid, its sudo rerun does the scan and reports the result, and the
// command wraps that in the hint buildElevateFailHint writes.
func imageKeyScanNotFoundStderr(within bool) string {
	scanErr := fmt.Errorf("%w after 18 candidates using template /Users/u/xwechat_files/wxid_example/msg/attach/c/2026-05/Img/1_t.dat", errImageKeyNotFound)
	if within {
		scanErr = fmt.Errorf("%w within %s after 18 candidates using template /Users/u/xwechat_files/wxid_example/msg/attach/c/2026-05/Img/1_t.dat", errImageKeyNotFound, scanImageKeyTimeout)
	}
	refused := errors.New("task_for_pid pid=75475 kr=5 (need admin privileges plus ad-hoc-signed WeChat; run wxkey bootstrap and keep SIP enabled)")
	// reExecElevated returns the exit status plus the tail of the elevated run's stderr.
	elevated := fmt.Errorf("%w\n[wxkey] ERROR: image-key scan: %v", errors.New("exit status 1"), scanErr)
	return "[wxkey] ERROR: image-key scan: " + scanErr.Error() + "\n[wxkey] ERROR: " + buildElevateFailHint(elevated, refused)
}

func imageKeyScanNotFoundErr(within bool) error {
	return imageKeyChildErr(imageKeyScanNotFoundStderr(within))
}

var imageKeyNoSampleErr = imageKeyChildErr("[wxkey] ERROR: image-key scan: no WeChat V4 image .dat validation sample found; open a chat image in WeChat so *_t.dat is generated")

func imageKeyNotice(target, remaining string) string {
	return "[INFO] image_key is not in " + target + "'s memory yet. If its window shows “进入微信”, click it now (confirm on the phone if WeChat asks); wxkey keeps retrying for up to " + remaining + ".\n"
}

func TestWaitForImageKey(t *testing.T) {
	const (
		shadow = "the shadow WeChat"
		exited = "the shadow WeChat (pid 75475) exited before image_key appeared in its memory; rerun `wxkey bootstrap` and keep its window open until wxkey finishes"
		// With a pause after every attempt, 4s attempts fill a 1m wait in 6 tries.
		gaveUp = "image_key did not appear within 1m0s: the shadow WeChat never signed in, or image_key never showed up in its memory. Last of 6 attempts: image-key command failed: exit status 1\n[wxkey] ERROR: image-key scan: image_key not found after 18 candidates"
	)
	tests := []struct {
		name         string
		shadow       bool // bootstrap launched a shadow copy and pinned its pid
		wait         time.Duration
		results      []imageKeyAttempt
		exitsIn      time.Duration
		overshoot    time.Duration
		wantAttempts int
		wantAlive    int // process checks made
		wantSleeps   []time.Duration
		wantNotices  []string
		wantSameErr  bool   // the attempt's own error must come back unchanged
		wantErr      string // substring of the returned error; empty means success
	}{
		{
			name:         "ready at once: one attempt, no notice",
			shadow:       true,
			wait:         defaultImageKeyWait,
			results:      []imageKeyAttempt{{res: imageKeyFound}},
			wantAttempts: 1,
		},
		{
			name:         "not signed in yet: retried until the key appears",
			shadow:       true,
			wait:         defaultImageKeyWait,
			results:      []imageKeyAttempt{{err: imageKeyScanNotFoundErr(false), takes: 2 * time.Second}, {err: imageKeyScanNotFoundErr(false), takes: 2 * time.Second}, {res: imageKeyFound}},
			wantAttempts: 3,
			wantAlive:    4,
			wantSleeps:   []time.Duration{3 * time.Second, 6 * time.Second},
			wantNotices:  []string{imageKeyNotice(shadow, "4m58s")},
		},
		{
			name:         "scan cut short by its own time limit: retried too",
			shadow:       true,
			wait:         defaultImageKeyWait,
			results:      []imageKeyAttempt{{err: imageKeyScanNotFoundErr(true), takes: 2 * time.Second}, {res: imageKeyFound}},
			wantAttempts: 2,
			wantAlive:    2,
			wantSleeps:   []time.Duration{3 * time.Second},
			wantNotices:  []string{imageKeyNotice(shadow, "4m58s")},
		},
		{
			name:         "deadline: stops there and keeps the last attempt's error",
			shadow:       true,
			wait:         time.Minute,
			results:      []imageKeyAttempt{{err: imageKeyScanNotFoundErr(false), takes: 4 * time.Second}},
			wantAttempts: 6,
			wantAlive:    11,
			wantSleeps:   []time.Duration{3 * time.Second, 6 * time.Second, 12 * time.Second, 15 * time.Second, 3 * time.Second},
			wantNotices:  []string{imageKeyNotice(shadow, "56s"), imageKeyNotice(shadow, "23s")},
			wantErr:      gaveUp,
		},
		{
			name:         "the last attempt may end after the deadline, none starts after it",
			shadow:       true,
			wait:         10 * time.Second,
			results:      []imageKeyAttempt{{err: imageKeyScanNotFoundErr(false), takes: 8 * time.Second}},
			wantAttempts: 2,
			wantAlive:    3,
			wantSleeps:   []time.Duration{time.Second},
			wantNotices:  []string{imageKeyNotice(shadow, "2s")},
			wantErr:      "image_key did not appear within 10s: the shadow WeChat never signed in, or image_key never showed up in its memory. Last of 2 attempts: image-key command failed: exit status 1",
		},
		{
			// A 6s pause after the 4.2s attempt would end at 10.2s, so it is cut
			// to 4.8s and the attempt that follows is the last.
			name:         "the last pause is cut short, so the last attempt starts just before the deadline",
			shadow:       true,
			wait:         10 * time.Second,
			results:      []imageKeyAttempt{{err: imageKeyScanNotFoundErr(false), takes: 600 * time.Millisecond}},
			wantAttempts: 3,
			wantAlive:    5,
			wantSleeps:   []time.Duration{3 * time.Second, 4800 * time.Millisecond},
			wantNotices:  []string{imageKeyNotice(shadow, "9s")},
			wantErr:      "image_key did not appear within 10s: the shadow WeChat never signed in, or image_key never showed up in its memory. Last of 3 attempts: image-key command failed: exit status 1",
		},
		{
			name:         "under a second left: no notice, one last attempt at once",
			shadow:       true,
			wait:         9 * time.Second,
			results:      []imageKeyAttempt{{err: imageKeyScanNotFoundErr(false), takes: 8600 * time.Millisecond}},
			wantAttempts: 2,
			wantAlive:    2,
			wantErr:      "image_key did not appear within 9s: the shadow WeChat never signed in, or image_key never showed up in its memory. Last of 2 attempts: image-key command failed: exit status 1",
		},
		{
			name:         "a pause that overran the deadline (the Mac dozed) ends the wait",
			shadow:       true,
			wait:         10 * time.Second,
			results:      []imageKeyAttempt{{err: imageKeyScanNotFoundErr(false), takes: time.Second}, {res: imageKeyFound}},
			overshoot:    10 * time.Second,
			wantAttempts: 1,
			wantAlive:    1,
			wantSleeps:   []time.Duration{3 * time.Second},
			wantNotices:  []string{imageKeyNotice(shadow, "9s")},
			wantErr:      "image_key did not appear within 10s: the shadow WeChat never signed in, or image_key never showed up in its memory. Last of 1 attempts: image-key command failed: exit status 1",
		},
		{
			name:         "an attempt longer than the whole wait: one attempt, then the deadline error",
			shadow:       true,
			wait:         5 * time.Second,
			results:      []imageKeyAttempt{{err: imageKeyScanNotFoundErr(false), takes: 8 * time.Second}, {res: imageKeyFound}},
			wantAttempts: 1,
			wantAlive:    1,
			wantErr:      "image_key did not appear within 5s: the shadow WeChat never signed in, or image_key never showed up in its memory. Last of 1 attempts: image-key command failed: exit status 1",
		},
		{
			name:         "wait 0: exactly one attempt, the error returned as it was",
			shadow:       true,
			wait:         0,
			results:      []imageKeyAttempt{{err: imageKeyScanNotFoundErr(false)}, {err: imageKeyScanNotFoundErr(false)}, {res: imageKeyFound}},
			wantAttempts: 1,
			wantSameErr:  true,
		},
		{
			name:         "no validation sample: retrying cannot help",
			shadow:       true,
			wait:         defaultImageKeyWait,
			results:      []imageKeyAttempt{{err: imageKeyNoSampleErr}, {res: imageKeyFound}},
			wantAttempts: 1,
			wantSameErr:  true,
		},
		{
			name:         "scan killed by its deadline: not retried",
			shadow:       true,
			wait:         defaultImageKeyWait,
			results:      []imageKeyAttempt{{err: errors.New("image-key command failed: timed out after 1m15s: signal: terminated")}, {res: imageKeyFound}},
			wantAttempts: 1,
			wantSameErr:  true,
		},
		{
			name:   "another error beside 'not found': not retried",
			shadow: true,
			wait:   defaultImageKeyWait,
			results: []imageKeyAttempt{
				{err: imageKeyChildErr(imageKeyScanNotFoundStderr(false) + "\n[wxkey] ERROR: image-key scan: enumerate regions: boom")},
				{res: imageKeyFound},
			},
			wantAttempts: 1,
			wantSameErr:  true,
		},
		{
			name:   "sudo refused the stored password: not retried",
			shadow: true,
			wait:   defaultImageKeyWait,
			results: []imageKeyAttempt{
				{err: imageKeyChildErr("[wxkey] ERROR: auto-elevate via stored sudo credential failed: exit status 1: Sorry, try again.\n       original permission error: task_for_pid pid=75475 kr=5")},
				{res: imageKeyFound},
			},
			wantAttempts: 1,
			wantSameErr:  true,
		},
		{
			name:         "WeChat exited during the attempt: no further attempt",
			shadow:       true,
			wait:         defaultImageKeyWait,
			results:      []imageKeyAttempt{{err: imageKeyScanNotFoundErr(false), takes: 4 * time.Second}, {res: imageKeyFound}},
			exitsIn:      2 * time.Second,
			wantAttempts: 1,
			wantAlive:    1,
			wantErr:      exited,
		},
		{
			name:         "WeChat exited during a pause: no further attempt",
			shadow:       true,
			wait:         defaultImageKeyWait,
			results:      []imageKeyAttempt{{err: imageKeyScanNotFoundErr(false), takes: 4 * time.Second}, {res: imageKeyFound}},
			exitsIn:      5 * time.Second,
			wantAttempts: 1,
			wantAlive:    2,
			wantSleeps:   []time.Duration{3 * time.Second},
			wantNotices:  []string{imageKeyNotice(shadow, "4m56s")},
			wantErr:      exited,
		},
		{
			name:         "no key in the output: final",
			shadow:       true,
			wait:         defaultImageKeyWait,
			results:      []imageKeyAttempt{{res: &imageKeyCommandOutput{ImageKey: &imageKeyOutput{}}}, {res: imageKeyFound}},
			wantAttempts: 1,
			wantErr:      "image-key command returned no image_key",
		},
		{
			name:         "no output parsed: final",
			shadow:       true,
			wait:         defaultImageKeyWait,
			results:      []imageKeyAttempt{{}, {res: imageKeyFound}},
			wantAttempts: 1,
			wantErr:      "image-key command returned no image_key",
		},
		{
			name:         "the user's own WeChat is named as such",
			wait:         defaultImageKeyWait,
			results:      []imageKeyAttempt{{err: imageKeyScanNotFoundErr(false), takes: 2 * time.Second}, {res: imageKeyFound}},
			wantAttempts: 2,
			wantAlive:    2,
			wantSleeps:   []time.Duration{3 * time.Second},
			wantNotices:  []string{imageKeyNotice("WeChat", "4m58s")},
		},
		{
			name:         "the user's own WeChat is gone",
			wait:         defaultImageKeyWait,
			results:      []imageKeyAttempt{{err: imageKeyScanNotFoundErr(false), takes: 4 * time.Second}, {res: imageKeyFound}},
			exitsIn:      time.Second,
			wantAttempts: 1,
			wantAlive:    1,
			wantErr:      "WeChat exited before image_key appeared in its memory; rerun `wxkey bootstrap` and keep its window open until wxkey finishes",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target, pid := "WeChat", 0
			if tt.shadow {
				target, pid = shadow, 75475
			}
			fk := newFakeImageKeyWait(tt.results...)
			fk.exitsIn, fk.overshoot = tt.exitsIn, tt.overshoot
			deadline := fk.now.Add(tt.wait)

			res, err := fk.waiter(target).run(scanFlags{pid: pid, root: "/Users/u/xwechat_files/wxid_example"}, tt.wait)

			if fk.attempts != tt.wantAttempts {
				t.Fatalf("attempts = %d, want %d", fk.attempts, tt.wantAttempts)
			}
			if fk.alive != tt.wantAlive {
				t.Errorf("process checks = %d, want %d", fk.alive, tt.wantAlive)
			}
			if !slices.Equal(fk.sleeps, tt.wantSleeps) {
				t.Errorf("pauses = %v, want %v", fk.sleeps, tt.wantSleeps)
			}
			if !slices.Equal(fk.notices, tt.wantNotices) {
				t.Errorf("notices = %q, want %q", fk.notices, tt.wantNotices)
			}
			for _, started := range fk.starts {
				if tt.wait > 0 && !started.Before(deadline) {
					t.Errorf("an attempt started at %s, after the deadline %s", started.Sub(imageKeyWaitStart), deadline.Sub(imageKeyWaitStart))
				}
			}
			for i, pause := range fk.sleeps {
				if pause > 15*time.Second {
					t.Errorf("pause %d = %s, want at most 15s", i, pause)
				}
				if end := fk.sleptAt[i].Add(pause); end.After(deadline) {
					t.Errorf("pause %d slept past the deadline: %s + %s > %s", i, fk.sleptAt[i].Sub(imageKeyWaitStart), pause, deadline.Sub(imageKeyWaitStart))
				}
			}
			for i, notice := range fk.notices {
				if !fk.noticed[i].Before(deadline) {
					t.Errorf("notice %d printed at %s, after the deadline %s", i, fk.noticed[i].Sub(imageKeyWaitStart), deadline.Sub(imageKeyWaitStart))
				}
				for _, leak := range []string{"wxid", imageKeyFound.ImageKey.Key} {
					if strings.Contains(notice, leak) {
						t.Errorf("notice %d leaks %q: %q", i, leak, notice)
					}
				}
			}
			if tt.wantSameErr {
				if err != tt.results[0].err {
					t.Fatalf("error = %v, want the attempt's own error unchanged:\n%v", err, tt.results[0].err)
				}
				if res != nil {
					t.Errorf("res = %v with an error, want nil", res)
				}
				return
			}
			if tt.wantErr == "" {
				if err != nil || res != imageKeyFound {
					t.Fatalf("res, err = %v, %v; want the key and no error", res, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain:\n%s", err, tt.wantErr)
			}
			if res != nil {
				t.Errorf("res = %v with an error, want nil", res)
			}
			if strings.Contains(err.Error(), imageKeyFound.ImageKey.Key) {
				t.Errorf("error leaks the image key:\n%v", err)
			}
			if strings.Contains(err.Error(), "did not appear within") {
				// Giving up is reported once the wait is over, give or take the
				// attempt that was running then: it starts up to a second before
				// the deadline and may end after it.
				if early := deadline.Sub(fk.now); early > imageKeyWaitLastTry {
					t.Errorf("gave up %s before the deadline", early)
				}
				if late, lastAttempt := fk.now.Sub(deadline), fk.now.Sub(fk.starts[len(fk.starts)-1]); late > lastAttempt {
					t.Errorf("gave up %s after the deadline, want at most the %s attempt that was running then", late, lastAttempt)
				}
			}
		})
	}
}

// TestWaitForImageKeyNoticeIsThrottled runs a whole default wait in which
// nobody ever clicks: the first notice follows the first failed attempt at
// once, later ones come at least 30s apart, each with the time left, and the
// last attempt leaves when the wait is over.
func TestWaitForImageKeyNoticeIsThrottled(t *testing.T) {
	fk := newFakeImageKeyWait(imageKeyAttempt{err: imageKeyScanNotFoundErr(false), takes: 2 * time.Second})
	deadline := fk.now.Add(defaultImageKeyWait)

	res, err := fk.waiter("the shadow WeChat").run(scanFlags{pid: 75475}, defaultImageKeyWait)

	if err == nil || res != nil {
		t.Fatalf("res, err = %v, %v; want the deadline error", res, err)
	}
	if want := "image_key did not appear within 5m0s: the shadow WeChat never signed in, or image_key never showed up in its memory. Last of 20 attempts: image-key command failed: exit status 1"; !strings.HasPrefix(err.Error(), want) {
		t.Errorf("error = %v, want it to start with:\n%s", err, want)
	}
	if fk.attempts != 20 {
		t.Errorf("attempts = %d, want 20", fk.attempts)
	}
	if len(fk.notices) != 9 {
		t.Fatalf("printed %d notices, want 9:\n%s", len(fk.notices), strings.Join(fk.notices, ""))
	}
	// 2s attempts, 3s 6s 12s then 15s pauses: attempts end at 2, 7, 15, 29, 46, 63, 80, ... seconds.
	var noticed []time.Duration
	for i, at := range fk.noticed {
		noticed = append(noticed, at.Sub(imageKeyWaitStart))
		if i > 0 && at.Sub(fk.noticed[i-1]) < 30*time.Second {
			t.Errorf("notice %d came %s after the previous one, want at least 30s", i, at.Sub(fk.noticed[i-1]))
		}
	}
	if want := []time.Duration{2 * time.Second, 46 * time.Second, 80 * time.Second, 114 * time.Second, 148 * time.Second, 182 * time.Second, 216 * time.Second, 250 * time.Second, 284 * time.Second}; !slices.Equal(noticed, want) {
		t.Errorf("notices printed at %v, want %v", noticed, want)
	}
	if want := imageKeyNotice("the shadow WeChat", "4m58s"); fk.notices[0] != want {
		t.Errorf("first notice = %q, want %q", fk.notices[0], want)
	}
	if want := imageKeyNotice("the shadow WeChat", "16s"); fk.notices[len(fk.notices)-1] != want {
		t.Errorf("last notice = %q, want %q", fk.notices[len(fk.notices)-1], want)
	}
	for i, at := range fk.noticed {
		// Each notice says how long is left, rounded to the second.
		if want := imageKeyNotice("the shadow WeChat", formatDuration(deadline.Sub(at))); fk.notices[i] != want {
			t.Errorf("notice %d = %q, want %q", i, fk.notices[i], want)
		}
	}
	if last := fk.starts[len(fk.starts)-1]; !last.Before(deadline) {
		t.Errorf("the last attempt started at %s, after the deadline", last.Sub(imageKeyWaitStart))
	}
	if early := deadline.Sub(fk.now); early > 0 {
		t.Errorf("gave up %s before the deadline", early)
	}
	if late := fk.now.Sub(deadline); late > 2*time.Second {
		t.Errorf("gave up %s after the deadline, want at most one attempt (2s) late", late)
	}
	for i, pause := range fk.sleeps {
		if pause > 15*time.Second {
			t.Errorf("pause %d = %s, want at most 15s", i, pause)
		}
		if end := fk.sleptAt[i].Add(pause); end.After(deadline) {
			t.Errorf("pause %d slept past the deadline: %s + %s > %s", i, fk.sleptAt[i].Sub(imageKeyWaitStart), pause, deadline.Sub(imageKeyWaitStart))
		}
	}
}

func TestImageKeyWaitPause(t *testing.T) {
	for _, tt := range []struct {
		failures int
		want     time.Duration
	}{
		{1, 3 * time.Second},
		{2, 6 * time.Second},
		{3, 12 * time.Second},
		{4, 15 * time.Second},
		{5, 15 * time.Second},
		{40, 15 * time.Second},
		{1000, 15 * time.Second},
	} {
		if got := imageKeyWaitPause(tt.failures); got != tt.want {
			t.Errorf("pause after %d failures = %s, want %s", tt.failures, got, tt.want)
		}
	}
}

func TestImageKeyWaitEnv(t *testing.T) {
	if defaultImageKeyWait != 5*time.Minute {
		t.Fatalf("default wait = %s, want the PBKDF probe's 5m0s", defaultImageKeyWait)
	}
	for _, tt := range []struct {
		value string
		want  time.Duration
	}{
		{"", defaultImageKeyWait},
		{"90s", 90 * time.Second},
		{"45", 45 * time.Second},
		{" 2m ", 2 * time.Minute},
		{"0", 0},
		{"-30s", -30 * time.Second},
		{"soon", defaultImageKeyWait},
	} {
		t.Setenv("WXKEY_IMAGE_KEY_WAIT", tt.value)
		if got := imageKeyWait(); got != tt.want {
			t.Errorf("WXKEY_IMAGE_KEY_WAIT=%q: wait = %s, want %s", tt.value, got, tt.want)
		}
	}
}

func TestImageKeyScanTimeoutEnv(t *testing.T) {
	if scanImageKeyTimeout != 60*time.Second {
		t.Fatalf("default scan timeout = %s, want 1m0s", scanImageKeyTimeout)
	}
	for _, tt := range []struct {
		value string
		want  time.Duration
	}{
		{"", scanImageKeyTimeout},
		{"90s", 90 * time.Second},
		{"120", 2 * time.Minute},
		{"0", scanImageKeyTimeout},
		{"-5s", scanImageKeyTimeout},
		{"later", scanImageKeyTimeout},
	} {
		t.Setenv("WXKEY_IMAGE_KEY_SCAN_TIMEOUT", tt.value)
		if got := imageKeyScanTimeout(); got != tt.want {
			t.Errorf("WXKEY_IMAGE_KEY_SCAN_TIMEOUT=%q: scan timeout = %s, want %s", tt.value, got, tt.want)
		}
	}
}

func TestImageKeyCommandTimeout(t *testing.T) {
	t.Setenv("WXKEY_IMAGE_KEY_SCAN_TIMEOUT", "")
	if got := imageKeyCommandTimeout(); got != 75*time.Second {
		t.Errorf("command timeout = %s, want 1m15s by default", got)
	}
	t.Setenv("WXKEY_IMAGE_KEY_SCAN_TIMEOUT", "3m")
	if got := imageKeyCommandTimeout(); got != 3*time.Minute+15*time.Second {
		t.Errorf("command timeout = %s, want the scan timeout plus 15s", got)
	}
}

func TestIsImageKeyNotFound(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"scan ended without the key, reported by the sudo rerun", imageKeyScanNotFoundErr(false), true},
		{"scan hit its time limit, reported by the sudo rerun", imageKeyScanNotFoundErr(true), true},
		{"scan ended without the key, no elevation needed", imageKeyChildErr("[wxkey] ERROR: image-key scan: image_key not found after 3 candidates using template /r/a.dat"), true},
		{"sudo rerun wrapper alone", imageKeyChildErr("[wxkey] ERROR: elevated wxkey run failed: exit status 1"), false},
		{"no validation sample", imageKeyNoSampleErr, false},
		{"no validation sample, reported by the sudo rerun", imageKeyChildErr("[wxkey] ERROR: elevated wxkey run failed: exit status 1\n[wxkey] ERROR: image-key scan: no WeChat V4 image .dat validation sample found; open a chat image in WeChat so *_t.dat is generated"), false},
		{"not found, then another error in the same run", imageKeyChildErr("[wxkey] ERROR: image-key scan: image_key not found after 3 candidates using template /r/a.dat\n[wxkey] ERROR: image-key scan: enumerate regions: boom"), false},
		{"elevated rerun failed for another reason", imageKeyChildErr("[wxkey] ERROR: elevated wxkey run failed: exit status 1\n[wxkey] ERROR: WeChat process 75475 exited before wxkey could read it (not a permission problem). Make sure WeChat opens and stays logged in, then rerun `wxkey bootstrap`."), false},
		{"task_for_pid still refused", imageKeyChildErr("[wxkey] ERROR: image-key scan: task_for_pid pid=75475 kr=5 (need admin privileges plus ad-hoc-signed WeChat; run wxkey bootstrap and keep SIP enabled)"), false},
		{"sudo refused the password", imageKeyChildErr("[wxkey] ERROR: auto-elevate via stored sudo credential failed: exit status 1: Sorry, try again.\n       original permission error: task_for_pid pid=75475 kr=5"), false},
		{"killed before it reported anything", errors.New("image-key command failed: timed out after 1m15s: signal: terminated"), false},
		{"'not found' outside the scan's own report", imageKeyChildErr("[wxkey] ERROR: image-key scan: no kvcomm-derived image_key verified; key not found after 3 candidates"), false},
		{"'not found' in a message without an error line", errors.New("image-key command failed: exit status 1\nimage_key not found after 3 candidates"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isImageKeyNotFound(tt.err); got != tt.want {
				t.Fatalf("isImageKeyNotFound = %v, want %v for:\n%v", got, tt.want, tt.err)
			}
		})
	}
}

func TestImageKeyTargetAlive(t *testing.T) {
	// The test process stands in for WeChat; nothing here needs WeChat.
	if !imageKeyTargetAlive(scanFlags{pid: os.Getpid()}) {
		t.Fatalf("own process %d reported as gone", os.Getpid())
	}
	gone := exec.Command("/usr/bin/true")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	if imageKeyTargetAlive(scanFlags{pid: gone.Process.Pid}) {
		t.Fatalf("exited process %d reported as alive", gone.Process.Pid)
	}
}

// TestImageKeyEcho: while bootstrap is waiting for image_key, the command's
// stderr is not echoed; with a single attempt it is, as bootstrap always did.
func TestImageKeyEcho(t *testing.T) {
	for _, tt := range []struct {
		wait time.Duration
		want io.Writer
	}{
		{defaultImageKeyWait, io.Discard},
		{time.Second, io.Discard},
		{0, os.Stderr},
		{-time.Second, os.Stderr},
	} {
		if got := imageKeyEcho(tt.wait); got != tt.want {
			t.Errorf("echo for a wait of %s = %v, want %v", tt.wait, got, tt.want)
		}
	}
}

// TestRunChildCapturedToKeepsStderr runs a shell that stands in for the
// image-key command (nothing here needs WeChat): whether or not its stderr is
// echoed while it runs, the same text comes back to go with the error.
func TestRunChildCapturedToKeepsStderr(t *testing.T) {
	const script = "echo out; echo '[wxkey] ERROR: stand-in failed' >&2; exit 3"
	const wantStderr = "[wxkey] ERROR: stand-in failed\n"
	var shown bytes.Buffer
	for _, tt := range []struct {
		name      string
		echo      io.Writer
		wantShown string
	}{
		{"echoed while it runs, as for a single attempt", &shown, wantStderr},
		{"not echoed, as while bootstrap waits", io.Discard, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			shown.Reset()
			out, stderr, err := runChildCapturedTo(tt.echo, time.Minute, "/bin/sh", "-c", script)
			if err == nil || err.Error() != "exit status 3" {
				t.Fatalf("err = %v, want exit status 3", err)
			}
			if string(out) != "out\n" || stderr != wantStderr {
				t.Fatalf("stdout, stderr = %q, %q; want %q, %q", out, stderr, "out\n", wantStderr)
			}
			if got := shown.String(); got != tt.wantShown {
				t.Errorf("echoed %q while the command ran, want %q", got, tt.wantShown)
			}
		})
	}
}
