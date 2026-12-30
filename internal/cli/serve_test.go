package cli

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/kmpoltorak/remote-command-orchestrator/internal/runner"
)

const webPassword = "correct horse battery"

// web starts the page over the fixture's inventory with its job as "job".
func web(t *testing.T, f fixture, execute bool) (*server, *httptest.Server) {
	t.Helper()
	jobs := filepath.Join(f.dir, "jobs")
	if err := os.Mkdir(jobs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.job, filepath.Join(jobs, "job.yaml")); err != nil {
		t.Fatal(err)
	}
	o := newFlags("test").o
	o.KnownHosts, o.Logger = f.known, slog.New(slog.DiscardHandler)
	s := &server{ctx: context.Background(), password: webPassword, jobs: jobs, inv: []string{f.inv}, execute: execute, opts: o}
	srv := httptest.NewServer(s.handler())
	t.Cleanup(func() { srv.Close(); s.wg.Wait() })
	return s, srv
}

func call(t *testing.T, method, link string, form url.Values, header ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, link, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("me", webPassword)
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

// previewed returns the form that the preview of these hosts would submit.
func previewed(t *testing.T, base string, hosts ...string) url.Values {
	t.Helper()
	form := url.Values{"job": {"job"}, "host": hosts}
	code, body := call(t, "GET", base+"/?"+form.Encode(), nil)
	m := regexp.MustCompile(`name="digest" value="(\w+)"`).FindStringSubmatch(body)
	if code != http.StatusOK || m == nil {
		t.Fatalf("no preview: %d\n%s", code, body)
	}
	form.Set("digest", m[1])
	return form
}

func TestWebNeedsThePassword(t *testing.T) {
	f := setup(t)
	s, srv := web(t, f, true)
	for _, path := range []string{"/", "/runs/1", "/style.css", "/icon.svg"} {
		if code, _ := call(t, "GET", srv.URL+path, nil, "Authorization", ""); code != http.StatusUnauthorized {
			t.Errorf("%s without a password: %d", path, code)
		}
	}
	if code, body := call(t, "GET", srv.URL+"/icon.svg", nil); code != http.StatusOK || !strings.HasPrefix(body, "<svg") {
		t.Errorf("icon: %d", code)
	}
	form := previewed(t, srv.URL, "web-01")
	if code, _ := call(t, "POST", srv.URL+"/run", form, "Authorization", "Basic bWU6d3Jvbmc="); code != http.StatusUnauthorized {
		t.Errorf("a wrong password started a run: %d", code)
	}
	if code, _ := call(t, "POST", srv.URL+"/run", form, "Sec-Fetch-Site", "cross-site"); code != http.StatusForbidden {
		t.Errorf("another site started a run: %d", code)
	}
	if code, body := call(t, "GET", srv.URL+"/healthz", nil, "Authorization", ""); code != http.StatusOK || body != "ok\n" {
		t.Errorf("healthz: %d %s", code, body)
	}
	if len(s.runs) != 0 || f.srv.Conns.Load() != 0 {
		t.Error("a refused request reached a host")
	}
}

func TestWebRunsOnlyWhatWasPreviewed(t *testing.T) {
	f := setup(t)
	s, srv := web(t, f, true)
	form := previewed(t, srv.URL, "web-01", "web-02")
	if f.srv.Conns.Load() != 0 {
		t.Fatal("the preview connected")
	}

	path := filepath.Join(s.jobs, "job.yaml")
	original := mustRead(path)
	os.WriteFile(path, append(original, "  - {name: extra, command: reboot}\n"...), 0o600)
	if code, body := call(t, "POST", srv.URL+"/run", form); code != http.StatusConflict || !strings.Contains(body, "changed after the preview") {
		t.Fatalf("a changed job ran: %d", code)
	}
	os.WriteFile(path, original, 0o600)
	fewer := url.Values{"job": form["job"], "digest": form["digest"], "host": {"web-01"}}
	if code, _ := call(t, "POST", srv.URL+"/run", fewer); code != http.StatusConflict {
		t.Fatalf("other hosts than previewed: %d", code)
	}
	if f.srv.Conns.Load() != 0 {
		t.Fatal("a refused run connected")
	}

	code, _ := call(t, "POST", srv.URL+"/run", form) // follows the redirect to /runs/1
	s.wg.Wait()
	_, body := call(t, "GET", srv.URL+"/runs/1", nil)
	if code != http.StatusOK || !strings.Contains(body, "| color=blue") || !strings.Contains(body, "fail-on-red") ||
		!strings.Contains(body, "2 hosts: 1 succeeded") {
		t.Fatalf("%d\n%s", code, body)
	}
	if strings.Contains(body, "cli-secret") {
		t.Fatal("password leaked")
	}
}

func TestWebRefusals(t *testing.T) {
	f := setup(t)
	s, srv := web(t, f, true)
	os.WriteFile(filepath.Join(s.jobs, "broken.yaml"), []byte("name: x\nnosuchfield: 1\n"), 0o600)
	if code, body := call(t, "GET", srv.URL+"/", nil); code != http.StatusOK || !strings.Contains(body, "nosuchfield") {
		t.Errorf("a broken job must be listed with its error: %d", code)
	}
	for query, want := range map[string]string{
		"job=job":                      "choose at least one host",
		"job=broken&host=web-01":       "nosuchfield",
		"job=../inventory&host=web-01": "no job",
		"job=job&host=no-such-host":    "no-such-host",
	} {
		if code, body := call(t, "GET", srv.URL+"/?"+query, nil); code != http.StatusBadRequest || !strings.Contains(body, want) {
			t.Errorf("%s: %d, want 400 with %q", query, code, want)
		}
	}
	form := previewed(t, srv.URL, "web-01")
	s.runs = []*webRun{{ID: 1, Job: "still running"}}
	if code, body := call(t, "POST", srv.URL+"/run", form); code != http.StatusConflict || !strings.Contains(body, "still running") {
		t.Errorf("a second run: %d", code)
	}
	s.runs, s.execute = nil, false
	if code, _ := call(t, "POST", srv.URL+"/run", form); code != http.StatusForbidden {
		t.Errorf("run without --allow-execute: %d", code)
	}
	if _, body := call(t, "GET", srv.URL+"/?job=job&host=web-01", nil); strings.Contains(body, `action="/run"`) {
		t.Error("a preview-only page offers to run")
	}
	if f.srv.Conns.Load() != 0 {
		t.Error("a refused run connected")
	}
}

func TestWebDeletesResults(t *testing.T) {
	f := setup(t)
	s, srv := web(t, f, true)
	done := &runner.Report{}
	s.runs = []*webRun{{ID: 4, Job: "four"}, {ID: 3, Job: "three", Report: done}, {ID: 2, Job: "two", Report: done}, {ID: 1, Job: "one", Report: done}}
	kept := func() (ids []int) {
		for _, run := range s.runs {
			ids = append(ids, run.ID)
		}
		return ids
	}
	del := func(header []string, ids ...string) (int, string) {
		return call(t, "POST", srv.URL+"/runs/delete", url.Values{"id": ids}, header...)
	}

	if _, body := call(t, "GET", srv.URL+"/runs/4", nil); strings.Contains(body, "Delete run") || strings.Contains(body, `name="id" value="4"`) {
		t.Error("the page offers to delete a running job")
	}
	if code, _ := del(nil, "4", "3"); code != http.StatusConflict || len(s.runs) != 4 {
		t.Errorf("a running job: %d, kept %v", code, kept())
	}
	if code, _ := del([]string{"Sec-Fetch-Site", "cross-site"}, "3"); code != http.StatusForbidden || len(s.runs) != 4 {
		t.Errorf("another site: %d, kept %v", code, kept())
	}
	if _, body := call(t, "GET", srv.URL+"/runs/3", nil); !strings.Contains(body, "Delete run #3") {
		t.Error("no way to delete a finished run")
	}
	code, body := del(nil, "2", "99") // follows the redirect to /
	if code != http.StatusOK || !slices.Equal(kept(), []int{4, 3, 1}) || strings.Contains(body, "/runs/2") {
		t.Errorf("deleting run 2: %d, kept %v", code, kept())
	}
	if code, _ := call(t, "GET", srv.URL+"/runs/2", nil); code != http.StatusNotFound {
		t.Errorf("a deleted run: %d", code)
	}
	// "Delete all" sends the finished runs that the page listed.
	var all []string
	for _, m := range regexp.MustCompile(`name="id" value="(\d+)"`).FindAllStringSubmatch(body, -1) {
		all = append(all, m[1])
	}
	if code, _ := del(nil, all...); code != http.StatusOK || !slices.Equal(kept(), []int{4}) {
		t.Errorf("deleting all %v: %d, kept %v", all, code, kept())
	}
}

func TestServeUsageErrors(t *testing.T) {
	f := setup(t)
	good := []string{"serve", "-i", f.inv, "--jobs", f.dir, "--listen", "127.0.0.1:-1"}
	for _, tc := range []struct {
		password, want string
		args           []string
	}{
		{"", passwordEnv, good},
		{"short", passwordEnv, good},
		{webPassword, "--jobs and --inventory", []string{"serve", "-i", f.inv}},
		{webPassword, "--execute does not apply", append(good, "--execute")},
		{webPassword, "--host does not apply", append(good, "-H", "web-01")},
		{webPassword, "unexpected argument", append(good, "extra")},
		{webPassword, "no such file", append(good, "--jobs", f.dir+"/none")},
		{webPassword, "invalid port", good}, // everything else was accepted
	} {
		t.Setenv(passwordEnv, tc.password)
		if code, _, stderr := main(t, tc.args...); code != ExitError || !strings.Contains(stderr, tc.want) {
			t.Errorf("%v: %d %s, want %q", tc.args, code, stderr, tc.want)
		}
	}
	if code, stdout, _ := main(t, "serve", "--help"); code != ExitOK || !strings.Contains(stdout, passwordEnv) {
		t.Errorf("help: %d %s", code, stdout)
	}
}
