package cli

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kmpoltorak/remote-command-orchestrator/internal/inventory"
	"github.com/kmpoltorak/remote-command-orchestrator/internal/job"
	"github.com/kmpoltorak/remote-command-orchestrator/internal/runner"
)

const (
	passwordEnv    = "RCO_WEB_PASSWORD" // #nosec G101 -- the variable's name, not a password
	minPasswordLen = 16
	keptRuns       = 20
)

const serveUsage = `Usage:
  rco serve -i INVENTORY --jobs DIR [--listen ADDR] [--allow-execute] [options]

Web page to preview, and with --allow-execute to run, the jobs in DIR:
DIR/NAME.yaml and DIR/NAME/job.yaml. Files are read on every request.
Every page needs the password in ` + passwordEnv + ` (at least 16 characters; any
user name). The page speaks plain HTTP: put a TLS reverse proxy in front.

  --jobs DIR              directory with the jobs
  --listen ADDR           address to listen on (default 127.0.0.1:8080)
  --allow-execute         let the page run jobs; without it, it only previews

Options as for run: --inventory, --concurrency, --timeout, --connect-timeout,
--handshake-timeout, --connect-retries, --retry-delay, --max-retry-delay,
--max-output, --known-hosts, --accept-new-host-keys, --quiet.
`

// serveFlags are the run flags that serve takes; the others choose what to run and are
// refused, not ignored.
var serveFlags = []string{
	"jobs", "listen", "allow-execute", "inventory", "concurrency", "timeout", "connect-timeout", "handshake-timeout",
	"connect-retries", "retry-delay", "max-retry-delay", "max-output", "known-hosts", "accept-new-host-keys", "quiet",
}

//go:embed web
var webFiles embed.FS

var pages = template.Must(template.New("").Funcs(template.FuncMap{"lines": outputLines}).ParseFS(webFiles, "web/*.html"))

func serve(args []string, stdout, stderr io.Writer) int {
	f := newFlags("rco serve")
	f.fs.SetOutput(io.Discard)
	s := &server{}
	listen := f.fs.String("listen", "127.0.0.1:8080", "")
	f.fs.StringVar(&s.jobs, "jobs", "", "")
	f.fs.BoolVar(&s.execute, "allow-execute", false, "")
	err := f.fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, serveUsage)
		return ExitOK
	}
	f.fs.Visit(func(fl *flag.Flag) {
		name := fl.Name
		for long, short := range aliases {
			if name == short {
				name = long
			}
		}
		if !slices.Contains(serveFlags, name) {
			err = cmp.Or(err, fmt.Errorf("--%s does not apply to serve", name))
		}
	})
	s.password, s.inv, s.opts = os.Getenv(passwordEnv), f.inv, f.o
	switch {
	case err != nil:
	case f.fs.NArg() > 0:
		err = fmt.Errorf("unexpected argument %q", f.fs.Arg(0))
	case s.jobs == "" || len(s.inv) == 0:
		err = errors.New("--jobs and --inventory are required")
	case s.opts.Concurrency < 1 || s.opts.MaxOutput < 1024:
		err = errors.New("--concurrency must be >= 1 and --max-output >= 1024")
	case len(s.password) < minPasswordLen:
		err = fmt.Errorf("%s must hold a password of at least %d characters", passwordEnv, minPasswordLen)
	default:
		if _, err = inventory.Load(s.inv...); err == nil {
			_, err = s.listJobs()
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v (see rco serve --help)\n", err)
		return ExitError
	}
	level := slog.LevelInfo
	if f.quiet {
		level = slog.LevelWarn
	}
	s.opts.Logger = slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s.ctx = ctx
	srv := &http.Server{
		Addr: *listen, Handler: s.handler(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 64 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	s.opts.Logger.Info("listening", "address", *listen, "execute", s.execute)
	select {
	case err := <-errc:
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitError
	case <-ctx.Done():
	}
	// ctx also cancels a running job; wait until its hosts have been told to stop.
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	s.wg.Wait()
	return ExitOK
}

type server struct {
	ctx            context.Context // ends with the process; runs outlive the request that started them
	password, jobs string
	inv            []string
	execute        bool
	opts           runner.Options

	wg   sync.WaitGroup
	mu   sync.Mutex
	runs []*webRun // newest first
	last int
}

type webRun struct {
	ID      int
	Job     string
	Hosts   int
	Started time.Time
	Report  *runner.Report // nil while running
}

type jobEntry struct {
	ID    string
	Job   *job.Job
	Error string
}

// plan is what a preview shows and an execution repeats. Digest covers the job files, the
// hosts, their addresses and users, and every command.
type plan struct {
	Entry       jobEntry
	Hosts       []dryHost
	Digest      string
	MaxFailures int
	in          runner.Input
}

type hostGroup struct {
	Name  string
	Hosts []string
}

type view struct {
	Execute bool
	JobsDir string
	Files   []string // the inventory
	Runs    []webRun // newest first
	Current int      // the run shown by run.html
	Run     *webRun

	Jobs     []jobEntry
	Groups   []hostGroup
	Selected map[string]bool
	JobID    string
	Error    string
	Plan     *plan
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.index)
	mux.HandleFunc("POST /run", s.start)
	mux.HandleFunc("GET /runs/{id}", s.show)
	mux.HandleFunc("POST /runs/delete", s.remove)
	for _, name := range []string{"style.css", "icon.svg"} {
		mux.HandleFunc("GET /"+name, func(w http.ResponseWriter, r *http.Request) {
			http.ServeFileFS(w, r, webFiles, "web/"+name)
		})
	}
	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	// Browsers attach the password to requests that other sites trigger, so those are refused.
	root.Handle("/", s.login(http.NewCrossOriginProtection().Handler(mux)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		root.ServeHTTP(w, r)
	})
}

func (s *server) login(next http.Handler) http.Handler {
	want := sha256.Sum256([]byte(s.password))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, password, _ := r.BasicAuth()
		got := sha256.Sum256([]byte(password))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			if password != "" {
				s.opts.Logger.Warn("wrong password", "client", r.RemoteAddr)
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="rco"`)
			http.Error(w, "password required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// listJobs reads every job in the directory. A broken one is listed with its error.
func (s *server) listJobs() ([]jobEntry, error) {
	entries, err := os.ReadDir(s.jobs)
	if err != nil {
		return nil, err
	}
	var out []jobEntry
	for _, e := range entries {
		path := filepath.Join(s.jobs, e.Name())
		st, err := os.Stat(path) // follows the symlinks of a mounted ConfigMap
		if err != nil || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		id := e.Name()
		if st.IsDir() {
			if _, err := os.Stat(filepath.Join(path, job.DefaultFile)); err != nil {
				continue
			}
		} else if ext := filepath.Ext(id); ext == ".yaml" || ext == ".yml" {
			id = strings.TrimSuffix(id, ext)
		} else {
			continue
		}
		j, err := job.Load(path)
		if err != nil {
			out = append(out, jobEntry{ID: id, Error: err.Error()})
			continue
		}
		out = append(out, jobEntry{ID: id, Job: j})
	}
	return out, nil
}

// plan prepares job id for the named hosts without reading credentials.
func (s *server) plan(jobs []jobEntry, inv *inventory.Inventory, id string, hosts []string) (*plan, error) {
	i := slices.IndexFunc(jobs, func(e jobEntry) bool { return e.ID == id })
	if i < 0 {
		return nil, fmt.Errorf("no job %q", id)
	}
	p := &plan{Entry: jobs[i]}
	if p.Entry.Job == nil {
		return nil, errors.New(p.Entry.Error)
	}
	if len(hosts) == 0 { // the CLI takes this as "all hosts"; a form should not
		return nil, errors.New("choose at least one host")
	}
	targets, err := inv.Select(inventory.Selector{Hosts: hosts})
	if err != nil {
		return nil, err
	}
	if p.MaxFailures, err = job.ParseMaxFailures(p.Entry.Job.MaxFailures, len(targets)); err != nil {
		return nil, err
	}
	p.in = runner.Input{Job: p.Entry.Job, Targets: targets}
	o := s.opts
	o.SkipCredentials = true
	r, err := runner.Prepare(p.in, o)
	if err != nil {
		return nil, err
	}
	p.Hosts = preview(r)
	data, err := json.Marshal([]any{p.Entry.Job.Hash, p.Hosts, p.MaxFailures})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	p.Digest = hex.EncodeToString(sum[:])
	return p, nil
}

func (s *server) index(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.render(w, http.StatusOK, q.Get("job"), q["host"], q.Has("job"), "")
}

// render shows the form, and the preview when one was asked for. problem is shown instead.
func (s *server) render(w http.ResponseWriter, status int, id string, hosts []string, show bool, problem string) {
	v := s.view()
	v.JobID, v.Selected, v.Error = id, map[string]bool{}, problem
	for _, h := range hosts {
		v.Selected[h] = true
	}
	inv, err := inventory.Load(s.inv...)
	if err == nil {
		v.Jobs, err = s.listJobs()
	}
	if err != nil {
		s.opts.Logger.Error("reading jobs or inventory", "error", err)
		http.Error(w, "the jobs or the inventory cannot be read; see the server's log", http.StatusInternalServerError)
		return
	}
	for _, name := range slices.Sorted(maps.Keys(inv.Groups)) {
		v.Groups = append(v.Groups, hostGroup{Name: name, Hosts: hostNames(inv.Groups[name].Hosts)})
	}
	if len(inv.Hosts) > 0 {
		v.Groups = append(v.Groups, hostGroup{Name: "no group", Hosts: hostNames(inv.Hosts)})
	}
	if show && problem == "" {
		if v.Plan, err = s.plan(v.Jobs, inv, id, hosts); err != nil {
			v.Error, status = err.Error(), http.StatusBadRequest
		}
	}
	s.page(w, status, "index.html", v)
}

// view copies what every page shows, so templates never race with a running job.
func (s *server) view() view {
	v := view{Execute: s.execute, JobsDir: s.jobs, Files: s.inv}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, run := range s.runs {
		v.Runs = append(v.Runs, *run)
	}
	return v
}

func hostNames(hosts []inventory.Host) []string {
	var out []string
	for _, h := range hosts {
		out = append(out, h.Name)
	}
	return out
}

func (s *server) page(w http.ResponseWriter, status int, name string, v view) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := pages.ExecuteTemplate(w, name, v); err != nil {
		s.opts.Logger.Warn("writing page", "error", err)
	}
}

// start runs what the preview showed. Anything that changed since then is refused.
func (s *server) start(w http.ResponseWriter, r *http.Request) {
	if !s.execute {
		http.Error(w, "this server only previews (started without --allow-execute)", http.StatusForbidden)
		return
	}
	if !readForm(w, r) {
		return
	}
	id, hosts := r.PostForm.Get("job"), r.PostForm["host"]
	inv, err := inventory.Load(s.inv...)
	if err != nil {
		s.render(w, http.StatusBadRequest, id, hosts, false, "")
		return
	}
	jobs, err := s.listJobs()
	var p *plan
	if err == nil {
		p, err = s.plan(jobs, inv, id, hosts)
	}
	if err != nil {
		s.render(w, http.StatusBadRequest, id, hosts, false, err.Error())
		return
	}
	if p.Digest != r.PostForm.Get("digest") {
		s.render(w, http.StatusConflict, id, hosts, false, "The job or the hosts changed after the preview. Preview it again.")
		return
	}
	o := s.opts
	o.MaxFailures, o.Progress = p.MaxFailures, 10*time.Second
	run, err := runner.Prepare(p.in, o)
	if err != nil {
		s.render(w, http.StatusBadRequest, id, hosts, false, "Nothing was contacted: "+err.Error())
		return
	}

	s.mu.Lock()
	if len(s.runs) > 0 && s.runs[0].Report == nil {
		s.mu.Unlock()
		s.render(w, http.StatusConflict, id, hosts, false, "Another job is still running.")
		return
	}
	s.last++
	entry := &webRun{ID: s.last, Job: p.in.Job.Name, Hosts: len(p.in.Targets), Started: time.Now().UTC()}
	s.runs = append([]*webRun{entry}, s.runs[:min(len(s.runs), keptRuns-1)]...)
	s.wg.Add(1)
	s.mu.Unlock()

	s.opts.Logger.Info("starting", "run", entry.ID, "job", entry.Job, "hosts", entry.Hosts, "client", r.RemoteAddr)
	go func() {
		defer s.wg.Done()
		rep := run.Run(s.ctx)
		s.mu.Lock()
		entry.Report = rep
		s.mu.Unlock()
		s.opts.Logger.Info("finished", "run", entry.ID, "result", rep.Summary.String())
	}()
	http.Redirect(w, r, fmt.Sprintf("/runs/%d", entry.ID), http.StatusSeeOther)
}

func readForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "unreadable form", http.StatusBadRequest)
		return false
	}
	return true
}

// remove forgets the results of the runs in the form. A running job stays: it is also what
// keeps a second one from starting.
func (s *server) remove(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	ids := r.PostForm["id"]
	chosen := func(e *webRun) bool { return slices.Contains(ids, strconv.Itoa(e.ID)) }
	s.mu.Lock()
	running := slices.ContainsFunc(s.runs, func(e *webRun) bool { return e.Report == nil && chosen(e) })
	if !running {
		s.runs = slices.DeleteFunc(s.runs, chosen)
	}
	s.mu.Unlock()
	if running {
		http.Error(w, "the job is still running; delete its result when it is done", http.StatusConflict)
		return
	}
	s.opts.Logger.Info("results deleted", "runs", ids, "client", r.RemoteAddr)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *server) show(w http.ResponseWriter, r *http.Request) {
	v := s.view()
	i := slices.IndexFunc(v.Runs, func(e webRun) bool { return strconv.Itoa(e.ID) == r.PathValue("id") })
	if i < 0 {
		http.Error(w, "no such run; only the last runs since the start are kept", http.StatusNotFound)
		return
	}
	v.Run, v.Current = &v.Runs[i], v.Runs[i].ID
	if v.Run.Report == nil {
		w.Header().Set("Refresh", "3")
	}
	s.page(w, http.StatusOK, "run.html", v)
}
