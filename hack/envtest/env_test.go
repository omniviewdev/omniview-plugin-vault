//go:build unix

package envtest

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const markerText = "omniview-vault local environment: the files in this directory belong to hack/env.sh"

// kindStub stands in for kind: the clusters that it has are the lines of $STUB_CLUSTERS, and the variables say how it fails.
const kindStub = `#!/bin/sh
echo "kind $*" >>"$STUB_LOG"
case "$1 $2" in
"get clusters")
  case "${KIND_LISTING:-}" in
  fail) echo "Cannot connect to the Docker daemon" >&2; exit 1 ;;
  cut)
    # The first cluster, and the others only after a reader that stopped at the first has gone.
    head -n 1 "$STUB_CLUSTERS"
    sleep 0.3
    tail -n +2 "$STUB_CLUSTERS"
    ;;
  *) cat "$STUB_CLUSTERS" ;;
  esac
  ;;
"delete cluster")
  [ -z "${KIND_DELETE_FAILS:-}" ] || { echo "could not delete the cluster" >&2; exit 1; }
  name=""
  prev=""
  for arg in "$@"; do
    [ "$prev" != "--name" ] || name="$arg"
    prev="$arg"
  done
  if [ -z "${KIND_KEEPS_CLUSTER:-}" ]; then
    grep -vx "$name" "$STUB_CLUSTERS" >"$STUB_CLUSTERS.new" || true
    mv "$STUB_CLUSTERS.new" "$STUB_CLUSTERS"
  fi
  echo "Deleting cluster" >&2
  ;;
esac
`

// dockerStub stands in for docker: the containers that it has are the lines of $STUB_CONTAINERS (an ID and a name).
const dockerStub = `#!/bin/sh
echo "docker $*" >>"$STUB_LOG"
if [ -n "${DOCKER_DOWN:-}" ]; then
  echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?" >&2
  exit 1
fi
ref=""
for arg in "$@"; do ref="$arg"; done
case "$1" in
inspect)
  line="$(awk -v r="$ref" '$1 == r || $2 == r { print }' "$STUB_CONTAINERS")"
  if [ -z "$line" ]; then
    echo "Error: No such container: $ref" >&2
    exit 1
  fi
  case "$*" in
  *"{{.Name}}"*) printf '/%s\n' "$(echo "$line" | cut -d' ' -f2)" ;;
  *"{{.State.Running}}"*) echo true ;;
  *) echo "$line" | cut -d' ' -f1 ;;
  esac
  ;;
rm)
  [ -z "${DOCKER_RM_FAILS:-}" ] || { echo "Error: the container could not be removed" >&2; exit 1; }
  awk -v r="$ref" '$1 != r' "$STUB_CONTAINERS" >"$STUB_CONTAINERS.new"
  mv "$STUB_CONTAINERS.new" "$STUB_CONTAINERS"
  echo "$ref"
  ;;
esac
`

// fixture is one run of the script: a state directory that may or may not exist, and stand-ins for the tools, first on the path.
type fixture struct {
	t          *testing.T
	home       string
	dir        string // the state directory
	bin        string
	log        string
	clusters   string
	containers string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	f := &fixture{
		t: t, home: filepath.Join(root, "home"), dir: filepath.Join(root, "env"), bin: filepath.Join(root, "bin"),
		log: filepath.Join(root, "calls.log"), clusters: filepath.Join(root, "clusters"), containers: filepath.Join(root, "containers"),
	}
	for _, dir := range []string{f.home, f.bin} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.put(f.log, "")
	f.put(f.clusters, "")
	f.put(f.containers, "")
	f.stub("kind", kindStub)
	f.stub("docker", dockerStub)
	for _, tool := range []string{"vault", "kubectl", "jq", "curl"} {
		f.stub(tool, "#!/bin/sh\nexit 0\n")
	}
	return f
}

func (f *fixture) put(path, content string) {
	f.t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) stub(name, script string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.bin, name), []byte(script), 0o755); err != nil {
		f.t.Fatal(err)
	}
}

// environment makes the state directory as `up` would, with the record of what it started.
func (f *fixture) environment(record ...string) {
	f.t.Helper()
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		f.t.Fatal(err)
	}
	f.put(filepath.Join(f.dir, ".omniview-vault-env"), markerText+"\n")
	f.put(filepath.Join(f.dir, "state.env"), strings.Join(record, "\n")+"\n")
	f.put(filepath.Join(f.dir, "root-token"), "secret\n")
}

// run runs the script and says what it printed and how it ended.
func (f *fixture) run(extra []string, args ...string) (string, int) {
	f.t.Helper()
	script, err := filepath.Abs("../env.sh")
	if err != nil {
		f.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", append([]string{script}, args...)...)
	cmd.Dir = f.t.TempDir()
	cmd.Env = []string{
		"PATH=" + f.bin + ":" + os.Getenv("PATH"), "HOME=" + f.home, "OMNIVIEW_VAULT_ENV_DIR=" + f.dir,
		"STUB_LOG=" + f.log, "STUB_CLUSTERS=" + f.clusters, "STUB_CONTAINERS=" + f.containers,
	}
	cmd.Env = append(cmd.Env, extra...)
	output, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			f.t.Fatalf("the script did not run: %v", err)
		}
		code = exit.ExitCode()
	}
	return string(output), code
}

func (f *fixture) read(path string) string {
	f.t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(content)
}

func (f *fixture) exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// vaultLike starts a process whose command line is what the Vault development server's is, with its certificates in the directory.
func (f *fixture) vaultLike(certificates string) int {
	f.t.Helper()
	cmd := exec.Command("bash", "-c", `exec -a "vault server -dev -dev-tls -dev-tls-cert-dir=`+certificates+` -dev-no-store-token" sleep 120`)
	if err := cmd.Start(); err != nil {
		f.t.Fatal(err)
	}
	go func() { _ = cmd.Wait() }() // So that a process that is killed is gone, and not a zombie that still answers a signal of 0.
	f.t.Cleanup(func() { _ = cmd.Process.Kill() })
	// The command line is the new one only once bash has executed sleep.
	for range 100 {
		if out, _ := exec.Command("ps", "-ww", "-p", strconv.Itoa(cmd.Process.Pid), "-o", "command=").Output(); strings.Contains(string(out), "dev-tls-cert-dir") {
			return cmd.Process.Pid
		}
		time.Sleep(20 * time.Millisecond)
	}
	f.t.Fatal("the stand-in for Vault did not start")
	return 0
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

func TestDownLeavesADirectoryThatItDidNotMakeAlone(t *testing.T) {
	f := newFixture(t)
	f.put(f.clusters, "omniview-vault\nother\n")
	if err := os.MkdirAll(filepath.Join(f.dir, "papers"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.put(filepath.Join(f.dir, "notes.txt"), "keep me")
	f.put(filepath.Join(f.dir, "papers", "thesis.txt"), "and me")
	// A file that is called the record, in a directory that this script did not make, is not believed.
	f.put(filepath.Join(f.dir, "state.env"), "KIND_CLUSTER=omniview-vault\nVAULT_PID=1\n")

	output, code := f.run(nil, "down")
	if code == 0 || !strings.Contains(output, "was not made by this script") {
		t.Errorf("down ended with %d: %s", code, output)
	}
	for _, kept := range []string{"notes.txt", "papers/thesis.txt", "state.env"} {
		if !f.exists(filepath.Join(f.dir, kept)) {
			t.Errorf("%s was deleted", kept)
		}
	}
	if calls := f.read(f.log); calls != "" {
		t.Errorf("a record that is not this script's was acted on:\n%s", calls)
	}
}

func TestUpLeavesADirectoryThatItDidNotMakeAlone(t *testing.T) {
	f := newFixture(t)
	if err := os.MkdirAll(f.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.dir, 0o755); err != nil { // Whatever the umask is.
		t.Fatal(err)
	}
	f.put(filepath.Join(f.dir, "notes.txt"), "keep me")

	output, code := f.run(nil, "up")
	if code == 0 || !strings.Contains(output, "left alone") {
		t.Errorf("up ended with %d: %s", code, output)
	}
	if f.exists(filepath.Join(f.dir, ".omniview-vault-env")) {
		t.Error("a directory that is somebody else's was marked as this script's")
	}
	if info, err := os.Stat(f.dir); err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("the mode of the directory was changed: %v %v", info, err)
	}
	if calls := f.read(f.log); calls != "" {
		t.Errorf("tools were run:\n%s", calls)
	}
}

func TestDownRefusesWhatCannotBeADirectoryOfTheScriptsOwn(t *testing.T) {
	for name, tc := range map[string]struct {
		dir  func(f *fixture) string
		want string
	}{
		"the home directory": {func(f *fixture) string { return f.home }, "not a place for this script's files"},
		"the root":           {func(f *fixture) string { return "/" }, "not a place for this script's files"},
		"a symbolic link": {func(f *fixture) string {
			f.environment()
			link := filepath.Join(filepath.Dir(f.dir), "link")
			if err := os.Symlink(f.dir, link); err != nil {
				t.Skipf("symbolic links: %v", err)
			}
			return link
		}, "symbolic link"},
	} {
		f := newFixture(t)
		f.put(filepath.Join(f.home, "keep.txt"), "mine")
		dir := tc.dir(f)
		f.dir = dir
		output, code := f.run(nil, "down")
		if code == 0 || !strings.Contains(output, tc.want) {
			t.Errorf("%s: down ended with %d: %s", name, code, output)
		}
		if !f.exists(filepath.Join(f.home, "keep.txt")) {
			t.Errorf("%s: a file was deleted", name)
		}
		if name == "a symbolic link" && !f.exists(filepath.Join(filepath.Dir(dir), "env", "state.env")) {
			t.Errorf("%s: what the link leads to was deleted", name)
		}
	}
}

func TestDownWithNothingThereHasNothingToDo(t *testing.T) {
	f := newFixture(t)
	output, code := f.run(nil, "down")
	if code != 0 || !strings.Contains(output, "nothing was running") {
		t.Errorf("down ended with %d: %s", code, output)
	}
	if calls := f.read(f.log); calls != "" {
		t.Errorf("tools were run:\n%s", calls)
	}
}

func TestDownStopsEverythingThatWasRecordedAndOnlyThenRemovesTheRecord(t *testing.T) {
	f := newFixture(t)
	pid := f.vaultLike(filepath.Join(f.dir, "vault-tls"))
	f.put(f.clusters, "a-cluster\nomniview-vault\nsomeone-elses\n")
	f.put(f.containers, "f00d someone-elses-container\nabc123 omniview-vault-localstack\n")
	f.environment("VAULT_PID="+strconv.Itoa(pid), "KIND_CLUSTER=omniview-vault", "LOCALSTACK_ID=abc123")

	output, code := f.run(nil, "down")
	if code != 0 || !strings.Contains(output, "stopped") {
		t.Fatalf("down ended with %d: %s", code, output)
	}
	if f.exists(f.dir) {
		t.Error("the directory is still there after everything was stopped")
	}
	if alive(pid) {
		t.Error("the Vault server is still running")
	}
	if got := f.read(f.clusters); got != "a-cluster\nsomeone-elses\n" {
		t.Errorf("the clusters that are left: %q (the others are not touched)", got)
	}
	if got := f.read(f.containers); got != "f00d someone-elses-container\n" {
		t.Errorf("the containers that are left: %q", got)
	}
	calls := f.read(f.log)
	if !strings.Contains(calls, "kind delete cluster --name omniview-vault ") || !strings.Contains(calls, "docker rm -f abc123") {
		t.Errorf("calls:\n%s", calls)
	}
	if strings.Contains(calls, "a-cluster") || strings.Contains(calls, "someone-elses") {
		t.Errorf("a cluster or a container that was not recorded was named:\n%s", calls)
	}
}

func TestDownDeletesTheClusterEvenWhenKindsListingIsCutShort(t *testing.T) {
	f := newFixture(t)
	// The cluster is the first that kind lists and others follow: a reader that stops at the match leaves kind to write to a closed
	// pipe, and under pipefail the listing then fails, which an earlier version read as a cluster that is not there.
	f.put(f.clusters, "omniview-vault\nsomeone-elses\nanother\n")
	f.environment("KIND_CLUSTER=omniview-vault")

	output, code := f.run([]string{"KIND_LISTING=cut"}, "down")
	if code != 0 {
		t.Fatalf("down ended with %d: %s", code, output)
	}
	if calls := f.read(f.log); !strings.Contains(calls, "kind delete cluster --name omniview-vault ") {
		t.Errorf("the cluster was not deleted:\n%s", calls)
	}
	if got := f.read(f.clusters); got != "someone-elses\nanother\n" {
		t.Errorf("the clusters that are left: %q", got)
	}
	if f.exists(f.dir) {
		t.Error("the record was not removed after the cluster was deleted")
	}
}

func TestDownKeepsTheRecordUnlessEverythingThatWasRecordedIsConfirmedGone(t *testing.T) {
	for name, tc := range map[string]struct {
		extra []string
		want  string
	}{
		"kind cannot delete the cluster":                  {[]string{"KIND_DELETE_FAILS=1"}, "could not be deleted"},
		"kind says it deleted it and it is still there":   {[]string{"KIND_KEEPS_CLUSTER=1"}, "still there after it was deleted"},
		"kind cannot say whether the cluster is gone":     {[]string{"KIND_LISTING=fail"}, "could not confirm that cluster"},
		"docker cannot remove the container":              {[]string{"DOCKER_RM_FAILS=1"}, "could not be removed"},
		"docker cannot say whether the container is gone": {[]string{"DOCKER_DOWN=1"}, "could not say whether container"},
	} {
		f := newFixture(t)
		f.put(f.clusters, "omniview-vault\n")
		f.put(f.containers, "abc123 omniview-vault-localstack\n")
		f.environment("KIND_CLUSTER=omniview-vault", "LOCALSTACK_ID=abc123")
		record := f.read(filepath.Join(f.dir, "state.env"))

		output, code := f.run(tc.extra, "down")
		if code == 0 || !strings.Contains(output, tc.want) || !strings.Contains(output, "down` again") {
			t.Errorf("%s: down ended with %d: %s", name, code, output)
		}
		if !f.exists(f.dir) || f.read(filepath.Join(f.dir, "state.env")) != record || !f.exists(filepath.Join(f.dir, ".omniview-vault-env")) {
			t.Errorf("%s: the record was not kept", name)
		}
	}
}

func TestDownStopsWhatItCanEvenWhenSomethingElseCannotBeStopped(t *testing.T) {
	f := newFixture(t)
	pid := f.vaultLike(filepath.Join(f.dir, "vault-tls"))
	f.put(f.clusters, "omniview-vault\n")
	f.put(f.containers, "abc123 omniview-vault-localstack\n")
	f.environment("VAULT_PID="+strconv.Itoa(pid), "KIND_CLUSTER=omniview-vault", "LOCALSTACK_ID=abc123")

	_, code := f.run([]string{"KIND_DELETE_FAILS=1"}, "down")
	if code == 0 {
		t.Error("down succeeded though the cluster could not be deleted")
	}
	if alive(pid) {
		t.Error("the Vault server was left running because the cluster could not be deleted")
	}
	if got := f.read(f.containers); got != "" {
		t.Errorf("the container was left because the cluster could not be deleted: %q", got)
	}

	// The record is what a second run goes by: with the cluster deletable it finishes what is left, and removes the record.
	output, code := f.run(nil, "down")
	if code != 0 || f.exists(f.dir) {
		t.Errorf("the second down ended with %d, the directory exists: %v\n%s", code, f.exists(f.dir), output)
	}
	if !strings.Contains(output, "is already gone") {
		t.Errorf("the container that the first run removed is said to be gone: %s", output)
	}
}

func TestDownDoesNotSignalAProcessThatIsNotTheVaultOfThisEnvironment(t *testing.T) {
	f := newFixture(t)
	elsewhere := f.vaultLike(filepath.Join(filepath.Dir(f.dir), "another-environment", "vault-tls"))
	unrelated := exec.Command("sleep", "120")
	if err := unrelated.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = unrelated.Wait() }()
	t.Cleanup(func() { _ = unrelated.Process.Kill() })

	for name, pid := range map[string]int{"a program that is not Vault": unrelated.Process.Pid, "the Vault of another environment": elsewhere} {
		f.environment("VAULT_PID=" + strconv.Itoa(pid))
		output, code := f.run(nil, "down")
		if code != 0 || !strings.Contains(output, "not signalled") {
			t.Errorf("%s: down ended with %d: %s", name, code, output)
		}
		if !alive(pid) {
			t.Errorf("%s was signalled", name)
		}
		if f.exists(f.dir) {
			t.Errorf("%s: the directory was kept for a process that is not the environment's", name)
		}
	}
}

func TestDownSaysWhenTheServerItRecordedIsAlreadyGone(t *testing.T) {
	f := newFixture(t)
	gone := exec.Command("true")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	f.environment("VAULT_PID=" + strconv.Itoa(gone.Process.Pid))
	output, code := f.run(nil, "down")
	if code != 0 || !strings.Contains(output, "is gone") || f.exists(f.dir) {
		t.Errorf("down ended with %d: %s", code, output)
	}
}
