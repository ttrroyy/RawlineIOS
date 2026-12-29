"""Link the transports RawlineMobile builds from an upstream checkout plus its own client
(carriers/<name>/*.go placed under the upstream's cmd/, see RawlineMobile scripts/build_olcrtc.sh and
build_dns_engines.sh) into RawlineCore as in-process packages (carrierpatch.py has the steps).

usage: patch_upstream_ios.py <name> <upstream checkout> <RawlineIOS third_party/rawlinemobile/carriers> <RawlineCore dir>

The upstream module moves to RawlineCore/carriers/<name> whole (its internal/ packages stay importable),
the Rawline client becomes RawlineCore/carriers/<name>/<client dir> with Run(args, stdin, stdout).
Prints the go.mod files whose requirements merge_gomod.py must add.
"""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import carrierpatch  # noqa: E402


def olcrtc_hook(stage: Path, client: Path):
    subprocess.run([sys.executable, str(client / "patch" / "hook.py"), str(stage)], check=True)


def openfluxkey_overlay(stage: Path, client: Path):
    for f in (client / "bridge").glob("*.go"):
        shutil.copyfile(f, stage / "bridge" / f.name)
    app_captcha(stage, client)


def app_captcha(stage: Path, client: Path):
    """The provider's captcha goes to the app as on Android (CAPTCHA_SOLVE|cookies|<page>| on stdout,
    CAPTCHA_RESULT| back): captcha_android.go serves iOS too."""
    for f in stage.rglob("captcha_android.go"):
        s = f.read_text(encoding="utf-8")
        assert s.startswith("//go:build android\n"), f
        # One process here, not one per run: a request whose run stopped before the app answered must not
        # wait forever and take the answer meant for the next run's request. A stale waiter hands the
        # answer on and gives up; nobody waits past 5 minutes.
        wait = "\tresult := <-captchaResults\n"
        assert s.count(wait) == 1, str(f) + ": solveCaptcha's wait changed"
        s = s.replace("\tfmt.Println(\"CAPTCHA_SOLVE|cookies|\" + page + \"|\")\n" + wait,
                      "\tgeneration := captchaGeneration.Add(1)\n"
                      "\tfmt.Println(\"CAPTCHA_SOLVE|cookies|\" + page + \"|\")\n"
                      "\tvar result string\n"
                      "\tselect {\n"
                      "\tcase result = <-captchaResults:\n"
                      "\t\tif captchaGeneration.Load() != generation {\n"
                      "\t\t\tdeliverCaptcha(result)\n"
                      "\t\t\treturn \"\", errors.New(\"captcha request superseded\")\n"
                      "\t\t}\n"
                      "\tcase <-time.After(5 * time.Minute):\n"
                      "\t\treturn \"\", errors.New(\"no captcha answer\")\n"
                      "\t}\n")
        assert "captchaGeneration.Add(1)" in s, str(f) + ": CAPTCHA_SOLVE line changed"
        imports = "\t\"strings\"\n)\n"
        assert s.count(imports) == 1, str(f) + ": imports changed"
        s = s.replace(imports, "\t\"strings\"\n\t\"sync/atomic\"\n\t\"time\"\n)\n\n"
                      "// captchaGeneration numbers the requests: only the newest one keeps an answer.\n"
                      "var captchaGeneration atomic.Int64\n")
        # A _android.go name is itself a GOOS constraint; Linux keeps it for the CI checks.
        (f.parent / "captcha_app.go").write_text(
            s.replace("//go:build android\n", "//go:build !windows && (!darwin || ios)\n", 1), encoding="utf-8", newline="\n")
        f.unlink()


def mrtt_hook(stage: Path, client: Path):
    """Rawline's own MRTT launch (-config, in-process IPv4 stack behind loopback SOCKS5, bound account TURN):
    script/prepare_mrtt.py of the Rawline commit RawlineMobile's scripts/build_mrtt.sh pins, whose checkout
    RLIOS_RAWLINE_QWDTT names. MRTT 2.8+ already includes f0c4f37 and 8c5323f (relay_link.go)."""
    import os
    if not (stage / "relay_link.go").exists():
        patch = Path(__file__).resolve().parent / "mrtt" / "less_memory.patch"
        subprocess.run(["git", "apply", "-p2", str(patch)], cwd=stage, check=True)
        if not (stage / "relay_link.go").exists():
            raise ValueError("git passed over less_memory.patch")
    rawline = Path(os.environ["RLIOS_RAWLINE_QWDTT"])
    subprocess.run([sys.executable, str(rawline / "script" / "prepare_mrtt.py"), str(stage)], check=True)
    # iOS compiles MRTT inside the sing-box module with a newer gVisor where udp.NewForwarder takes func(...) bool.
    direct = stage / "direct.go"
    if direct.exists():
        src = direct.read_text(encoding="utf-8")
        wrapped = "udp.NewForwarder(n.stack, func(r *udp.ForwarderRequest) { _ = n.serveUDP(r) }).HandlePacket"
        if wrapped in src:
            direct.write_text(src.replace(wrapped, "udp.NewForwarder(n.stack, n.serveUDP).HandlePacket", 1), encoding="utf-8", newline="\n")
    mrtt_mdtt_in_process(stage)


def wdttplus_hook(stage: Path, client: Path):
    """RawlineMobile's scripts/prepare_mobile_carrier_socks.py wdttplus (the SOCKS UDP association bound to the
    port reserved before authentication, adaptive netstack windows) with its netstack_tuning.go overlay."""
    import importlib.util
    vendored = Path(__file__).resolve().parents[2] / "third_party" / "rawlinemobile" / "wdttplus"
    spec = importlib.util.spec_from_file_location("prepare_mobile_carrier_socks", vendored / "prepare_mobile_carrier_socks.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.prepare("wdttplus", stage)
    shutil.copyfile(vendored / "netstack_tuning.go", stage / "netstack_tuning.go")
    # Packets of many relays go to the stack in order, as Rawline's script/tune_wdttplus_netstack.py has it.
    import os
    for name in ("reorder.go", "reorder_tun.go"):
        shutil.copyfile(Path(os.environ["RLIOS_RAWLINE_QWDTT"]) / "qwdtt" / name, stage / name)
    socks = stage / "socks_wg.go"
    text = socks.read_text(encoding="utf-8")
    tuned = "\ttuneNetstack(tunnelNetwork)\n"
    assert text.count(tuned) == 1, "WDTT Plus netstack changed"
    socks.write_text(text.replace(tuned, tuned + "\ttunDevice = newReorderTUN(tunDevice)\n"), encoding="utf-8", newline="\n")
    # Rawline desktop's account patch: TURN of a bound VK/MAX account from the loopback helper (qwdtt.ServeAccountTURN),
    # as WdttPlus.privateConfig's turn_account asks for (RawlineMobile's TurnAccountHelper).
    account = Path(__file__).resolve().parents[2] / "third_party" / "rawline-desktop" / "prepare_wdttplus_account.py"
    subprocess.run([sys.executable, str(account), str(stage)], check=True)
    carrierpatch.turn_account(stage, "rawline_account.go")
    # go_client replaces wdtt.local/pathprobe with the checkout's ../pathprobe: it comes along as a subpackage.
    shutil.copytree(upstream.parent / "pathprobe", stage / "pathprobe", ignore=shutil.ignore_patterns("*_test.go"))


MDTT_STOP = """package main

import (
	"bufio"
	"context"
	"os"
	"strings"

	mdttclient "mdtt/internal/client"
)

// Generated by RawlineIOS: in process there are no signals; STOP on stdin (or its end) stops the client.
func rlStopContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		lines := bufio.NewScanner(os.Stdin)
		for lines.Scan() {
			if strings.TrimSpace(lines.Text()) == "STOP" {
				break
			}
		}
		cancel()
	}()
	return ctx, cancel
}

// SetReady receives the loopback address of the client's TCP listener (MRTT's MRTT_MDTT_READY line).
func SetReady(ready func(address string)) { mdttclient.MDTTReady = ready }
"""


def mdtt_hook(stage: Path, client: Path):
    """MRTT's MDTT client (MasterDnsVPN-based) as a library for MRTT's DNS binding (mrtt_hook replaces its exec)."""
    main = stage / "cmd" / "client" / "main.go"
    text = main.read_text(encoding="utf-8")
    old = "\tsigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)\n"
    assert text.count(old) == 1, "MDTT client main changed"
    main.write_text(text.replace(old, "\tsigCtx, stop := rlStopContext()\n"), encoding="utf-8", newline="\n")
    (stage / "cmd" / "client" / "rawline_stop.go").write_text(MDTT_STOP, encoding="utf-8", newline="\n")
    listener = stage / "internal" / "client" / "tcp_listener.go"
    text = listener.read_text(encoding="utf-8")
    for old, new in [('os.Getenv("MRTT_MDTT_READY") == "1"', '(MDTTReady != nil || os.Getenv("MRTT_MDTT_READY") == "1")'),
                     ('\t\t\tfmt.Printf("MRTT_MDTT_READY|%s\\n", listener.Addr())\n',
                      '\t\t\tif MDTTReady != nil {\n\t\t\t\tMDTTReady(listener.Addr().String())\n\t\t\t} else {\n'
                      '\t\t\t\tfmt.Printf("MRTT_MDTT_READY|%s\\n", listener.Addr())\n\t\t\t}\n')]:
        assert text.count(old) == 1, "MDTT listener changed: " + old
        text = text.replace(old, new)
    listener.write_text(text + "\n// MDTTReady, when set, gets the listener address instead of the MRTT_MDTT_READY line (RawlineIOS).\n"
                        "var MDTTReady func(address string)\n", encoding="utf-8", newline="\n")


MRTT_MDTT_OLD_START = "\tcmd := exec.Command(t.binary, \"-json\", configPath, \"-resolvers\", resolversPath)\n"
MRTT_MDTT_OLD_END = "\t\t_ = cmd.Wait()\n\t}()\n"
MRTT_MDTT_NEW = """\t// RawlineIOS: the MDTT client runs in process (an extension starts no programs).
\tstdinR, stdinW := io.Pipe()
\toutput, outW := io.Pipe()
\tready := make(chan string, 1)
\tmdttclient.SetReady(func(address string) {
\t\tselect {
\t\tcase ready <- address:
\t\tdefault:
\t\t}
\t})
\t// Run points the process-wide log at outW; the lines read back go to the writer it had before, never
\t// through log again (that fed every line back into the pipe it came from), and it gets it back at the end.
\tmdttLog := log.New(log.Writer(), "", log.Flags())
\tprevLog := log.Writer()
\tgo func() {
\t\terr := mdttclient.Run([]string{"-json", configPath, "-resolvers", resolversPath}, stdinR, outW)
\t\tlog.SetOutput(prevLog)
\t\tif err != nil {
\t\t\tmdttLog.Printf("[MDTT] %v", err)
\t\t}
\t\t// A STOP written after the end fails at once instead of waiting for a reader.
\t\t_ = stdinR.Close()
\t\t_ = outW.Close()
\t}()
\t// The end of stdin stops the client as STOP does (rlStopContext); closing a pipe never waits for its
\t// reader, so a stop before Run reads, or after it ended, does not block.
\tkill := func() { _ = stdinW.Close() }
\tdone := make(chan struct{})
\tgo func() {
\t\tdefer close(done)
\t\tdefer stopDNS()
\t\tscanner := bufio.NewScanner(output)
\t\tfor scanner.Scan() {
\t\t\tif line := strings.TrimSpace(scanner.Text()); line != "" {
\t\t\t\tmdttLog.Printf("[MDTT] %s", strings.ReplaceAll(line, "MasterDnsVPN Client", "MDTT Client"))
\t\t\t}
\t\t}
\t\t_, _ = io.Copy(io.Discard, output)
\t}()
"""


def mrtt_mdtt_in_process(client_dir: Path):
    path = client_dir / "dns_binding.go"
    text = path.read_text(encoding="utf-8")
    start, end = text.index(MRTT_MDTT_OLD_START), text.index(MRTT_MDTT_OLD_END)
    text = text[:start] + MRTT_MDTT_NEW + text[end + len(MRTT_MDTT_OLD_END):]
    for old, new in [("\t\tt.kill = func() { _ = cmd.Process.Kill() }\n", "\t\tt.kill = kill\n")]:
        assert text.count(old) == 1, "MRTT dns_binding changed: " + old
        text = text.replace(old, new)
    assert text.count("\t\t_ = cmd.Process.Kill()\n") == 2, "MRTT dns_binding changed: kills"
    text = text.replace("\t\t_ = cmd.Process.Kill()\n", "\t\tkill()\n")
    text = text.replace("import (\n", "import (\n\tmdttclient \"RawlineCore/carriers/mdtt/cmd/client\"\n", 1)
    path.write_text(carrierpatch.drop_unused_imports(text), encoding="utf-8", newline="\n")


DNSTUN_SLIPSTREAM = r"""package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Generated by go/patches/patch_upstream_ios.py from RawlineMobile's carriers/dnstun/slipstream.go: on iOS
// slipstream-client is a library in the app (RlSlipstream.framework, go/patches/rust_ios.py) that runs on a
// thread of the extension (slipstream_run_ios.go). As on Android it listens on a Unix socket in a private
// directory: the extension's temporary directory, whose path fits a socket address without a chdir.
type slipstream struct {
	socket string
	done   <-chan struct{}
	stop   func()
}

func startSlipstream(ctx context.Context, c config, configPath string) (*slipstream, error) {
	folder, err := filepath.Abs(filepath.Dir(configPath))
	if err != nil {
		return nil, err
	}
	// An extension's temporary folder is long (/private/var/mobile/Containers/Data/PluginKitPlugin/<UUID>/tmp/,
	// 93 bytes) and a Unix socket path has 103 on Darwin (sun_path 104 with its NUL): a short name fits.
	id := make([]byte, 3)
	_, _ = rand.Read(id)
	socket := filepath.Join(os.TempDir(), "rl"+hex.EncodeToString(id)+".s")
	if len(socket) > 103 {
		return nil, errors.New("the Slipstream socket path is too long")
	}
	args := []string{"slipstream-client", "--tcp-listen-host", socket, "--tcp-listen-port", "1", "--domain", c.Domain}
	for _, r := range c.resolverList() {
		r = strings.TrimPrefix(strings.TrimSpace(r), "udp://")
		if strings.Contains(r, "://") {
			return nil, fmt.Errorf("Slipstream resolvers are UDP addresses, not %q", r)
		}
		flag := "--resolver"
		if c.Authoritative {
			flag = "--authoritative"
		}
		args = append(args, flag, withPort(r, "53"))
	}
	if cert := strings.TrimSpace(c.Cert); cert != "" {
		path := filepath.Join(folder, "slipstream.pem")
		if err := os.WriteFile(path, []byte(pemCert(cert)), 0o600); err != nil {
			return nil, err
		}
		args = append(args, "--cert", path)
	}
	switch c.Congestion {
	case "bbr", "dcubic":
		args = append(args, "--congestion-control", c.Congestion)
	}
	if c.KeepAliveMillis > 0 && c.KeepAliveMillis <= 65535 {
		args = append(args, "--keep-alive-interval", strconv.Itoa(c.KeepAliveMillis))
	}
	done, stop, err := runSlipstream(args)
	if err != nil {
		return nil, fmt.Errorf("cannot start the Slipstream client: %w", err)
	}
	s := &slipstream{socket: socket, done: done, stop: stop}
	go func() {
		select {
		case <-ctx.Done():
			stop()
		case <-done:
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(socket); err == nil {
			return s, nil
		}
		select {
		case <-s.done:
			return nil, errors.New("the Slipstream client stopped before listening")
		case <-time.After(50 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			s.Close()
			return nil, errors.New("the Slipstream client did not start")
		}
	}
}

func (s *slipstream) Open(ctx context.Context) (net.Conn, error) {
	select {
	case <-s.done:
		return nil, errors.New("the Slipstream client stopped")
	default:
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", s.socket)
}

func (s *slipstream) Close() error {
	s.stop()
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
	}
	return os.Remove(s.socket)
}

// pemCert restores a certificate shared as base64url DER (dnst:// cert).
func pemCert(cert string) string {
	if strings.Contains(cert, "-----BEGIN") {
		return cert
	}
	body := strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimSpace(cert))
	for len(body)%4 != 0 {
		body += "="
	}
	var b strings.Builder
	b.WriteString("-----BEGIN CERTIFICATE-----\n")
	for len(body) > 64 {
		b.WriteString(body[:64] + "\n")
		body = body[64:]
	}
	b.WriteString(body + "\n-----END CERTIFICATE-----\n")
	return b.String()
}
"""

DNSTUN_RUN_IOS = r"""//go:build ios && cgo

package main

/*
#include <dlfcn.h>
#include <stdlib.h>
typedef int (*rlios_ss_main_fn)(int, const char **);
typedef void (*rlios_ss_stop_fn)(void);
static int rlios_ss_main(void *f, int argc, const char **argv) { return ((rlios_ss_main_fn)f)(argc, argv); }
static void rlios_ss_stop(void *f) { ((rlios_ss_stop_fn)f)(); }
*/
import "C"

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"
)

// Generated by go/patches/patch_upstream_ios.py. One Slipstream client runs at a time: the library has one
// stop signal.
var slipstreamRunning sync.Mutex

func slipstreamLibrary() (unsafe.Pointer, unsafe.Pointer, error) {
	const name = "RlSlipstream"
	// dlerror is per thread: keep dlopen and dlerror on one.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var paths []string
	if exe, err := os.Executable(); err == nil {
		paths = append(paths, filepath.Join(filepath.Dir(exe), "..", "..", "Frameworks", name+".framework", name),
			filepath.Join(filepath.Dir(exe), "Frameworks", name+".framework", name))
	}
	paths = append(paths, "@rpath/"+name+".framework/"+name)
	last := "not found"
	for _, path := range paths {
		cpath := C.CString(path)
		handle := C.dlopen(cpath, C.RTLD_NOW|C.RTLD_LOCAL)
		C.free(unsafe.Pointer(cpath))
		if handle == nil {
			last = C.GoString(C.dlerror())
			continue
		}
		symbol := func(name string) unsafe.Pointer {
			cname := C.CString(name)
			defer C.free(unsafe.Pointer(cname))
			return C.dlsym(handle, cname)
		}
		run, stop := symbol("rlios_slipstream_main"), symbol("rlios_slipstream_stop")
		if run == nil || stop == nil {
			return nil, nil, errors.New("the Slipstream library has no entry point")
		}
		return run, stop, nil
	}
	return nil, nil, errors.New("cannot open the Slipstream library: " + last)
}

func runSlipstream(args []string) (<-chan struct{}, func(), error) {
	run, stop, err := slipstreamLibrary()
	if err != nil {
		return nil, nil, err
	}
	if !slipstreamRunning.TryLock() {
		return nil, nil, errors.New("another Slipstream connection is still stopping")
	}
	argv := C.malloc(C.size_t(len(args)) * C.size_t(unsafe.Sizeof(uintptr(0))))
	list := unsafe.Slice((**C.char)(argv), len(args))
	for i, a := range args {
		list[i] = C.CString(a)
	}
	done := make(chan struct{})
	go func() {
		defer slipstreamRunning.Unlock()
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		C.rlios_ss_main(run, C.int(len(args)), (**C.char)(argv))
		for _, p := range list {
			C.free(unsafe.Pointer(p))
		}
		C.free(argv)
	}()
	var once sync.Once
	return done, func() {
		once.Do(func() {
			select {
			case <-done:
			default:
				C.rlios_ss_stop(stop)
			}
		})
	}, nil
}
"""

DNSTUN_RUN_OTHER = r"""//go:build !ios || !cgo

package main

import "errors"

// Generated by go/patches/patch_upstream_ios.py: the Slipstream library exists only in the iOS app.
func runSlipstream([]string) (<-chan struct{}, func(), error) {
	return nil, nil, errors.New("Slipstream runs only in the iOS app")
}
"""


def dnstun_hook(stage: Path, client: Path):
    """RawlineMobile's DNS tunnel helper over VayDNS (scripts/build_carrier_clients.sh): its client wants
    go-shadowsocks2, and Slipstream runs in process instead of as libslipstream.so."""
    subprocess.run(["go", "mod", "edit", "-require=github.com/shadowsocks/go-shadowsocks2@v0.1.5"], cwd=stage, check=True)
    prog = stage / "cmd" / "rawline-dnstun"
    original = (prog / "slipstream.go").read_text(encoding="utf-8")
    for marker in ('cmd := exec.CommandContext(ctx, filepath.Join(filepath.Dir(exe), "libslipstream.so"), args...)',
                   'args := []string{"--tcp-listen-host", socket, "--tcp-listen-port", "1", "--domain", c.Domain}',
                   "func pemCert(cert string) string {", "func (s *slipstream) Open(ctx context.Context) (net.Conn, error) {"):
        assert original.count(marker) == 1, "dnstun slipstream.go changed: update DNSTUN_SLIPSTREAM (" + marker + ")"
    (prog / "slipstream.go").write_text(DNSTUN_SLIPSTREAM, encoding="utf-8", newline="\n")
    (prog / "slipstream_run_ios.go").write_text(DNSTUN_RUN_IOS, encoding="utf-8", newline="\n")
    (prog / "slipstream_run_other.go").write_text(DNSTUN_RUN_OTHER, encoding="utf-8", newline="\n")


# name: (module renames, client dir, hook, go.mod files relative to the checkout)
TRANSPORTS = {
    "olcrtc": ({"github.com/openlibrecommunity/olcrtc": "RawlineCore/carriers/olcrtc"},
               "cmd/rawline-olcrtc", olcrtc_hook, ["go.mod"]),
    # OpenFlux's mobile module replaces the parent module with the checkout itself (replace => ..).
    "openflux": ({"github.com/p1neappleXpress/OpenFlux": "RawlineCore/carriers/openflux",
                  "openflux-mobile": "RawlineCore/carriers/openflux/mobile"},
                 "mobile/cmd/rawline-openflux", app_captcha, ["go.mod", "mobile/go.mod"]),
    "openfluxkey": ({"github.com/p1neappleXpress/OpenFlux": "RawlineCore/carriers/openfluxkey"},
                    "cmd/rawline-openfluxkey", openfluxkey_overlay, ["go.mod"]),
    # MRTT's go_client is the program itself (module mrtt-client, checkout go_client/).
    "mrtt": ({"mrtt-client": "RawlineCore/carriers/mrtt"}, "", mrtt_hook, ["go.mod"]),
    # WDTT Plus's go_client is the program itself (module wg-turn-client, checkout go_client/).
    "wdttplus": ({"wg-turn-client": "RawlineCore/carriers/wdttplus",
                  "wdtt.local/pathprobe": "RawlineCore/carriers/wdttplus/pathprobe"}, "", wdttplus_hook, ["go.mod"]),
    # MRTT's MDTT client (same MRTT checkout, mdtt/): a library MRTT's DNS binding calls.
    "mdtt": ({"mdtt": "RawlineCore/carriers/mdtt"}, "cmd/client", mdtt_hook, ["go.mod"]),
    "cottendns": ({"cottendns-go": "RawlineCore/carriers/cottendns"}, "cmd/rawline-cottendns", None, ["go.mod"]),
    "soar": ({"github.com/getlantern/soar": "RawlineCore/carriers/soar"}, "cmd/rawline-soar", None, ["go.mod"]),
    # RawlineMobile's DNS tunnel helper inside VayDNS; on iOS it carries SlipStream (DNSTT and VayDNS are the
    # core's own outbounds).
    "dnstun": ({"github.com/net2share/vaydns": "RawlineCore/carriers/dnstun"}, "cmd/rawline-dnstun", dnstun_hook,
               ["go.mod"]),
}

name, upstream, carriers, core = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4])
renames, client_dir, hook, mods = TRANSPORTS[name]
client = carriers / name
with tempfile.TemporaryDirectory() as tmp:
    stage = Path(tmp) / "src"
    shutil.copytree(upstream, stage, ignore=shutil.ignore_patterns(".git"))
    (stage / client_dir).mkdir(parents=True, exist_ok=True)
    for f in client.glob("*.go"):
        shutil.copyfile(f, stage / client_dir / f.name)
    if hook:
        hook(stage, client)
    carrierpatch.copy_tree(stage, core / "carriers" / name, name, renames, prog_dir=client_dir)
    # The go.mod files as the hooks left them (a hook may add requirements), for merge_gomod.py.
    kept = core / "carriers" / ".gomod" / name
    shutil.rmtree(kept, ignore_errors=True)
    for i, m in enumerate(mods):
        (kept / str(i)).mkdir(parents=True)
        shutil.copyfile(stage / m, kept / str(i) / "go.mod")
if name in ("mrtt", "wdttplus"):
    carrierpatch.captured_captcha(core / "carriers" / name, name)
if name == "openflux" and (upstream / "third_party" / "sctp").is_dir():
    # OpenFlux's copy of pion/sctp (settable packet size, third_party/sctp/OPENFLUX_PATCH.md) replaces
    # pion/sctp for the whole iOS build: one build has one pion/sctp, and pion/webrtc must use the copy.
    shutil.rmtree(core / "carriers" / name / "third_party", ignore_errors=True)
    sctp = core / "carriers" / "openflux-sctp"
    shutil.rmtree(sctp, ignore_errors=True)
    shutil.copytree(upstream / "third_party" / "sctp", sctp, ignore=shutil.ignore_patterns("*_test.go", "testdata"))
    subprocess.run(["go", "mod", "edit", "-replace=github.com/pion/sctp=./carriers/openflux-sctp"], cwd=core, check=True)
if name == "wdttplus":
    # WDTT Plus's MASQUE path uses connect-ip-go, written for quic-go 0.59/0.60; CottenDNS needs quic-go 0.63,
    # whose http3 replaced ParseCapsule with CapsuleParser. One build has one quic-go: a patched copy of
    # connect-ip-go (same revision) follows the newer API.
    import json
    want = next(line.split()[1] for line in (upstream / "go.mod").read_text(encoding="utf-8").splitlines()
                if line.strip().startswith("github.com/Diniboy1123/connect-ip-go "))
    info = json.loads(subprocess.run(["go", "mod", "download", "-json", "github.com/Diniboy1123/connect-ip-go@" + want],
                                     cwd=core, check=True, capture_output=True, text=True).stdout)
    copy = core / "carriers" / "wdttplus-connectip"
    import os
    import stat
    shutil.rmtree(copy, onerror=lambda f, p, _: (os.chmod(p, stat.S_IWRITE), f(p)) if os.path.exists(p) else None)
    shutil.copytree(info["Dir"], copy, ignore=shutil.ignore_patterns("*_test.go", "testdata", ".github"))
    for f in copy.rglob("*"):
        f.chmod(0o644 if f.is_file() else 0o755)
    conn = copy / "conn.go"
    text = conn.read_text(encoding="utf-8")
    old_reader, old_parse = "\tr := quicvarint.NewReader(c.str)\n", "\t\tt, cr, err := http3.ParseCapsule(r)\n"
    assert text.count(old_reader) == 1 and text.count(old_parse) == 1, "connect-ip-go readFromStream changed"
    text = text.replace(old_reader, "\tparser := http3.NewCapsuleParser(c.str)\n\tvar previous *http3.CapsuleReader\n")
    text = text.replace(old_parse, "\t\tif previous != nil {\n\t\t\tif err := previous.Discard(); err != nil {\n\t\t\t\treturn err\n"
                        "\t\t\t}\n\t\t}\n\t\tt, cr, err := parser.Next()\n\t\tprevious = &cr\n")
    if text.count("quicvarint.") == 0:
        text = text.replace('\t"github.com/quic-go/quic-go/quicvarint"\n', "")
    conn.write_text(text, encoding="utf-8", newline="\n")
    subprocess.run(["go", "mod", "edit", "-replace=github.com/Diniboy1123/connect-ip-go=./carriers/wdttplus-connectip"],
                   cwd=core, check=True)
carrierpatch.record_package(core, f"RawlineCore/carriers/{name}" + (f"/{client_dir}" if client_dir else ""))
for i, m in enumerate(mods):
    print((core / "carriers" / ".gomod" / name / str(i) / "go.mod").as_posix())
