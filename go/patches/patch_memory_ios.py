"""Buffers sized for the extension: iOS ends a VPN process that passes 50 MB, and the transports the core links
take a computer's or a server's sizes. What a transport holds for one connection is what it lets the server send
ahead of the app that reads it, and a phone keeps dozens of connections nobody reads (paused videos, apps in the
background): XHTTP's HTTP/2 with 4 MB for each of 40 of them, and 512 KB more for its upload, held 200 MB, QUIC up to 20 MB a connection, OpenFlux
4-64 MB, the netstacks of the TURN transports 1-8 MB, SSH 2 MB (go/memcheck measures it).

Two limits go together. The window of one stream is what a paused download can hold; the window of the connection
is shared, so it must be many times a stream's, or a few paused downloads stop every other one (Hysteria2, TUIC and
HTTP/3 at 6-8 MB of 15-20 MB stopped after three).

usage: patch_memory_ios.py <RawlineCore dir>   (last step of prepare_core_ios.sh: it needs the final versions)
"""
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

KB, MB = 1 << 10, 1 << 20

STREAM = 128 * KB       # a download's window, and all that one nobody reads can hold
STREAM_START = 64 * KB  # what it starts with: more than a server sends in its first round trip
START_TOTAL = MB // 2   # the other half comes with the first read, for as many streams as this is enough
STREAM_FAST = 768 * KB  # what it grows to while its reader keeps up: 60 Mbit/s at 100 ms
FAST_TOTAL = 2 * MB       # how much of that growth there is at once, for each library
GROWTH_AFTER = 1 * MB   # read before the first growth
CONNECTION = 12 * MB    # every download of one connection: 90 paused ones do not stop it
UDP_PACKET = 16 * KB    # a datagram, more than iOS lets an app send
LOCAL, LOCAL_FAST = 16 * KB, 128 * KB         # between the core and an app of the same device
SCRATCH = 16 * KB       # HTTP/2: the buffer of a running upload, 512 KB by default
UPLOAD_POST = 256 * KB  # XHTTP packet-up: one POST, and what waits for the next one
UPLOAD_SENT = 5 * UPLOAD_POST  # XHTTP packet-up: the POSTs the server has not answered yet, of all connections together
UPLOAD_OWN = UPLOAD_POST       # and beside them those of each connection, so that one that hangs does not stop the rest
S3_FILE = 512 * KB      # S3 Bypass: one file up
S3_AHEAD = 2 * MB       # and the files on their way, up and down each
S3_STREAM = 256 * KB    # yamux gives every stream this much before anything is said about windows

# A netstack inside the process (gVisor): it offers the server half of what is free.
# A paused download holds the default; the rest comes as it is read (gVisor's own rule).
STACK_DEFAULT, STACK_RECEIVE, STACK_SEND = 128 * KB, 1 * MB, 512 * KB
REORDER_FLOW, REORDER_ALL = 512, 1024  # packets of up to 1400 bytes, for one connection and for the tunnel


def replace(path: Path, before: str, after: str, count: int = 1):
    text = path.read_text(encoding="utf-8")
    if text.count(before) != count:
        raise ValueError(f"Pinned source changed; review {path}: {before!r} x{text.count(before)}")
    path.write_text(text.replace(before, after), encoding="utf-8", newline="\n")


def run(core: Path, *args: str) -> str:
    return subprocess.run(["go", *args], cwd=core, check=True, capture_output=True, text=True).stdout.strip()


def own_copy(core: Path, module: str) -> Path:
    """The module as a directory of ours, as reality_overlay.py keeps the ones it patches."""
    source = Path(run(core, "list", "-m", "-f", "{{.Dir}}", module))
    root = core / ".rawline"
    if root.resolve() in source.resolve().parents:
        return source
    name = module.replace("/", "-")
    target = root / name
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(source, target, ignore=shutil.ignore_patterns("testdata", "*_test.go", "docs", "example"))
    for path in [target, *target.rglob("*")]:
        path.chmod(path.stat().st_mode | stat.S_IWUSR)
    run(core, "mod", "edit", f"-replace={module}=./.rawline/{name}")
    return target


GROWTH = """//go:build go1.21

package %(package)s

import (
	"runtime"
	"sync/atomic"
	"time"
)

// RawlineIOS (patch_memory_ios.py). A stream starts with a small window, which is all that a download nobody reads
// can hold. One whose reader keeps up gets a larger one, out of a budget the whole process shares.
const (
	growthBase   = %(base)d
	growthMost   = %(most)d // over the base
	growthBudget = %(budget)d
	growthPace   = time.Second // a window read faster than this is worth a larger one
	growthAfter  = %(after)d // what the sockets on the way take from a paused download, too: no proof of a reader
)

var growthUsed, growthEarly atomic.Int64

// growthToken is a part of the budget: it returns when the stream that holds it is gone.
type growthToken struct {
	size int
	next *growthToken
}

func takeGrowth(size int, held *growthToken) (*growthToken, bool) {
	if growthUsed.Add(int64(size)) > growthBudget {
		growthUsed.Add(-int64(size))
		return held, false
	}
	token := &growthToken{size: size, next: held}
	runtime.AddCleanup(token, func(size int) { growthUsed.Add(-int64(size)) }, size)
	return token, true
}
"""

GROWTH_EARLY = """
// takeEarly doubles the first window without any proof of a reader, for the first streams there are: many paused
// downloads at once keep the small one.
func takeEarly(held *growthToken) (*growthToken, bool) {
	if growthEarly.Add(growthBase) > %(early)d {
		growthEarly.Add(-growthBase)
		return held, false
	}
	token := &growthToken{size: growthBase, next: held}
	runtime.AddCleanup(token, func(size int) { growthEarly.Add(-int64(size)) }, growthBase)
	return token, true
}
"""

# For the HTTP/2 clients, whose windows never grow by themselves (quic-go has its own rule).
GROWTH_PACE = """
type streamGrowth struct {
	extra, consumed int
	total           int
	since           time.Time
	held            *growthToken
}

// read notes n bytes the reader took (drained: it left none) and returns how much to add to the window.
func (g *streamGrowth) read(n int, drained bool) int {
	if g.extra >= growthMost {
		return 0
	}
	if g.since.IsZero() {
		g.since = time.Now()
	}
	g.consumed += n
	g.total += n
	window := growthBase + g.extra
	if g.consumed < window {
		return 0
	}
	fast := drained && time.Since(g.since) < growthPace
	g.consumed, g.since = 0, time.Now()
	if g.extra == 0 {
		if held, ok := takeEarly(g.held); ok {
			g.held, g.extra = held, growthBase
			return growthBase
		}
	}
	if !fast || g.total < growthAfter {
		return 0
	}
	more := min(window, growthMost-g.extra)
	held, ok := takeGrowth(more, g.held)
	if !ok {
		return 0
	}
	g.held = held
	g.extra += more
	return more
}
"""


def growth(package: Path, name: str, paced: bool = True, early: bool = True, budget: int = FAST_TOTAL):
    text = GROWTH % {"package": name, "base": STREAM_START, "most": STREAM_FAST - STREAM_START, "budget": budget, "after": GROWTH_AFTER}
    if early:
        text += GROWTH_EARLY % {"early": START_TOTAL}
    else:
        text = re.sub(r"\tgrowthBase .*\n", "", text).replace("growthUsed, growthEarly", "growthUsed")
    if paced:
        text += GROWTH_PACE
    else:
        text = re.sub(r"\tgrowth(Most|Pace) .*\n", "", text).replace("\t\"time\"\n", "")
    # A directory copied from the module cache is read-only on macOS and Linux.
    package.chmod(package.stat().st_mode | stat.S_IWUSR)
    (package / "growth.go").write_text(text, encoding="utf-8", newline="\n")


def http2(core: Path):
    """Every HTTP/2 client: XHTTP, sing-box's HTTP and gRPC transports, MASQUE, TrustTunnel, DNS over HTTPS.

    On Go 1.27 x/net only wraps net/http's client, whose upload buffer (512 KB for each XHTTP stream) and windows
    are the standard library's constants. x/net keeps its own client behind the http2legacy tag: ours is that one."""
    package = own_copy(core, "golang.org/x/net") / "http2"
    flipped = 0
    for path in package.glob("*.go"):
        text = path.read_text(encoding="utf-8")
        if "&& !http2legacy" in text.split("package ", 1)[0]:
            path.write_text(text.replace("&& !http2legacy", "&& http2wrapped", 1), encoding="utf-8", newline="\n")
            flipped += 1
    if flipped != 11:
        raise ValueError(f"Pinned source changed; review {package}: {flipped} files choose the HTTP/2 implementation")
    transport = package / "transport.go"
    replace(transport, "transportDefaultConnFlow = 1 << 30", f"transportDefaultConnFlow = {CONNECTION}")
    replace(transport, "transportDefaultStreamFlow = 4 << 20", f"transportDefaultStreamFlow = {STREAM_START}")
    replace(transport, "\tconst max = 512 << 10\n", f"\tconst max = {SCRATCH}\n")
    replace(transport, "type clientStream struct {\n\tcc *ClientConn\n",
            "type clientStream struct {\n\tcc *ClientConn\n\n\tgrowth streamGrowth // RawlineIOS (growth.go), guarded by cc.mu\n")
    replace(transport, "\t\tstreamAdd = cs.inflow.add(n)\n", "\t\tstreamAdd = cs.inflow.add(n + cs.growth.read(n, cs.bufPipe.Len() == 0))\n")
    growth(package, "http2")
    client = core / ".rawline/sing-box/common/httpclient/http2_config.go"
    replace(client, "int(options.StreamReceiveWindow.Value())", f"window(options.StreamReceiveWindow.Value(), {STREAM_FAST})")
    replace(client, "int(options.ConnectionReceiveWindow.Value())", f"window(options.ConnectionReceiveWindow.Value(), {CONNECTION})")
    client.write_text(client.read_text(encoding="utf-8") + """
// window is the configured one, at most what a VPN extension can hold (0: that much).
func window(configured uint64, most int) int {
	if configured == 0 || configured > uint64(most) {
		return most
	}
	return int(configured)
}
""", encoding="utf-8", newline="\n")

    # Xray's own one since 26.12.22 (XHTTP, gRPC, DNS over HTTPS, the HTTP proxy): x/net's client with Chrome's settings, that is
    # 6 MB for a stream and a connection window given back before anyone reads. Here the connection's is a limit again.
    own = core / ".rawline/xray-core/common/http2"
    replace(own / "transport.go", "transportDefaultConnFlow = 1 << 30", f"transportDefaultConnFlow = {CONNECTION}")
    replace(own / "transport.go", "transportDefaultStreamFlow = 4 << 20", f"transportDefaultStreamFlow = {STREAM_START}")
    replace(own / "transport.go", "maxKnownLengthBuffer = 128 << 10", f"maxKnownLengthBuffer = {SCRATCH}")
    replace(own / "transport.go", "type clientStream struct {\n\tcc *ClientConn\n",
            "type clientStream struct {\n\tcc *ClientConn\n\n\tgrowth streamGrowth // RawlineIOS (growth.go), guarded by cc.mu\n")
    replace(own / "transport.go", "\t\tstreamAdd = cs.inflow.add(n)\n", "\t\tstreamAdd = cs.inflow.add(n + cs.growth.read(n, cs.bufPipe.Len() == 0))\n")
    chromium = own / "chromium.go"
    replace(chromium, "= 6 << 20", f"= {STREAM_START}")
    replace(chromium, "= 15 << 20", f"= {CONNECTION}")
    # A server's own h2 settings can make them smaller only.
    replace(chromium, "&conf.MaxUploadBufferPerStream, 1, conf.MaxUploadBufferPerStream,", "&conf.MaxUploadBufferPerStream, 1, chromiumStreamWindow,")
    replace(chromium, "if conf.MaxUploadBufferPerConnection < initialWindowSize {",
            "if conf.MaxUploadBufferPerConnection < initialWindowSize || conf.MaxUploadBufferPerConnection > chromiumConnWindow {")
    replace(chromium, "\t\tconf.refundOnArrival = true\n", "")
    # Firefox's and Safari's windows (12 and 2 MB for a stream), and the one a gRPC server's settings name.
    replace(own / "config.go", "\tsetConfigDefaults(&conf, false)\n\treturn conf\n",
            f"\tconf.MaxUploadBufferPerStream = min(conf.MaxUploadBufferPerStream, {STREAM_START})\n"
            f"\tconf.MaxUploadBufferPerConnection = min(conf.MaxUploadBufferPerConnection, {CONNECTION})\n"
            "\tsetConfigDefaults(&conf, false)\n\treturn conf\n")
    growth(own, "http2")

    # sing-box's own one: VLESS, VMess and Trojan over gRPC and HTTP, the HTTP proxy.
    own = core / ".rawline/sing-box/transport/http2client"
    replace(own / "client_conn.go", "defaultStreamWindow     = 4 << 20", f"defaultStreamWindow     = {STREAM_START}")
    replace(own / "client_conn.go", "defaultConnectionWindow = 16 << 20", f"defaultConnectionWindow = {CONNECTION}")
    replace(own / "client.go", "min(config.StreamReceiveWindow, math.MaxInt32)", "min(config.StreamReceiveWindow, defaultStreamWindow)")
    replace(own / "client.go", "min(config.ConnectionReceiveWindow, math.MaxInt32)", "min(config.ConnectionReceiveWindow, defaultConnectionWindow)")
    replace(own / "client.go", '\t"math"\n', "")
    replace(own / "conn.go", "\treceiveWindow receiveWindow\n", "\treceiveWindow receiveWindow\n\tgrowth        streamGrowth // RawlineIOS (growth.go)\n")
    replace(own / "read.go", "cc.updateWindow(s.id, s.receiveWindow.refund(size))",
            "cc.updateWindow(s.id, s.receiveWindow.refund(size+s.growth.read(size, len(s.queue) == 0)))")
    growth(own, "http2client")


def copying(core: Path):
    """sing's copy loop moves on to eight 64 KB buffers for each direction after the first 500 KB: 16 KB ones do."""
    replace(core / ".rawline/sing/common/bufio/copy.go", "DefaultIncreaseBufferAfter = 512 * 1000", "DefaultIncreaseBufferAfter = 0")


def quic(core: Path):
    """Hysteria, Hysteria2, TUIC, Juicity, HTTP/3 (XHTTP, MASQUE, DNS): every client asks quic-go for its windows."""
    for module in ("github.com/sagernet/quic-go", "github.com/apernet/quic-go", "github.com/quic-go/quic-go"):
        package = own_copy(core, module)
        # The connection's window is whole from the start: quic-go grows it only while the application reads, so
        # three paused downloads that fill the first 768 KB would stop the connection for good.
        replace(package / "config.go",
                "\treturn &Config{\n\t\tGetConfigForClient:",
                "\t// RawlineIOS: the 50 MB of a VPN extension (patch_memory_ios.py).\n"
                f"\tmaxStreamReceiveWindow = min(maxStreamReceiveWindow, {STREAM_FAST})\n"
                f"\tinitialStreamReceiveWindow = min(initialStreamReceiveWindow, {STREAM_START})\n"
                f"\tmaxConnectionReceiveWindow = {CONNECTION}\n"
                "\tinitialConnectionReceiveWindow = maxConnectionReceiveWindow\n"
                "\treturn &Config{\n\t\tGetConfigForClient:")
        if module == "github.com/sagernet/quic-go":
            # Hysteria2's imitation of Chrome announces Chrome's 6 MB for a stream after the limits above, and three
            # paused downloads then stopped the whole tunnel. The connection's 15 MB stays what Chrome announces.
            replace(package / "chrome_parrot.go", "chromeInitialMaxStreamData  = 6291456", f"chromeInitialMaxStreamData  = {STREAM_START}")
        base = package / "flow_controller_base.go"
        text = base.read_text(encoding="utf-8")
        text, grown = re.subn(r"(\t\tnewSize := min\(2\*c\.receiveWindowSize, c\.maxReceiveWindowSize\)\n\t\tif newSize > c\.receiveWindowSize) &&",
                              r"\1 && c.takeGrowth(newSize-c.receiveWindowSize) &&", text)
        text, field = re.subn(r"(type (?:receive|base)FlowController struct \{\n)", r"\1\tgrown *growthToken // RawlineIOS (growth.go)\n\n", text)
        if (grown, field) != (1, 1):
            raise ValueError(f"Pinned source changed; review {base}: {grown} {field}")
        text += """
func (c *%s) takeGrowth(size protocol.ByteCount) (ok bool) {
	if c.bytesRead < growthAfter {
		if size == growthBase {
			c.grown, ok = takeEarly(c.grown)
		}
		return ok
	}
	c.grown, ok = takeGrowth(int(size), c.grown)
	return ok
}
""" % re.search(r"type ((?:receive|base)FlowController) struct", text)[1]
        base.write_text(text, encoding="utf-8", newline="\n")
        growth(package, "quic", paced=False)


def xray(core: Path):
    transport = core / ".rawline/xray-core/transport/internet"
    # packet-up holds a whole POST for each upload and as much again for the next one. The server's
    # scMaxEachPostBytes is an upper limit: smaller posts are always taken.
    config = transport / "splithttp/config.go"
    replace(config,
            "\t\treturn &RangeConfig{\n\t\t\tFrom: 1000000,\n\t\t\tTo:   1000000,\n\t\t}\n\t}\n\n\treturn c.ScMaxEachPostBytes\n",
            f"\t\treturn &RangeConfig{{\n\t\t\tFrom: {UPLOAD_POST},\n\t\t\tTo:   {UPLOAD_POST},\n\t\t}}\n\t}}\n\n"
            "\treturn &RangeConfig{\n"
            f"\t\tFrom: min(c.ScMaxEachPostBytes.From, {UPLOAD_POST}),\n"
            f"\t\tTo:   min(c.ScMaxEachPostBytes.To, {UPLOAD_POST}),\n\t}}\n")
    # A POST is held until its answer, and the next one did not wait for that: a server whose own destination reads
    # nothing took the whole upload into the memory of both. A server's small posts get as many more.
    dialer = transport / "splithttp/dialer.go"
    replace(dialer, "\txmuxClient.hold()\n\tgo func() {\n\t\tvar seq int64\n",
            f"\txmuxClient.hold()\n\tunanswered := make(chan struct{{}}, max(1, {UPLOAD_OWN}/maxUploadSize)) // RawlineIOS\n"
            "\tgo func() {\n\t\tvar seq int64\n")
    replace(dialer, "\t\t\t\tdynamicXmuxClient.hold()\n\t\t\t\tgo func(hClient DialerClient, held *XmuxClient) {\n",
            "\t\t\t\tdynamicXmuxClient.hold()\n\t\t\t\tplace := unanswered\n"
            "\t\t\t\tselect {\n\t\t\t\tcase place <- struct{}{}:\n\t\t\t\tdefault:\n"
            "\t\t\t\t\tselect {\n\t\t\t\t\tcase place <- struct{}{}:\n"
            "\t\t\t\t\tcase unansweredShared <- struct{}{}:\n\t\t\t\t\t\tplace = unansweredShared\n\t\t\t\t\t}\n\t\t\t\t}\n"
            "\t\t\t\tgo func(hClient DialerClient, held *XmuxClient) {\n\t\t\t\t\tdefer func() { <-place }()\n")
    with open(dialer, "a", encoding="utf-8", newline="\n") as file:
        file.write("\n// RawlineIOS: the POSTs without an answer beyond each connection's own few.\n"
                   f"var unansweredShared = make(chan struct{{}}, {UPLOAD_SENT // UPLOAD_POST})\n")
    # A UDP flow lasts as long as its SOCKS connection, which says nothing more: each side waited for that with 8 KB.
    quiet = "io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{%s}, make([]byte, 64))"
    replace(core / ".rawline/xray-core/proxy/socks/server.go", "io.Copy(buf.DiscardBytes, conn)", quiet % "conn")
    replace(core / ".rawline/sing/protocol/socks/loopback_udp.go", "io.Copy(io.Discard, tcpConn)", quiet % "tcpConn")
    # Reading from a socket Xray took up to eight buffers of 8 KB first and waited with them: 64 KB for each connection
    # that has nothing to say. They go back while it waits.
    readv = core / ".rawline/xray-core/common/buf/readv_reader.go"
    replace(readv, "\t\tnBytes, readErr = r.mr.Read(fd)\n\t\treturn nBytes >= 0\n",
            "\t\tif bs == nil {\n\t\t\tbs = r.alloc.Alloc()\n\t\t\tr.mr.Init(bs)\n\t\t}\n"
            "\t\tif nBytes, readErr = r.mr.Read(fd); nBytes < 0 {\n"
            "\t\t\tr.mr.Clear()\n\t\t\tReleaseMulti(MultiBuffer(bs))\n\t\t\tbs = nil\n\t\t\treturn false\n\t\t}\n\t\treturn true\n")
    # Windows, for the measurements: its reader asks for one wait before each read, and forgot it with the buffers.
    windows = readv.with_name("readv_windows.go")
    replace(windows, "\tr.ready = false\n}", "}")
    replace(windows, "\treturn int32(nBytes), nil\n", "\tr.ready = false\n\treturn int32(nBytes), nil\n")
    # mKCP: at most 512 KB of packets either way for each connection.
    kcp = transport / "kcp/config.go"
    packets = 4 * STREAM // 1350
    # The window for packets on the way in starts at STREAM and grows like an HTTP/2 stream's.
    receiving = transport / "kcp/receiving.go"
    replace(receiving, "\twindowSize uint32\n}", "\twindowSize uint32\n\twindowMost uint32\n\tadvertised uint32 // the last window told\n\ttold       uint32 // when\n\tgrowth     streamGrowth // RawlineIOS (growth.go)\n}")
    replace(receiving, "\t\twindowSize: kcp.Config.GetReceivingInFlightSize(),\n",
            "\t\twindowSize: min(kcp.Config.GetReceivingInFlightSize(), growthBase/1350),\n"
            "\t\twindowMost: kcp.Config.GetReceivingInFlightSize(),\n")
    replace(receiving, "\t\t\tmb = append(mb, seg.Detach())\n\t\t}\n\t\tseg.Release()\n\t}\n",
            "\t\t\tmb = append(mb, seg.Detach())\n\t\t}\n\t\tseg.Release()\n\t}\n"
            "\tif more := w.growth.read(int(mb.Len()), true); more > 0 {\n"
            "\t\tw.windowSize = min(w.windowSize+uint32(more/1350), max(w.windowMost, w.windowSize))\n\t}\n"
            "\tif w.nextNumber+w.windowSize-w.advertised >= w.windowSize/2 {\n\t\tw.acklist.dirty = true\n\t}\n")
    # The window goes out with acknowledgements only: once it has been full and all is acknowledged, the server never
    # hears that there is room again and the download stands still. So it is told, and again each time the
    # connection checks itself (every 5 s), should that packet be lost.
    replace(receiving, "\tackSeg.ReceivingWindow = w.nextNumber + w.windowSize\n",
            "\tackSeg.ReceivingWindow = w.nextNumber + w.windowSize\n"
            "\tw.advertised, w.told = ackSeg.ReceivingWindow, w.conn.Elapsed()\n")
    replace(receiving, "\tw.acklist.Flush(current, w.conn.roundTrip.Timeout())\n",
            "\tif current-w.told >= 2000 && w.advertised != 0 {\n\t\tw.acklist.dirty = true\n\t}\n"
            "\tw.acklist.Flush(current, w.conn.roundTrip.Timeout())\n")
    replace(receiving, "\treturn len(w.acklist.numbers) > 0\n", "\treturn len(w.acklist.numbers) > 0 || w.acklist.dirty\n")
    growth(transport / "kcp", "kcp")
    replace(kcp, "\treturn c.MaxSendingWindow / c.Mtu\n", f"\treturn min(c.MaxSendingWindow/c.Mtu, {packets})\n")
    # Every packet of 1350 bytes sat in a buffer of 8 KB, sent and received ones alike.
    replace(transport / "kcp/segment.go", "\ts.Data().Clear()\n",
            "\ts.fit(dataLen)\n")
    replace(transport / "kcp/segment.go", "func (s *DataSegment) Data() *buf.Buffer {",
            "func (s *DataSegment) fit(size int) {\n\ts.payload.Release()\n\ts.payload = packetBuffer(size)\n}\n\n"
            "// packetBuffer is as large as the packet: the pool has 2 KB, half as much again.\n"
            "func packetBuffer(size int) *buf.Buffer {\n\tb := buf.FromBytes(make([]byte, max(size, 1)))\n\tb.Clear()\n\treturn b\n}\n\n"
            "func (s *DataSegment) Data() *buf.Buffer {")
    replace(transport / "kcp/connection.go", "\t\t\t\tb = buf.New()\n", "\t\t\t\tb = packetBuffer(int(c.mss))\n")
    # Each packet waited its turn in the 8 KB it was read into, a megabyte for a connection behind.
    dialer = transport / "kcp/dialer.go"
    replace(dialer, "make(chan *buf.Buffer, 1024)", "make(chan *buf.Buffer, 128)")
    replace(dialer, "\t\tfor {\n\t\t\tpayload := buf.New()\n\t\t\tif _, err := payload.ReadFrom(input); err != nil {\n"
            "\t\t\t\tpayload.Release()\n",
            "\t\tread := buf.New()\n\t\tdefer read.Release()\n\t\tfor {\n\t\t\tread.Clear()\n"
            "\t\t\tif _, err := read.ReadFrom(input); err != nil {\n")
    replace(dialer, "\t\t\tselect {\n\t\t\tcase cache <- payload:\n",
            "\t\t\tpayload := packetBuffer(int(read.Len()))\n\t\t\tpayload.Write(read.Bytes())\n"
            "\t\t\tselect {\n\t\t\tcase cache <- payload:\n")
    replace(kcp, "\tsize := c.DownlinkCapacity * 1024 * 1024 / c.Mtu / (1000 / c.Tti)\n",
            f"\tsize := min(c.DownlinkCapacity*1024*1024/c.Mtu/(1000/c.Tti), {packets})\n")


def s3(core: Path):
    """S3 Bypass (fedarisha): yamux over files of a bucket. Written for a server's memory: a window of 64 MB for each
    stream, uploads without any limit, up to 64 files of 2 MB read at once. 40 paused downloads held 370 MB and six
    uploads two gigabytes. A window grows here like the others', and both ways know an end."""
    conn = core / ".rawline/xray-core/proxy/fedarisha/transport/conn.go"
    text = conn.read_text(encoding="utf-8")

    def edit(before: str, after: str):
        nonlocal text
        if text.count(before) != 1:
            raise ValueError(f"Pinned source changed; review {conn}: {before!r} ({text.count(before)})")
        text = text.replace(before, after)

    edit("const uploadWorkers = 32\n", "const uploadWorkers = 8\n\n"
         f"// RawlineIOS (patch_memory_ios.py)\nconst (\n\tmostFile  = {S3_FILE}\n\tmostAhead = {S3_AHEAD}\n)\n")
    edit("\tmaxReadConcurrency = 48\n", "\tmaxReadConcurrency = 8\n")
    edit("\tif cfg.MaxFileSize == 0 {\n\t\tcfg.MaxFileSize = DefaultMaxFileSize\n\t}\n",
         "\tif cfg.MaxFileSize == 0 || cfg.MaxFileSize > mostFile {\n\t\tcfg.MaxFileSize = mostFile\n\t}\n")
    # Up: Write waits while so much is on its way.
    edit("\twriteMu  sync.Mutex\n", "\twriteMu  sync.Mutex\n\twriteCond *sync.Cond // RawlineIOS: pending has become less, or the connection is closed\n"
         "\tpending  int        // written and not uploaded yet, under writeMu\n")
    edit("\tc.readCond = sync.NewCond(&c.readMu)\n", "\tc.readCond = sync.NewCond(&c.readMu)\n\tc.writeCond = sync.NewCond(&c.writeMu)\n")
    edit("\tc.writeMu.Lock()\n\tc.writeBuf.Write(b)\n",
         "\tc.writeMu.Lock()\n\tfor c.pending >= mostAhead {\n\t\tif c.isClosed() {\n\t\t\tc.writeMu.Unlock()\n\t\t\treturn 0, net.ErrClosed\n\t\t}\n"
         "\t\tc.writeCond.Wait()\n\t}\n\tc.pending += len(b)\n\tc.writeBuf.Write(b)\n")
    edit("type uploadJob struct {\n\tpath string\n\tdata []byte\n}\n", "type uploadJob struct {\n\tpath string\n\tdata []byte\n\tsize int // of what was written\n}\n")
    edit("uploadJob{path: path, data: encrypted}:", "uploadJob{path: path, data: encrypted, size: len(ch.data)}:")
    # The queue was closed while a flush could still be sending to it, which is a panic. Its workers see the end themselves.
    edit("\tfor job := range c.uploadQueue {\n\t\tt0 := time.Now()\n",
         "\tfor {\n\t\tvar job uploadJob\n\t\tselect {\n\t\tcase job = <-c.uploadQueue:\n\t\tcase <-c.closed:\n"
         "\t\t\tselect { // the last of what was written still goes up\n\t\t\tcase job = <-c.uploadQueue:\n\t\t\tdefault:\n\t\t\t\treturn\n\t\t\t}\n\t\t}\n\t\tt0 := time.Now()\n")
    edit("\t\terr := c.uploadWithTimeout(job.path, job.data)\n",
         "\t\terr := c.uploadWithTimeout(job.path, job.data)\n\t\tc.writeMu.Lock()\n\t\tc.pending -= job.size\n\t\tc.writeMu.Unlock()\n\t\tc.writeCond.Broadcast()\n")
    edit("\t\tclose(c.uploadQueue)\n\t\tc.uploadWg.Wait()\n\t\tc.readCond.Broadcast()\n",
         "\t\tc.wake()\n\t\tc.uploadWg.Wait()\n")
    # A compressor is a megabyte, made anew for every file.
    edit("\tvar buf bytes.Buffer\n\tw, _ := flate.NewWriter(&buf, flate.BestSpeed)\n\tw.Write(data)\n\tw.Close()\n",
         "\tvar buf bytes.Buffer\n\tw := compressors.Get().(*flate.Writer)\n\tw.Reset(&buf)\n\tw.Write(data)\n\tw.Close()\n\tcompressors.Put(w)\n")
    # Down: files for so many bytes at a time, and one unpacked while it is read, not into a buffer.
    edit("\treadBuf  bytes.Buffer\n", "\treadFrom io.Reader // RawlineIOS: the file being read, nil once it is\n")
    edit("\tfor c.readBuf.Len() == 0 {\n\t\tselect {\n", "\tfor {\n\t\tif c.readFrom != nil {\n\t\t\tn, err := c.readFrom.Read(b)\n"
         "\t\t\tif err != nil {\n\t\t\t\tc.readFrom = nil\n\t\t\t\tc.readCond.Broadcast()\n\t\t\t}\n"
         "\t\t\tif err == io.EOF {\n\t\t\t\terr = nil\n\t\t\t}\n"
         "\t\t\tif n > 0 || err != nil || len(b) == 0 {\n\t\t\t\treturn n, err\n\t\t\t}\n\t\t\tcontinue\n\t\t}\n\t\tselect {\n")
    edit("\n\treturn c.readBuf.Read(b)\n}\n", "}\n")
    edit("func decodePayload(data []byte) ([]byte, error) {\n\tif len(data) == 0 {\n\t\treturn nil, nil\n\t}\n",
         "func decodePayload(data []byte) (io.Reader, error) {\n\tif len(data) == 0 {\n\t\treturn nil, nil\n\t}\n")
    edit("\t\tr := flate.NewReader(bytes.NewReader(data[1:]))\n\t\tdefer r.Close()\n\t\treturn io.ReadAll(r)\n\tdefault:\n\t\treturn data[1:], nil\n",
         "\t\treturn flate.NewReader(bytes.NewReader(data[1:])), nil\n\tdefault:\n\t\treturn bytes.NewReader(data[1:]), nil\n")
    edit("\t\tc.readMu.Lock()\n\t\tc.readBuf.Write(payload)\n\t\tc.readMu.Unlock()\n",
         "\t\tc.readMu.Lock()\n\t\tfor c.readFrom != nil && !c.isClosed() {\n\t\t\tc.readCond.Wait()\n\t\t}\n"
         "\t\tc.readFrom = payload\n\t\tc.readMu.Unlock()\n")
    edit("\tpresent := make(map[uint64]struct{}, len(infos))\n", "\tpresent := make(map[uint64]int64, len(infos))\n")
    edit("\t\t\tpresent[seq] = struct{}{}\n", "\t\t\tpresent[seq] = fi.Size\n")
    edit("\t\tpresent[c.readSeq] = struct{}{}\n", "\t\tpresent[c.readSeq] = 0\n")
    edit("\tfetching := 0\n", "\tfetching := 0\n\tvar ahead int64\n\tc.prefetchMu.Lock()\n\tfor _, data := range c.prefetchCache {\n\t\tahead += int64(len(data))\n\t}\n\tc.prefetchMu.Unlock()\n")
    edit("\t\tif _, ok := present[seq]; !ok {\n\t\t\tcontinue // not written yet (a real hole) — skip, no 404\n\t\t}\n",
         "\t\tsize, ok := present[seq]\n\t\tif !ok {\n\t\t\tcontinue // not written yet (a real hole) — skip, no 404\n\t\t}\n")
    edit("\t\tfetching++\n\t\twg.Add(1)\n",
         "\t\t// The one the reader waits for comes in any case.\n\t\tif seq != c.readSeq && ahead+size > mostAhead {\n\t\t\tbreak\n\t\t}\n\t\tahead += size\n"
         "\t\tfetching++\n\t\twg.Add(1)\n")
    text += """
// RawlineIOS (patch_memory_ios.py)
var compressors = sync.Pool{New: func() any {
	w, _ := flate.NewWriter(io.Discard, flate.BestSpeed)
	return w
}}

func (c *Conn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	case <-c.ctx.Done():
		return true
	default:
		return false
	}
}

// wake is for whoever waits when the connection is closed: under the locks, or one that is about to would miss it.
func (c *Conn) wake() {
	c.readMu.Lock()
	c.readCond.Broadcast()
	c.readMu.Unlock()
	c.writeMu.Lock()
	c.writeCond.Broadcast()
	c.writeMu.Unlock()
}
"""
    conn.chmod(conn.stat().st_mode | stat.S_IWUSR)
    conn.write_text(text, encoding="utf-8", newline="\n")
    # ReadAll takes twice the file and more, and leaves the halves behind.
    storage = conn.parent.parent / "storage/s3/s3.go"
    replace(storage, "\tdefer out.Body.Close()\n\treturn io.ReadAll(out.Body)\n",
            "\tdefer out.Body.Close()\n\tif size := aws.ToInt64(out.ContentLength); size > 0 && size <= 16<<20 {\n"
            "\t\tdata := make([]byte, size)\n\t\t_, err = io.ReadFull(out.Body, data)\n\t\treturn data, err\n\t}\n\treturn io.ReadAll(out.Body)\n")

    yamux = own_copy(core, "github.com/hashicorp/yamux")
    growth(yamux, "yamux")
    # An update comes a second and more after what it answers, so more is on its way than with the others, and a window
    # read within five is a fast one.
    grow = yamux / "growth.go"
    replace(grow, f"growthBase   = {STREAM_START}\n", f"growthBase   = {S3_STREAM}\n")
    replace(grow, f"growthMost   = {STREAM_FAST - STREAM_START} ", f"growthMost   = {MB} ")
    replace(grow, f"growthBudget = {FAST_TOTAL}\n", f"growthBudget = {4 * MB}\n")
    replace(grow, "growthPace   = time.Second ", "growthPace   = 5 * time.Second ")
    # Its own min is for uint32 alone, and its go.mod is older than the built-in one.
    replace(grow, "\tmore := min(window, growthMost-g.extra)\n",
            "\tmore := window\n\tif left := growthMost - g.extra; more > left {\n\t\tmore = left\n\t}\n")
    stream = yamux / "stream.go"
    replace(stream, "\trecvBuf  *bytes.Buffer\n", "\trecvBuf  *frames\n\tgrowth   streamGrowth // RawlineIOS (growth.go), guarded by recvLock\n")
    replace(stream, "\tn, _ = s.recvBuf.Read(b)\n", "\tn, _ = s.recvBuf.Read(b)\n\ts.growth.read(n, s.recvBuf.Len() == 0)\n")
    replace(stream, "\tmax := s.session.config.MaxStreamWindowSize\n\tvar bufLen uint32\n\ts.recvLock.Lock()\n",
            "\tvar bufLen uint32\n\ts.recvLock.Lock()\n\tmax := min(s.session.config.MaxStreamWindowSize, growthBase+uint32(s.growth.extra))\n")
    replace(stream, "\t\ts.recvBuf = bytes.NewBuffer(make([]byte, 0, length))\n", "\t\ts.recvBuf = new(frames)\n")
    replace(stream, "\tcopiedLength, err := io.Copy(s.recvBuf, conn)\n", "\tcopiedLength, err := s.recvBuf.take(conn, int(length))\n")
    replace(stream, '\t"bytes"\n', "")
    with open(stream, "a", encoding="utf-8", newline="\n") as file:
        file.write("""
// frames is what a stream has received and nobody has read (RawlineIOS): each frame as it came. One buffer for all
// of them was up to twice as large as what lay in it, and stayed so.
type frames struct {
	list [][]byte
	size int
}

func (f *frames) Len() int { return f.size }

func (f *frames) take(r io.Reader, size int) (int64, error) {
	data := make([]byte, size)
	n, err := io.ReadFull(r, data)
	if n > 0 {
		f.list = append(f.list, data[:n])
		f.size += n
	}
	return int64(n), err
}

func (f *frames) Read(b []byte) (n int, err error) {
	for n < len(b) && len(f.list) > 0 {
		k := copy(b[n:], f.list[0])
		n += k
		if f.list[0] = f.list[0][k:]; len(f.list[0]) == 0 {
			f.list[0] = nil
			f.list = f.list[1:]
		}
	}
	if len(f.list) == 0 {
		f.list = nil
	}
	f.size -= n
	return n, nil
}
""")


def tun_stack(core: Path):
    """The stack behind the TUN: what the proxy has read and the app has not. sing-tun keeps up to 512 KB for each
    connection on iOS, 20 MB for 40 paused downloads. The app is on the same device, a fraction of a millisecond
    away: 16 KB is enough for one that is slow, and an app that has read 1 MB gets eight times that, out of a budget.
    What an app sends has 64 KB: with 32 the uploads of every transport lost a third of their speed.
    WireGuard's stack is the same code over the Internet and keeps its sizes."""
    package = own_copy(core, "github.com/sagernet/sing-tun")
    replace(package / "stack_go_profile.go", "\tgoFullProfile = goProfile{", "\tgoLocalProfile = func() goProfile {\n"
            f"\t\tprofile := goCompactProfile\n\t\tprofile.receiveMax = {4 * LOCAL}\n\t\tprofile.transmitMax = {LOCAL}\n"
            "\t\treturn profile\n\t}()\n\tgoFullProfile = goProfile{")
    replace(package / "stack_go_conn.go", "\ttransmitCapacity   uint64\n",
            "\ttransmitCapacity   uint64\n\tgrowthHeld         *growthToken // growth.go\n")
    replace(package / "stack_go_tcp_input.go", "\tc.transmitStore.releaseBelow(edge)\n\tif edge ==",
            f"\tif edge >= growthAfter && c.growthHeld == nil && c.engine.stack.profile.transmitMax == {LOCAL} {{\n"
            f"\t\tif held, ok := takeGrowth({LOCAL_FAST - LOCAL}, nil); ok {{\n"
            f"\t\t\tc.growthHeld = held\n\t\t\tc.access.Lock()\n\t\t\tc.transmitCapacity = {LOCAL_FAST}\n\t\t\tc.access.Unlock()\n"
            "\t\t}\n\t}\n\tc.transmitStore.releaseBelow(edge)\n\tif edge ==")
    growth(package, "tun", paced=False, early=False, budget=1 * MB)
    # What it keeps is counted in bytes, but by whole buffers of 16 KB: a QUIC transport fills them with a packet or
    # two, and 128 KB took 256. A buffer mostly empty is copied into the stack's own memory instead.
    replace(package / "stack_go_tcp_output.go", "if !c.transmitStore.adopt(buffered, buffer) {",
            "if length < buffer.Cap()*3/4 || !c.transmitStore.adopt(buffered, buffer) {")
    # The checks on a computer (go/memcheck) are about the phone's sizes.
    replace(package / "stack_go_profile_default.go", "= BufferProfileFull", "= BufferProfileCompact")
    replace(package / "stack_go.go", "\treturn stack, nil\n}\n\nfunc (s *Go) Start() error {",
            "\tswitch options.Tun.(type) {\n\tcase *MemoryTun, *FrameTun:\n\t\tif MeasureLocal {\n\t\t\tstack.profile = goLocalProfile\n\t\t}\n"
            "\tdefault:\n\t\tstack.profile = goLocalProfile\n\t}\n\treturn stack, nil\n}\n\n"
            "// MeasureLocal gives a WireGuard stack the TUN's sizes: go/memcheck has no TUN and uses one in its place.\n"
            "var MeasureLocal bool\n\nfunc (s *Go) Start() error {")


def netstacks(core: Path):
    """gVisor in the process: qWDTT, CSQTT, MRTT, WDTT Plus, FreeTurn, OpenFlux, WireGuard through Xray, OpenVPN's helper."""
    gvisor = own_copy(core, "gvisor.dev/gvisor") / "pkg"
    tcp = gvisor / "tcpip/transport/tcp/protocol.go"
    # The window grew eightfold within the first round trips, before a download could be seen to be paused: 40 of them
    # over SSTP took 65 MB. It grows after 1 MB has been read, and out of a budget.
    endpoint = tcp.with_name("endpoint.go")
    replace(endpoint, "\tprevRTTCopied := e.RcvAutoParams.CopiedBytes + copied\n",
            f"\tif e.readBefore += int64(e.RcvAutoParams.CopiedBytes + copied); e.readBefore < {GROWTH_AFTER} {{\n"
            "\t\te.RcvAutoParams.MeasureTime, e.RcvAutoParams.CopiedBytes = now, 0\n"
            "\t\te.rcvQueueMu.Unlock()\n\t\treturn\n\t}\n"
            "\tprevRTTCopied := e.RcvAutoParams.CopiedBytes + copied\n")
    replace(endpoint, "\t\tif rcvWnd > rcvBufSize {\n\t\t\tavailBefore",
            "\t\tif rcvWnd > rcvBufSize {\n"
            "\t\t\trcvWnd = min(rcvWnd, 2*rcvBufSize)\n"
            "\t\t\theld, ok := takeGrowth(rcvWnd-rcvBufSize, e.growthHeld)\n"
            "\t\t\tif !ok {\n"
            "\t\t\t\te.RcvAutoParams.MeasureTime, e.RcvAutoParams.CopiedBytes = now, 0\n"
            "\t\t\t\te.rcvQueueMu.Unlock()\n\t\t\t\treturn\n\t\t\t}\n"
            "\t\t\te.growthHeld = held\n\t\t\tavailBefore")
    replace(endpoint, "type Endpoint struct {\n", "type Endpoint struct {\n\t// RawlineIOS (growth.go), under rcvQueueMu.\n"
            "\treadBefore int64\n\tgrowthHeld *growthToken\n\n")
    growth(tcp.parent, "tcp", paced=False, early=False)
    # A packet of 1400 bytes in a chunk of 2048.
    chunk = gvisor / "buffer/chunk.go"
    replace(chunk, "func getChunkPool(size int) *sync.Pool {\n",
            "func getChunkPool(size int) *sync.Pool {\n\tif size > 1024 && size <= packetChunk {\n\t\treturn &packetPool\n\t}\n")
    replace(chunk, "var chunkPools [numPools]sync.Pool\n", "var chunkPools [numPools]sync.Pool\n\n"
            "// packetPool is for a packet of the usual size.\nconst packetChunk = 1536\n\n"
            "var packetPool = sync.Pool{New: func() any { return &chunk{data: make([]byte, packetChunk)} }}\n")
    replace(tcp, "DefaultSendBufferSize = 1 << 20", f"DefaultSendBufferSize = {STACK_DEFAULT}")
    replace(tcp, "DefaultReceiveBufferSize = 1 << 20", f"DefaultReceiveBufferSize = {STACK_DEFAULT}")
    replace(tcp, "MaxBufferSize = 4 << 20", f"MaxBufferSize = {STACK_RECEIVE}")
    carriers = core / "carriers"
    for name in ("qwdtt", "mrtt", "wdttplus"):
        tuning = carriers / name / "netstack_tuning.go"
        replace(tuning, "receive := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 8 << 20}",
                f"receive := tcpip.TCPReceiveBufferSizeRangeOption{{Min: 4 << 10, Default: {STACK_DEFAULT}, Max: {STACK_RECEIVE}}}")
        source = tuning.read_text(encoding="utf-8")
        send_max = next(most for most in ("netstackSendMost", "4 << 20", "2 << 20") if f"Default: 1 << 20, Max: {most}}}" in source)
        replace(tuning, f"send := tcpip.TCPSendBufferSizeRangeOption{{Min: 4 << 10, Default: 1 << 20, Max: {send_max}}}",
                f"send := tcpip.TCPSendBufferSizeRangeOption{{Min: 4 << 10, Default: {STACK_DEFAULT}, Max: {STACK_SEND}}}")
    # FreeTurn's stack: 512 packets of its queue hold a whole send buffer of ours.
    free = carriers / "freeturn/stack.go"
    replace(free, "link := channel.New(1024, uint32(mtu),", "link := channel.New(512, uint32(mtu),")
    replace(free, "send := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 2 << 20}",
            f"send := tcpip.TCPSendBufferSizeRangeOption{{Min: 4 << 10, Default: {STACK_DEFAULT}, Max: {STACK_SEND}}}")
    # Packets that came over many relays wait for the ones before them: no more of them than a window holds.
    for name in ("qwdtt", "mrtt", "wdttplus", "freeturn"):
        order = carriers / name / "reorder.go"
        replace(order, "reorderFlowPackets = 1024\n", f"reorderFlowPackets = {REORDER_FLOW}\n")
        replace(order, "reorderAllPackets  = 4096\n", f"reorderAllPackets  = {REORDER_ALL}\n")
    for name in ("openflux", "openfluxkey"):
        tunnel = carriers / name / "tunnel"
        replace(tunnel / "tunnel.go", "TCPBufMin     = 4 * 1024 * 1024", f"TCPBufMin     = {64 * KB}")
        replace(tunnel / "tunnel.go", "TCPBufDefault = 16 * 1024 * 1024", f"TCPBufDefault = {STACK_DEFAULT}")
        replace(tunnel / "tunnel.go", "TCPBufMax     = 64 * 1024 * 1024", f"TCPBufMax     = {STACK_RECEIVE}")
        replace(tunnel / "streamnet.go", "Default: 256 << 10, Max: 4 << 20", f"Default: {STACK_DEFAULT}, Max: {STACK_RECEIVE}", 2)
    # A carrier's own window hint, which may only grow while it runs: bounded where it is read.
    replace(carriers / "openflux/tunnel/tunnel.go", "\t\treturn w.InflightBytes()\n", f"\t\treturn min(w.InflightBytes(), {STACK_SEND})\n")
    node = carriers / "openfluxkey/nodetunnel/tunnel.go"
    replace(node, "Default: 262144, Max: 8 * 1024 * 1024", f"Default: {STACK_DEFAULT}, Max: {STACK_RECEIVE}", 2)
    replace(node, "\tif bytes < 32768 {\n\t\tbytes = 32768\n\t}\n", f"\tbytes = max(min(bytes, {STACK_RECEIVE}), 32768)\n")


def openconnect(core: Path):
    """Not about memory: pion/dtls 3.1.14 passes over a stored session without the data it was authenticated with, and
    AnyConnect's older DTLS (Cisco ASA) is such a session: its number and secret come over the TLS connection. The
    server's certificate was checked there; here it proves itself with the secret. A server that starts a full handshake
    instead has to show a certificate, and any is refused."""
    client = own_copy(core, "github.com/sagernet/sing-openconnect") / "dtls_client.go"
    replace(client, "\ts.session = dtls.Session{\n\t\tID:     append([]byte(nil), session.ID...),\n"
                    "\t\tSecret: append([]byte(nil), session.Secret...),\n\t}\n\treturn nil\n", "\ts.session = session\n\treturn nil\n")
    replace(client, "\treturn dtls.Session{\n\t\tID:     append([]byte(nil), s.session.ID...),\n"
                    "\t\tSecret: append([]byte(nil), s.session.Secret...),\n\t}, nil\n",
            "\tsession := s.session\n\tsession.ID = append([]byte(nil), session.ID...)\n"
            "\tsession.Secret = append([]byte(nil), session.Secret...)\n\treturn session, nil\n")
    replace(client, "\t\tSecret: append([]byte(nil), c.negotiation.MasterSecret...),\n\t}}\n",
            "\t\tSecret: append([]byte(nil), c.negotiation.MasterSecret...),\n\n\t\tVersion:          1,\n\t\tIsClient:         true,\n"
            "\t\tCipherSuiteID:    cipherSuite,\n\t\tPeerCertificates: [][]byte{{0}}, // there is none to show again\n"
            "\t\tPSKHash:          sha256.Sum256(c.negotiation.MasterSecret),\n\t}}\n")
    replace(client, "\t\tdtls.WithSessionStore(sessionStore),\n",
            "\t\tdtls.WithSessionStore(sessionStore),\n\t\tdtls.WithInsecureSkipVerify(true),\n"
            "\t\tdtls.WithVerifyPeerCertificate(func(certificates [][]byte, _ [][]*x509.Certificate) error {\n"
            "\t\t\tif len(certificates) != 1 || len(certificates[0]) != 1 {\n"
            "\t\t\t\treturn E.New(\"DTLS server started a full handshake instead of resuming the session\")\n"
            "\t\t\t}\n\t\t\treturn nil // the stored session's own mark\n\t\t}),\n")
    replace(client, "\t\"crypto/tls\"\n", "\t\"crypto/sha256\"\n\t\"crypto/tls\"\n\t\"crypto/x509\"\n")


def others(core: Path):
    # OpenVPN over UDP: 64 KB for every packet that comes in, garbage at once, faster than it is collected. One
    # buffer for the connection, under the lock its reader holds.
    datagrams = own_copy(core, "github.com/sagernet/sing-openvpn") / "proto/connection.go"
    replace(datagrams, "\tpacketBuffer := make([]byte, math.MaxUint16)\n\tpacketLength, err := c.connection.Read(packetBuffer)\n",
            "\tif c.packetBuffer == nil {\n\t\tc.packetBuffer = make([]byte, math.MaxUint16)\n\t}\n"
            "\tpacketBuffer := c.packetBuffer\n\tpacketLength, err := c.connection.Read(packetBuffer)\n")
    replace(datagrams, "type datagramPacketConnection struct {\n",
            "type datagramPacketConnection struct {\n\tpacketBuffer []byte // RawlineIOS: readPacket's, under readAccess\n\n")
    # SSH: 2 MB for each channel.
    replace(own_copy(core, "golang.org/x/crypto") / "ssh/channel.go",
            "channelWindowSize = 64 * channelMaxPacket", f"channelWindowSize = {STREAM // (32 * KB)} * channelMaxPacket")
    # Mieru: 4096 segments of up to 32 KB for each session, and 256 more on the way to it. Over TCP a full queue stops the connection it came
    # by, which is this session's own one (groups.go turns multiplexing off).
    session = own_copy(core, "github.com/enfein/mieru/v3") / "pkg/protocol/session.go"
    replace(session, "\tsegmentTreeCapacity = 4096\n", "\tsegmentTreeCapacity = 512\n")
    replace(session, "\tsegmentSendQueueTreeCapacity = 1024\n", "\tsegmentSendQueueTreeCapacity = 256\n")
    replace(session, "\tsegmentChanCapacity = 256\n", "\tsegmentChanCapacity = 1\n")
    replace(session, "\t\tif s.recvQueue.Remaining() > 0 {\n\t\t\treturn true\n\t\t}\n",
            "\t\tif s.transportProtocol == common.StreamTransport {\n"
            "\t\t\t// 96 KB of the largest segments: what the socket holds is behind them.\n"
            "\t\t\tif s.recvQueue.Len() < 3 {\n\t\t\t\treturn true\n\t\t\t}\n"
            "\t\t} else if s.recvQueue.Remaining() > 0 {\n\t\t\treturn true\n\t\t}\n")
    # Over UDP the session tells the server how many more packets it takes: as HTTP/2, few until it is read.
    protocol = session.parent
    replace(session, "type Session struct {\n", "type Session struct {\n\troomInQueue chan struct{} // RawlineIOS: Read took a segment\n\tgrowth      streamGrowth  // growth.go, of Read\n\treadWindow  atomic.Int32\n\ttoldWindow  atomic.Int32  // what the server last heard\n\n")
    replace(session, "\treturn mathext.Max(0, segmentTreeCapacity-s.recvBuf.Len()-s.recvQueue.Len())\n}\n",
            "\treturn mathext.Max(0, s.mostHeld()-s.recvBuf.Len()-s.recvQueue.Len())\n}\n"
            """
// mostHeld is the whole window, in packets.
func (s *Session) mostHeld() int {
	return mathext.Min(segmentTreeCapacity/2, growthBase/1350+int(s.readWindow.Load()))
}

func (s *Session) tellWindow() uint16 {
	window := s.receiveWindowSize()
	s.toldWindow.Store(int32(window))
	return uint16(window)
}

// windowOpened: without it the server heard of the room that Read made with the next heartbeat only, 5 s later.
func (s *Session) windowOpened() {
	if half := s.mostHeld() / 2; s.transportProtocol == common.PacketTransport && int(s.toldWindow.Load()) < half && s.receiveWindowSize() >= half {
		s.requestPacketAck()
	}
}
""")
    replace(session, "windowSize: uint16(s.receiveWindowSize()),\n", "windowSize: s.tellWindow(),\n", 2)
    # The server counts no packets on their way: those past the window are taken, as many again.
    replace(session, "\t\tif s.receiveWindowSize() <= 0 {\n", "\t\tif s.recvBuf.Len()+s.recvQueue.Len() >= 2*s.mostHeld() {\n")
    replace(session, "\t\t\tcopied := copy(b[n:], seg.payload)\n",
            "\t\t\ts.readWindow.Add(int32(s.growth.read(len(seg.payload), s.recvQueue.Len() == 0) / 1350))\n"
            "\t\t\ts.windowOpened()\n"
            "\t\t\tselect {\n\t\t\tcase s.roomInQueue <- struct{}{}:\n\t\t\tdefault:\n\t\t\t}\n"
            "\t\t\tcopied := copy(b[n:], seg.payload)\n")
    growth(protocol, "protocol")
    # The packets seen, against a replay: four million of them, some 200 MB after hours of use. Each session has
    # sequence numbers besides.
    replace(protocol / "underlay_packet.go", "replay.NewCache(4*1024*1024,", "replay.NewCache(16*1024,")
    replace(protocol / "underlay_stream.go", "replay.NewCache(4*1024*1024,", "replay.NewCache(16*1024,")
    replace(session, "make(chan *segment, segmentChanCapacity),\n",
            "make(chan *segment, segmentChanCapacity),\n\t\troomInQueue:               make(chan struct{}, 1),\n")
    # It polls: 10000 times a second for each paused download is battery spent on nothing. Read tells of the room.
    replace(session, "\t\t\treturn false\n\t\tcase <-time.After(backPressureDelay):\n\t\t}\n\t}\n}\n\nfunc (s *Session) moveRecvBufToRecvQueue",
            "\t\t\treturn false\n\t\tcase <-s.roomInQueue:\n\t\tcase <-time.After(20 * time.Millisecond):\n\t\t}\n\t}\n}\n\nfunc (s *Session) moveRecvBufToRecvQueue")
    carriers = core / "carriers"
    # dnstun: 16 MB for all paused streams is more than an extension has. Its own least for a stream is 256 KB.
    replace(carriers / "dnstun/client/client.go", "defaultSessionBuffer = 16 << 20", f"defaultSessionBuffer = {6 * MB}")
    replace(carriers / "dnstun/client/client.go", "defaultStreamBuffer  = 1 << 20", f"defaultStreamBuffer  = {256 * KB}")
    session = core / ".rawline/sing-box/transport/dnstt/session.go"
    replace(session, "maxStreamBuffer   = 1024 * 1024", f"maxStreamBuffer   = {128 * KB}")
    replace(session, "\tsmuxConfig.MaxStreamBuffer = maxStreamBuffer\n",
            f"\tsmuxConfig.MaxStreamBuffer = maxStreamBuffer\n\tsmuxConfig.MaxReceiveBuffer = {6 * MB}\n")
    # FreeTurn (KCP) and olcRTC, the same: four and eight paused ones.
    mux = carriers / "freeturn/internal/transport/kcpmux/kcpmux.go"
    replace(mux, "cfg.MaxReceiveBuffer = 4 * 1024 * 1024", f"cfg.MaxReceiveBuffer = {6 * MB}")
    replace(mux, "cfg.MaxStreamBuffer = 1 * 1024 * 1024", f"cfg.MaxStreamBuffer = {256 * KB}")
    limits = carriers / "olcrtc/internal/runtime/runtime.go"
    replace(limits, "smuxConstrainedReceiveBuffer = 4 * 1024 * 1024", f"smuxConstrainedReceiveBuffer = {8 * MB}")
    replace(limits, "smuxConstrainedStreamBuffer  = 512 * 1024", f"smuxConstrainedStreamBuffer  = {192 * KB}")
    # OpenFlux: 4096 packets waiting is 6 MB, far more than these ways carry in a round trip.
    replace(carriers / "openflux/transport/script/transport.go", "const recvQueue = 4096", "const recvQueue = 1024")
    replace(carriers / "openflux/transport/yandex/vyandex.go", "\tc.QueueSize = 4096\n", "\tc.QueueSize = 1024\n")
    replace(carriers / "openfluxkey/transport/yandex/vyandex.go", "\tc.QueueSize = 4096\n", "\tc.QueueSize = 1024\n")
    # UDP through the transports' own SOCKS servers: 64 KB for what the app sends and as much for each address that
    # answers, some 10 MB for the QUIC and DNS of a few apps. iOS itself lets an app send 9 KB at most.
    for path, before, count in (("qwdtt/bridge_socks.go", "make([]byte, 65535)", 3), ("mrtt/bridge_socks.go", "make([]byte, 65535)", 3),
                                ("freeturn/socks5.go", "make([]byte, 65535)", 2), ("sstp/socks5.go", "make([]byte, 65535)", 2),
                                ("openflux/socks5/socks5.go", "make([]byte, 65535)", 2),
                                ("openfluxkey/socks5/socks5.go", "make([]byte, 65535)", 2),
                                ("cottendns/internal/client/socks_manager.go", "make([]byte, 65535)", 1),
                                ("wdttplus/app_tunnel.go", "make([]byte, 65507)", 1)):
        replace(carriers / path, before, f"make([]byte, {UDP_PACKET})", count)
    replace(carriers / "wdttplus/socks5_server.go", "socksMaxUDPDatagram   = 64 * 1024", f"socksMaxUDPDatagram   = {UDP_PACKET}")
    # CottenDNS: two queues of 32768 slots, about 6 MB before the first packet.
    config = carriers / "cottendns/internal/config/client.go"
    text = config.read_text(encoding="utf-8")
    text, changed = re.subn(r"(ChannelSize:\s+|ChannelSize, 1, )32768", r"\g<1>2048", text)
    text, clamped = re.subn(r"(ChannelSize = clampInt\(.*, 64, )262144\)", r"\g<1>4096)", text)
    if (changed, clamped) != (4, 2):
        raise ValueError(f"Pinned source changed; review {config}: {changed} {clamped}")
    config.write_text(text, encoding="utf-8", newline="\n")
    arq_streams(carriers)
    # olcRTC has a profile for a packet tunnel extension; its command line client never turns it on.
    entry = carriers / "olcrtc/cmd/rawline-olcrtc/rlios_entry.go"
    replace(entry, "\tdefer runMu.Unlock()\n", "\tdefer runMu.Unlock()\n\tphone.UseConstrainedBuffers()\n")
    replace(entry, "\t\"time\"\n)\n", "\t\"time\"\n\n\tphone \"RawlineCore/carriers/olcrtc/pkg/olcrtc/client\"\n)\n")


ARQ_HELD = """package arq

import (
	"runtime"
	"sync/atomic"
)

// RawlineIOS, written by patch_memory_ios.py: what all streams together hold for their readers. A packet that is not
// taken comes again and again, so a paused download has its whole window here as long as there is room; without
// room each keeps its first packets only, which is enough for one that is read.
const (
	heldFirst = %(first)d // of one stream, in any case
	heldMost  = %(most)d // of all
	writeMost = 16 * 1024 // handed to the reader at a time
	sendMost  = 500 // packets on their way from one stream
)

var heldTotal atomic.Int64

// heldToken goes with its stream, and the cleanup gives back what that held.
type heldToken struct {
	held *atomic.Int64
}

type holding struct {
	token *heldToken
}

func (h *holding) hold(n int) {
	if h.token == nil {
		h.token = &heldToken{held: new(atomic.Int64)}
		runtime.AddCleanup(h.token, func(held *atomic.Int64) { heldTotal.Add(-held.Swap(0)) }, h.token.held)
	}
	h.token.held.Add(int64(n))
	heldTotal.Add(int64(n))
}

func (h *holding) take(n int) {
	if h.token != nil {
		h.hold(-n)
	}
}

// drop is for all of it at once.
func (h *holding) drop() {
	if h.token != nil {
		heldTotal.Add(-h.token.held.Swap(0))
	}
}

// refuses tells whether a packet has to wait at the server, which sends it again.
func (h *holding) refuses(n int) bool {
	return heldTotal.Load() > heldMost && h.token != nil && h.token.held.Load()+int64(n) > heldFirst
}
"""


def arq_held() -> str:
    return ARQ_HELD % {"first": 48 * KB, "most": 1 * MB}


def arq_streams(carriers: Path):
    """CottenDNS and MasterDNS. A stream had a queue of 20000 slots (640 KB), took a whole window out of the buffer
    before writing it, and a packet waited for its turn in the 8 or 64 KB buffer it was read into."""
    # MRTT and Rawline have it already: a waiting reset picked after a look at stream 0's ping sent that ping under
    # the reset's stream number.
    replace(carriers / "cottendns/internal/client/dispatcher.go", "\t\t\tselectedID = -1\n\t\t\tpeekedOK = true\n",
            "\t\t\tselectedID = -1\n\t\t\tselected = nil\n\t\t\tpeekedOK = true\n")
    for name, size in (("cottendns", "c.runtimeDNSReadBufferSize()"), ("mdtt", "RuntimeUDPReadBufferSize")):
        arq = carriers / name / "internal/arq/arq.go"
        (arq.parent / "held.go").write_text(arq_held(), encoding="utf-8", newline="\n")
        text = arq.read_text(encoding="utf-8")
        text, queues = re.subn(r"rxChan: make\(chan rxPayload, func\(\) int \{.*?\n\t\t\}\(\)\),",
                               "rxChan: make(chan rxPayload, 256),", text, flags=re.S)
        text, cleared = re.subn(r"\ta\.rcvBuf = make\(map\[uint16\]\[\]byte\)\n",
                                "\ta.holding.drop()\n\ta.rcvBuf = make(map[uint16][]byte)\n", text)
        text, full = re.subn(r"if (!exists && len\(a\.rcvBuf\) >= a\.\w+ && sn != a\.rcvNxt) \{",
                             r"if \1 || !exists && sn != a.rcvNxt && (a.closed || a.IsClient && a.holding.refuses(PAYLOAD)) {", text)
        text, stored = re.subn(r"(\t+)a\.rcvBuf\[sn\] = (pkt\.data|data)\n", r"\1a.rcvBuf[sn] = \2\n\1a.holding.hold(len(\2))\n", text)
        text = text.replace("PAYLOAD", "len(pkt.data)" if "a.holding.hold(len(pkt.data))" in text else "len(data)")
        text, taken = re.subn(r"\t\t\ttoWrite = toWrite\[:0\]\n\t\t\tfor \{\n",
                              "\t\t\ttoWrite = toWrite[:0]\n\t\t\tfor taken := 0; taken < writeMost; {\n", text)
        text, removed = re.subn(r"(\t+)delete\(a\.rcvBuf, a\.rcvNxt\)\n",
                                r"\1delete(a.rcvBuf, a.rcvNxt)\n\1a.holding.take(len(data))\n\1taken += len(data)\n", text)
        if (queues, cleared, full, stored, taken, removed) != (1, 3, 1, 1, 1, 1):
            raise ValueError(f"Pinned source changed; review {arq}: {(queues, cleared, full, stored, taken, removed)}")
        arq.write_text(text, encoding="utf-8", newline="\n")
        replace(arq, "type ARQ struct {\n", "type ARQ struct {\n\tholding holding // held.go\n")
        replace(arq, "\tlimit := max(int(float64(windowSize)*0.8), 50)\n",
                "\tlimit := max(int(float64(windowSize)*0.8), 50)\n\tif cfg.IsClient {\n\t\tlimit = min(limit, sendMost)\n\t}\n")
        runtime = carriers / name / "internal/client/async_runtime.go"
        text = runtime.read_text(encoding="utf-8")
        text, copied = re.subn(r"\t\t\tpacketData := buf\[:n\]\n",
                               "\t\t\tpacketData := append(make([]byte, 0, n), buf[:n]...)\n\t\t\tc.udpBufferPool.Put(buf)\n", text)
        text, dropped = re.subn(r"(RECYCLE buffer\.\n)\t+c\.udpBufferPool\.Put\(buf\)\n", r"\1", text)
        text, returned = re.subn(r"(\t+)(c\.udpBufferPool\.Put\(pkt\.data\[:cap\(pkt\.data\)\]\))",
                                 rf"\1if cap(pkt.data) == {size} {{\n\1\t\2\n\1}}", text)
        # 2048 packets waiting is 6 MB of the largest: 1 MB is as good as a full queue.
        text, entered = re.subn(r"(\t+)case c\.rxChannel <- asyncReadPacket\{data: packetData,", "\t\t\tcase c.roomFor(n) <- asyncReadPacket{data: packetData,", text)
        text += """
// roomFor is the queue for a packet of n bytes, and none (which never takes it) while too much waits there.
func (c *Client) roomFor(n int) chan asyncReadPacket {
	if len(c.rxChannel)*n > %d {
		return nil
	}
	return c.rxChannel
}
""" % MB
        if (copied, dropped, returned, entered) != (1, 1, 2, 1):
            raise ValueError(f"Pinned source changed; review {runtime}: {(copied, dropped, returned, entered)}")
        runtime.write_text(text, encoding="utf-8", newline="\n")

    # The queries without an answer yet. With 12288 of them every next packet copied and sorted them all, 2 MB, to
    # forget one; with 8192 it went through them all. The same ones go first, 384 at a time, and it looks 20 times a second.
    stats = carriers / "cottendns/internal/client/resolver_stats.go"
    replace(stats, "\t\ttimeoutObservations = c.pruneResolverSamplesLocked(sentAt)\n\t\tif overflow",
            "\t\tif sentAt.Sub(c.resolverPruned).Abs() > 50*time.Millisecond {\n\t\t\tc.resolverPruned = sentAt\n"
            "\t\t\ttimeoutObservations = c.pruneResolverSamplesLocked(sentAt)\n\t\t}\n\t\tif overflow")
    replace(stats, "c.evictResolverPendingLocked(overflow + 1)", "c.evictResolverPendingLocked(overflow + resolverPendingHardCap/32)")
    replace(stats, "\t\tkey    resolverSampleKey\n\t\tsample resolverSample\n\t}\n",
            "\t\tkey      resolverSampleKey\n\t\ttimedOut bool\n\t\tsentAt   time.Time\n\t}\n")
    replace(stats, "pendingEntry{key: key, sample: sample}", "pendingEntry{key: key, timedOut: sample.timedOut, sentAt: sample.sentAt}")
    text = stats.read_text(encoding="utf-8")
    text, count = re.subn(r"(entries\[[ij]\])\.sample\.", r"\1.", text)
    if count != 7:
        raise ValueError(f"Pinned source changed; review {stats}: {count}")
    stats.write_text(text, encoding="utf-8", newline="\n")
    # The answers seen, against a replay: 1.6 MB for 8192 of them. Half of a digest tells them apart as well.
    seen = carriers / "cottendns/internal/client/response_replay.go"
    replace(seen, "\tdigest  [sha256.Size]byte\n\texpires time.Time\n", "\tdigest  [16]byte\n\texpires time.Duration // since replayStart\n")
    replace(seen, "\tseen  map[[sha256.Size]byte]time.Time\n", "\tseen  map[[16]byte]time.Duration\n")
    replace(seen, "accept(digest [sha256.Size]byte, now time.Time) bool {\n", "accept(whole [sha256.Size]byte, now time.Time) bool {\n\tdigest := [16]byte(whole[:16])\n")
    replace(seen, "make(map[[sha256.Size]byte]time.Time)", "make(map[[16]byte]time.Duration)")
    replace(seen, "ok && now.Before(expires) {", "ok && now.Sub(replayStart) < expires {")
    replace(seen, "expires := now.Add(c.ttl)\n", "expires := now.Sub(replayStart) + c.ttl\n")
    replace(seen, "type downstreamReplayEntry struct {\n",
            "// replayStart: the times below count from it, so setting the clock moves none of them.\nvar replayStart = time.Now()\n\ntype downstreamReplayEntry struct {\n")
    replace(carriers / "cottendns/internal/client/client.go", "\tresolverStatsMu    sync.RWMutex\n",
            "\tresolverPruned     time.Time // under resolverStatsMu\n\tresolverStatsMu    sync.RWMutex\n")

    # sing-box's own MasterDNS: 2000 packets for each stream.
    arq = carriers.parent / ".rawline/sing-box/transport/masterdns/arq/stream.go"
    (arq.parent / "held.go").write_text(arq_held(), encoding="utf-8", newline="\n")
    replace(arq, "maxReadBuffer       = 256 << 10", "maxReadBuffer       = 128 << 10")
    replace(arq, "type Stream struct {\n", "type Stream struct {\n\tholding holding // held.go\n")
    replace(arq, "\ts.rcvBuf = make(map[uint16][]byte)\n", "\ts.holding.drop()\n\ts.rcvBuf = make(map[uint16][]byte)\n", 3)
    replace(arq, "\t\t\t\ts.readBuffered += len(data)\n\t\t\t}\n",
            "\t\t\t\ts.readBuffered += len(data)\n\t\t\t} else {\n\t\t\t\ts.holding.take(len(data))\n\t\t\t}\n")
    replace(arq, "\ts.readBuffered -= n\n", "\ts.readBuffered -= n\n\ts.holding.take(n)\n")
    replace(arq, "if !exists && len(s.rcvBuf) >= s.receiveWindowSize && sequenceNum != s.rcvNxt {",
            "if !exists && sequenceNum != s.rcvNxt && (len(s.rcvBuf) >= s.receiveWindowSize || s.holding.refuses(len(data))) {")
    replace(arq, "\t\ts.rcvBuf[sequenceNum] = data\n", "\t\ts.rcvBuf[sequenceNum] = data\n\t\ts.holding.hold(len(data))\n")
    replace(arq, "\ts.dataRTO.base = s.rto\n", "\tif s.isClient {\n\t\ts.limit = min(s.limit, sendMost)\n\t}\n\ts.dataRTO.base = s.rto\n")
    # Answers waiting to be read: 4096 at least, 16 MB of the largest. 1 MB is as good as a full queue.
    runtime = arq.parent.parent / "runtime.go"
    replace(runtime, "\t\tcase r.inbound <- inboundPacket{", "\t\tcase r.roomFor(cap(data)) <- inboundPacket{")
    text = runtime.read_text(encoding="utf-8") + """
// roomFor is the queue for a packet of n bytes, and none (which never takes it) while too much waits there.
func (r *tunnelRuntime) roomFor(n int) chan inboundPacket {
	if len(r.inbound)*n > %d {
		return nil
	}
	return r.inbound
}
""" % MB
    runtime.write_text(text, encoding="utf-8", newline="\n")


REPLAY = """package %s

// RawlineIOS, written by patch_memory_ios.py: which of the last packets of a stream came already, by their numbers.
// A sender gives each packet of a stream the next one. The table of nonces that was here grew to 8192 entries,
// some 400 KB for each stream, and a tunnel has up to 36 of them.
const replayBits = 4096

type replaySeen struct {
	highest uint64
	bits    [replayBits / 64]uint64
}

// near is the number that ends with seq and is the closest to the highest one.
func (s *replaySeen) near(seq uint16) uint64 {
	index := s.highest&^0xffff | uint64(seq)
	if index+(1<<15) < s.highest {
		index += 1 << 16
	} else if index > s.highest+(1<<15) {
		index -= 1 << 16
	}
	return index
}

func (s *replaySeen) take(index uint64) bool {
	if index+replayBits <= s.highest {
		return false
	}
	if index >= s.highest+replayBits {
		clear(s.bits[:])
	} else {
		for i := s.highest + 1; i <= index; i++ {
			s.bits[i/64%%(replayBits/64)] &^= 1 << (i %% 64)
		}
	}
	s.highest = max(s.highest, index)
	word, bit := &s.bits[index/64%%(replayBits/64)], uint64(1)<<(index%%64)
	if *word&bit != 0 {
		return false
	}
	*word |= bit
	return true
}
"""

BLOCK_BUFFER = """package connutil

import "sync"

// blockBuffer (patch_memory_ios.py) is the part of bytes.Buffer that a pipe uses, in blocks from a pool: an empty one
// holds nothing.
type blockBuffer struct {
	blocks []*[bufferBlock]byte
	start  int // read of the first block
	size   int
}

const bufferBlock = 2048

var bufferBlocks = sync.Pool{New: func() any { return new([bufferBlock]byte) }}

func (b *blockBuffer) Len() int { return b.size }

func (b *blockBuffer) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		at := (b.start + b.size) % bufferBlock
		if at == 0 && b.start+b.size == len(b.blocks)*bufferBlock {
			b.blocks = append(b.blocks, bufferBlocks.Get().(*[bufferBlock]byte))
		}
		k := copy(b.blocks[len(b.blocks)-1][at:], p)
		p = p[k:]
		b.size += k
	}
	return n, nil
}

func (b *blockBuffer) Read(p []byte) (n int, _ error) {
	for len(p) > 0 && b.size > 0 {
		k := copy(p, b.blocks[0][b.start:min(bufferBlock, b.start+b.size)])
		p = p[k:]
		n += k
		b.start += k
		b.size -= k
		if b.start == bufferBlock || b.size == 0 {
			bufferBlocks.Put(b.blocks[0])
			b.blocks[0] = nil
			b.blocks, b.start = b.blocks[1:], 0
		}
	}
	if b.size == 0 {
		b.blocks = nil
	}
	return n, nil
}
"""

RELAY_COPY = """
var relayBuffers = sync.Pool{New: func() any { return new([%d]byte) }}

// relayCopy (patch_memory_ios.py) is io.Copy that waits with 2 KB and takes 16 KB only for a stream that fills them:
// the 32 KB for each direction were several MB for a few dozen connections. iOS has no splice, so the connections'
// own ReadFrom and WriteTo are that same loop.
func relayCopy(to io.Writer, from io.Reader) (copied int64, err error) {
	var large *[%d]byte
	defer func() {
		if large != nil {
			relayBuffers.Put(large)
		}
	}()
	small := make([]byte, 2048)
	buf := small
	for {
		n, readErr := from.Read(buf)
		if n > 0 {
			written, writeErr := to.Write(buf[:n])
			copied += int64(written)
			if writeErr != nil {
				return copied, writeErr
			}
			if written != n {
				return copied, io.ErrShortWrite
			}
		}
		if readErr == io.EOF {
			return copied, nil
		} else if readErr != nil {
			return copied, readErr
		}
		if large == nil && n == len(small) {
			large = relayBuffers.Get().(*[%d]byte)
			buf = large[:]
		} else if large != nil && n <= len(small) {
			relayBuffers.Put(large)
			large, buf = nil, small
		}
	}
}
""" % ((UDP_PACKET,) * 3)


TURN_FRAMES = """\
func (s *STUNConn) ReadFrom(payload []byte) (n int, addr net.Addr, err error) {
	for {
		n, err = consumeSingleTURNFrame(s.buff)
		switch {
		case err == nil && n > len(payload):
			s.buff = append([]byte(nil), s.buff[n:]...) // the array that held it goes too

			continue
		case err == nil:
			copy(payload, s.buff[:n])
			s.buff = s.buff[n:]

			return n, s.nextConn.RemoteAddr(), nil
		case errors.Is(err, errInvalidTURNFrame):
			return 0, nil, err
		}
		if n, err = s.nextConn.Read(payload); err != nil {
			return 0, nil, err
		}
		s.buff = append(s.buff, payload[:n]...)
	}
}
"""

TURN_KEEPALIVE = """\
	sessionWg.Add(1)
	go func() {
		defer sessionWg.Done()
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-t.C:
				tc.SendBindingRequest()
			}
		}
	}()
"""

ASK_EVERY = """package %s

import (
	"context"
	"sync"
	"time"
)

// askEvery (patch_memory_ios.py) calls ask at that pace until ctx ends or the function it returns is called. No
// goroutine sleeps in between, and the next turn is set when this one is over.
func askEvery(ctx context.Context, pace time.Duration, ask func()) (stop func()) {
	var access sync.Mutex
	var timer *time.Timer
	stopped := false
	access.Lock()
	defer access.Unlock()
	timer = time.AfterFunc(pace, func() {
		access.Lock()
		over := stopped
		access.Unlock()
		if over || ctx.Err() != nil {
			return
		}
		ask()
		access.Lock()
		defer access.Unlock()
		if !stopped {
			timer.Reset(pace)
		}
	})
	return func() {
		access.Lock()
		defer access.Unlock()
		stopped = true
		timer.Stop()
	}
}
"""

TURN_TIMER = """\
	// The next turn is set when this one is over, so they never overlap.
	var access sync.Mutex
	var timer *time.Timer
	stopped := false
	next := func() {
		access.Lock()
		defer access.Unlock()
		if !stopped {
			timer.Reset(t.interval)
		}
	}
	access.Lock()
	timer = time.AfterFunc(t.interval, func() {
		access.Lock()
		over := stopped
		access.Unlock()
		if !over {
			t.timeoutHandler(t.id)
			next()
		}
	})
	access.Unlock()

	t.stopFunc = func() {
		access.Lock()
		defer access.Unlock()
		stopped = true
		timer.Stop()
	}
"""


def relays(core: Path):
    """The transports over calls: up to 18 sessions at once, so what one of them holds counts 18 times."""
    carriers = core / "carriers"
    # MRTT 2.7 has a bitmap of its own, and a limited pipe that loses packets (dtls_pipe.go).
    (carriers / "qwdtt/replay_seen.go").write_text(REPLAY % "qwdtt", encoding="utf-8", newline="\n")
    streams = carriers / "qwdtt/rtp_streams.go"
    replace(streams, "\tssrc    uint32\n\thighest uint64\n\tseen    map[[12]byte]uint64\n", "\tssrc uint32\n\treplaySeen\n")
    replace(streams, "\t\tssrc:    ssrc,\n\t\thighest: 1<<32 | uint64(seq),\n\t\tseen:    make(map[[12]byte]uint64, 4096),\n",
            "\t\tssrc:       ssrc,\n\t\treplaySeen: replaySeen{highest: 1<<32 | uint64(seq)},\n")
    replace(streams, "\tts := binary.BigEndian.Uint32(wire[4:8])\n\tvar nonce [12]byte\n\tcopy(nonce[:], obfsBuildNonce(ssrc, seq, ts))\n\tw.mu.Lock()", "\tw.mu.Lock()")
    replace(streams, "\treturn s.accept(nonce, seq)\n", "\treturn s.take(s.near(seq))\n")
    text = streams.read_text(encoding="utf-8")
    text, count = re.subn(r"func \(s \*replayStream\) accept\(.*?\n}\n\n", "", text, flags=re.S)
    if count != 1:
        raise ValueError(f"Pinned source changed; review {streams}")
    streams.write_text(text, encoding="utf-8", newline="\n")
    # The pipe between DTLS and the call kept the largest burst it ever held, two for each session: 6 MB for a
    # hundred sessions with nothing in them. Its bytes are in blocks that all pipes share.
    pipe = own_copy(core, "github.com/cbeuw/connutil") / "bufferedPacketPipe.go"
    replace(pipe, "\tbuf       bytes.Buffer\n", "\tbuf       blockBuffer\n")
    replace(pipe, "\t\"bytes\"\n", "")
    replace(pipe, "\tp.pLens = p.pLens[1:]\n", "\tp.pLens = p.pLens[1:]\n\tif len(p.pLens) == 0 {\n\t\tp.pLens = nil\n\t}\n")
    (pipe.parent / "block_buffer.go").write_text(BLOCK_BUFFER, encoding="utf-8", newline="\n")
    # A limited one stopped its writer for as long as nobody read: DTLS says goodbye without a deadline, and one
    # over TCP lost its session after a stall of three seconds. A packet that found no room is lost, as in a network.
    replace(pipe, "type bufferedPacketPipe struct {\n", "type bufferedPacketPipe struct {\n\tlossy     bool\n")
    replace(pipe, "\tfor {\n\t\tif p.closed {\n\t\t\treturn 0, io.ErrClosedPipe\n\t\t}\n\t\tif !p.wDeadline.IsZero() {\n", """\
	var full time.Time
	for {
		if p.closed {
			return 0, io.ErrClosedPipe
		}
		if !full.IsZero() {
			end := p.wDeadline
			if end.IsZero() {
				end = full.Add(500 * time.Millisecond)
			}
			d := time.Until(end)
			if d <= 0 {
				return len(b), nil
			}
			time.AfterFunc(d, p.wCond.Broadcast)
		} else if !p.wDeadline.IsZero() {
""")
    replace(pipe, "\t\t\tp.wCond.Wait()\n", """\
			if p.lossy && full.IsZero() {
				full = time.Now()
				continue
			}
			p.wCond.Wait()
""")
    with open(pipe, "a", encoding="utf-8", newline="\n") as file:
        file.write("""
// LossyPacketPipe is LimitedAsyncPacketPipe that loses a packet instead of failing or holding its writer.
func LossyPacketPipe(limit int) (*PacketPipe, *PacketPipe) {
	a, b := LimitedAsyncPacketPipe(limit)
	a.writeEnd.lossy, b.writeEnd.lossy = true, true
	return a, b
}
""")
    # And it had no end: an upload faster than the call waited in it whole. FreeTurn had 256 KB there, for each of up to
    # 48 streams and 4 MB before them.
    relay = carriers / "freeturn/internal/proxy/udprelay"
    replace(relay / "loop.go", "pipeBufLimit = 256 << 10", f"pipeBufLimit = {32 * KB}")
    replace(relay / "loop.go", "connutil.LimitedAsyncPacketPipe(pipeBufLimit)", "connutil.LossyPacketPipe(pipeBufLimit)")
    replace(relay / "listener.go", "const inboundQueueCap = 2000", "const inboundQueueCap = 512")
    # MRTT has none of that pipe (mrtt/less_memory.patch), and one limit for the queues of all sessions: nine full ones.
    replace(carriers / "mrtt/session.go", "\tworkerSendBuf      = 128\n", "\tworkerSendBuf      = 64\n")
    for path, count in (("qwdtt/session.go", 2), ("wdttplus/session.go", 1)):
        replace(carriers / path, "connutil.AsyncPacketPipe()", f"connutil.LossyPacketPipe({64 * KB})", count)
    # 64 KB to read packets with that the relays make no larger than 1.7 KB.
    client = own_copy(core, "github.com/pion/turn/v5") / "client.go"
    replace(client, "buf := make([]byte, maxDataBufferSize)", f"buf := make([]byte, {4 * KB})")
    # Over TCP a frame may be larger still. It is lost, as a network would lose it; Pion ends the allocation there.
    frames = client.parent / "internal/proto/stun_conn.go"
    text = frames.read_text(encoding="utf-8")
    text, count = re.subn(r"(?<=\n)func \(s \*STUNConn\) ReadFrom\(.*?\n}\n", lambda _: TURN_FRAMES, text, flags=re.S)
    if count != 1:
        raise ValueError(f"Pinned source changed; review {frames}: {count}")
    frames.write_text(text, encoding="utf-8", newline="\n")
    replace(frames, "\terrTURNFrameTooLarge   = errors.New(\"TURN frame is larger than the supplied buffer\")\n", "")
    # Room for 1024 packets in every allocation, taken before the first one: 8 KB for each of a hundred.
    replace(client.parent / "internal/client/udp_conn.go", "maxReadQueueSize              = 1024", "maxReadQueueSize              = 256")
    # Three timers for each session, each a goroutine that slept between its turns: 300 of them for a hundred sessions.
    timer = client.parent / "internal/client/periodic_timer.go"
    text = timer.read_text(encoding="utf-8")
    text, count = re.subn(r"\tcancelCh := make\(chan struct\{\}\)\n.*?\tt\.stopFunc = func\(\) \{\n\t\tclose\(cancelCh\)\n\t\}\n", TURN_TIMER, text, flags=re.S)
    if count != 1:
        raise ValueError(f"Pinned source changed; review {timer}")
    timer.write_text(text, encoding="utf-8", newline="\n")
    # And one more for each session, that asked the TURN server for an answer every ten seconds.
    for name in ("qwdtt", "wdttplus"):
        replace(carriers / name / "session.go", TURN_KEEPALIVE, "\tdefer askEvery(sessCtx, 10*time.Second, func() { tc.SendBindingRequest() })()\n")
        (carriers / name / "ask_every.go").write_text(ASK_EVERY % name, encoding="utf-8", newline="\n")
    for path, before, after, count in (
            ("qwdtt/bridge_socks.go", "copyPooled(upstream, c)", "relayCopy(upstream, c)", 1), ("qwdtt/bridge_socks.go", "copyPooled(c, upstream)", "relayCopy(c, upstream)", 1),
            ("mrtt/bridge_socks.go", "copyPooled(upstream, c)", "relayCopy(upstream, c)", 1), ("mrtt/bridge_socks.go", "copyPooled(c, upstream)", "relayCopy(c, upstream)", 1),
            ("wdttplus/socks5_server.go", "io.Copy(destination, source)", "relayCopy(destination, source)", 1),
            ("wdttplus/http_connect_server.go", "io.Copy(upstream, io.MultiReader", "relayCopy(upstream, io.MultiReader", 1),
            ("wdttplus/http_connect_server.go", "io.Copy(client, upstream)", "relayCopy(client, upstream)", 1),
            ("freeturn/bridge.go", "io.Copy(remote, lbr)", "relayCopy(remote, lbr)", 1), ("freeturn/bridge.go", "io.Copy(local, remote)", "relayCopy(local, remote)", 1)):
        replace(carriers / path, before, after, count)
    # It reads a request and passes what follows to relayCopy, whose large reads go past it.
    replace(carriers / "freeturn/socks5.go", "bufio.NewReaderSize(c, 64<<10)", f"bufio.NewReaderSize(c, {4 * KB})")
    for path in ("qwdtt/bridge_socks.go", "mrtt/bridge_socks.go", "wdttplus/socks5_server.go", "freeturn/bridge.go"):
        if '\t"sync"\n' not in (carriers / path).read_text(encoding="utf-8"):
            replace(carriers / path, '\t"io"\n', '\t"io"\n\t"sync"\n')
        with open(carriers / path, "a", encoding="utf-8", newline="\n") as file:
            file.write(RELAY_COPY)


if __name__ == "__main__":
    root = Path(sys.argv[1]).resolve()
    for step in (http2, copying, quic, xray, s3, tun_stack, netstacks, openconnect, others, relays):
        step(root)
