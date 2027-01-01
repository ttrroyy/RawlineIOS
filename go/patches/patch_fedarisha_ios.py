"""Graft S3 Bypass's fedarisha protocol into RawlineCore's Xray (its replace target .rawline/xray-core).

usage: patch_fedarisha_ios.py <Xray-core-fedarisha checkout> <RawlineCore dir>

RawlineMobile runs Fedarisha/Xray-core-fedarisha as a second program (libs3bypass.so). An extension
cannot start one, and a second Xray in the same binary would clash with the core's own, so only the
fork's proxy/fedarisha client (MPL-2.0 like Xray) and its JSON loader are copied in, moved to the internals of
Xray 26.12.31, and "fedarisha" joins the outbound loaders and creators. Prints the path of a go.mod holding just the modules the
package adds (AWS S3 SDK, yamux), for merge_gomod.py.
"""
import os
import re
import stat
import shutil
import sys
from pathlib import Path

fork, core = Path(sys.argv[1]), Path(sys.argv[2])
xray = core / ".rawline" / "xray-core"
assert (xray / "infra" / "conf" / "xray.go").is_file(), "no .rawline/xray-core in RawlineCore"

# .rawline/xray-core is a copy of the module cache's read-only tree: make what the graft touches writable.
for path in [xray / "proxy", xray / "infra" / "conf", xray / "infra" / "conf" / "xray.go", xray / "go.mod",
             xray / "core" / "creators.go"]:
    if path.exists():
        os.chmod(path, os.stat(path).st_mode | stat.S_IWUSR)

dst = xray / "proxy" / "fedarisha"
shutil.rmtree(dst, ignore_errors=True)
# The server's side stays out: nothing here runs it.
shutil.copytree(fork / "proxy" / "fedarisha", dst, ignore=shutil.ignore_patterns(
    "*_test.go", "inbound.go", "lifecycle_setup.go", "webhook_registry.go"))


def edit(path: Path, *pairs):
    text = path.read_text(encoding="utf-8")
    for before, after in pairs:
        if text.count(before) != 1:
            raise SystemExit(f"{path.name} changed, review: {before!r}")
        text = text.replace(before, after)
    path.write_text(text, encoding="utf-8", newline="\n")


# Xray 26.12.31 has no registry of protocols and no features: a client is made by core/creators.go and takes its
# policies from the instance. Its handler has also taken over the "timeout only" context (proxy/trojan/client.go).
edit(dst / "outbound.go",
     ('\t"github.com/xtls/xray-core/common"\n', '\t"github.com/xtls/xray-core/app/policy"\n'),
     ('\t"github.com/xtls/xray-core/core"\n\t"github.com/xtls/xray-core/features/policy"\n'
      '\t"github.com/xtls/xray-core/transport"\n\t"github.com/xtls/xray-core/transport/internet"\n',
      '\t"github.com/xtls/xray-core/core/runtime"\n'),
     ("func init() {\n\tcommon.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) "
      "(interface{}, error) {\n\t\treturn NewClient(ctx, config.(*ClientConfig))\n\t}))\n}\n\n",
      ""),
     ("policyManager policy.Manager\n", "policyManager *policy.Instance\n"),
     ("\tv := core.MustFromContext(ctx)\n", "\tinstance := runtime.MustFromContext(ctx)\n"),
     ("v.GetFeature(policy.ManagerType()).(policy.Manager)", "instance.Policy"),
     ("link *transport.Link, _ internet.Dialer) error", "link *buf.Link) error"),
     ("\toutbounds := session.OutboundsFromContext(ctx)\n\tob := outbounds[len(outbounds)-1]\n", "\tob := session.OutboundFromContext(ctx)\n"),
     ("\tvar newCtx context.Context\n\tvar newCancel context.CancelFunc\n\tif session.TimeoutOnlyFromContext(ctx) {\n"
      "\t\tnewCtx, newCancel = context.WithCancel(context.Background())\n\t}\n\n", ""),
     ("signal.CancelAfterInactivity(ctx, func() {\n\t\tcancel()\n\t\tif newCancel != nil {\n\t\t\tnewCancel()\n\t\t}\n\t}, ",
      "signal.CancelAfterInactivity(ctx, cancel, "),
     ("\tif newCtx != nil {\n\t\tctx = newCtx\n\t}\n\n", ""),
     # Xray 26.12.31 asks the inbound alone about splice copies; the streams here are yamux and never offer one.
     ("\tob.CanSpliceCopy = 1\n", ""),
     # The handler takes the protocol's name from the client itself.
     ('\tob.Name = "fedarisha"\n', ""),
     ("func (c *Client) Process(", 'func (c *Client) Name() string {\n\treturn "fedarisha"\n}\n\nfunc (c *Client) Process('))
edit(xray / "core" / "creators.go",
     ('\t"github.com/xtls/xray-core/proxy/freedom"\n', '\t"github.com/xtls/xray-core/proxy/fedarisha"\n\t"github.com/xtls/xray-core/proxy/freedom"\n'),
     ("\tserial.GetMessageType((*trojan.ClientConfig)(nil)):           outboundCreator(trojan.NewClient),\n",
      "\tserial.GetMessageType((*trojan.ClientConfig)(nil)):           outboundCreator(trojan.NewClient),\n"
      "\tserial.GetMessageType((*fedarisha.ClientConfig)(nil)):        outboundCreator(fedarisha.NewClient),\n"))
shutil.copy(fork / "infra" / "conf" / "fedarisha.go", xray / "infra" / "conf" / "fedarisha.go")

conf = xray / "infra" / "conf" / "xray.go"
s = conf.read_text(encoding="utf-8")
anchor = '\t\t"wireguard":   func() interface{} { return &WireGuardConfig{IsClient: true} },\n\t}, "protocol", "settings")'
assert s.count(anchor) == 1, "Xray outbound loaders changed"
s = s.replace(anchor, anchor.replace('\n\t}, "protocol"',
              '\n\t\t"fedarisha":   func() interface{} { return new(FedarishaClientConfig) },\n\t}, "protocol"'))
conf.write_text(s, encoding="utf-8", newline="\n")

text = (fork / "go.mod").read_text(encoding="utf-8")
wanted = [m.group(0).strip() for m in re.finditer(r"^\s*(github\.com/aws/\S+|github\.com/hashicorp/yamux) v\S+", text, re.M)]
assert any("service/s3 " in w for w in wanted), "fork go.mod has no S3 SDK"
mod = core / ".rlios-fedarisha.mod"
mod.write_text("module fedarisha\n\ngo 1.26\n\nrequire (\n" + "".join("\t" + w.split(" //")[0] + "\n" for w in wanted) + ")\n",
               encoding="utf-8", newline="\n")
print(mod)
