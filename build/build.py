#!/usr/bin/env python3
"""Build PcapTriage.

Produces:
  dist/PcapTriage.html     single self-contained file (works from file://, no install)
  dist/app/                installable offline web app (PWA) for static hosting
  dist/pcaptriage-cli.js   Node.js command line wrapper (needs PcapTriage.html next to it)
"""
import json, os, re, shutil, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC, DIST, ASSETS = os.path.join(ROOT, "src"), os.path.join(ROOT, "dist"), os.path.join(ROOT, "assets")
ENGINE_FILES = ["00_core.js", "10_tcp.js", "20_app.js", "25_net.js", "30_voip_vpn.js", "32_ctrl.js", "35_wifi.js", "36_caps.js", "38_crypto.js", "40_main.js", "45_sanitize.js"]


def read(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def write(p, s):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(s)


engine = "\n".join(read(os.path.join(SRC, f)) for f in ENGINE_FILES)
import base64
with open(os.path.join(ROOT, "assets", "oui.txt.gz"), "rb") as fh:
    engine = engine.replace("__OUI_GZ__", base64.b64encode(fh.read()).decode("ascii"), 1)
assert "</script" not in engine.lower(), "engine must not contain a closing script tag"
version = re.search(r"VERSION = '([^']+)'", engine).group(1)
for bad in ("\u2014",):
    assert bad not in engine, "em dash in engine"
write(os.path.join(ROOT, "build", "engine.js"), engine)

ui = read(os.path.join(SRC, "app.html"))
assert "\u2014" not in ui, "em dash in UI"
app = ui.replace("/*__ENGINE__*/", engine)

# ---- single file
icon_svg = read(os.path.join(ASSETS, "icons", "icon.svg"))
single_head = '<link rel="icon" href="data:image/svg+xml,' + icon_svg.replace("#", "%23").replace('"', "'") + '">'
write(os.path.join(DIST, "PcapTriage.html"), app.replace("<!--PWA-HEAD-->", single_head))

# ---- PWA
pwa_head = "\n".join([
    '<link rel="manifest" href="manifest.webmanifest">',
    '<link rel="icon" href="icons/icon.svg" type="image/svg+xml">',
    '<link rel="icon" href="icons/favicon-32.png" sizes="32x32">',
    '<link rel="apple-touch-icon" href="icons/apple-touch-icon.png">',
    '<meta name="apple-mobile-web-app-capable" content="yes">',
    '<meta name="mobile-web-app-capable" content="yes">',
    '<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">',
])
appdir = os.path.join(DIST, "app")
if os.path.isdir(appdir):
    shutil.rmtree(appdir)
write(os.path.join(appdir, "index.html"), app.replace("<!--PWA-HEAD-->", pwa_head))
shutil.copytree(os.path.join(ASSETS, "icons"), os.path.join(appdir, "icons"))
shutil.copytree(os.path.join(ASSETS, "samples"), os.path.join(appdir, "samples"))
manifest = {
    "name": "PcapTriage", "short_name": "PcapTriage", "id": "./",
    "description": "Offline, rule-based troubleshooting of pcap and pcapng captures: network faults and Wi-Fi roaming. No upload, no AI.",
    "start_url": "./", "scope": "./", "display": "standalone", "display_override": ["window-controls-overlay", "standalone"],
    "background_color": "#0B0E13", "theme_color": "#0B0E13", "categories": ["utilities", "developer", "productivity"],
    "icons": [
        {"src": "icons/icon-192.png", "sizes": "192x192", "type": "image/png"},
        {"src": "icons/icon-512.png", "sizes": "512x512", "type": "image/png"},
        {"src": "icons/maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
        {"src": "icons/icon.svg", "sizes": "any", "type": "image/svg+xml"},
    ],
    "file_handlers": [{"action": "./", "accept": {
        "application/vnd.tcpdump.pcap": [".pcap", ".cap", ".dmp"], "application/x-pcapng": [".pcapng", ".ntar"], "application/gzip": [".gz"]}}],
    "share_target": {"action": "./share-target", "method": "POST", "enctype": "multipart/form-data",
                     "params": {"files": [{"name": "capture", "accept": ["application/vnd.tcpdump.pcap", "application/x-pcapng", "application/gzip", "application/octet-stream", ".pcap", ".pcapng", ".cap", ".gz"]}]}},
}
write(os.path.join(appdir, "manifest.webmanifest"), json.dumps(manifest, indent=1))
shell = ["./", "./index.html", "./manifest.webmanifest", "./icons/icon.svg", "./icons/icon-192.png", "./icons/icon-512.png", "./icons/maskable-512.png", "./icons/apple-touch-icon.png", "./icons/favicon-32.png"]
import hashlib
# the cache name carries a hash of the app shell, so every deploy with changed files installs a new service worker
build_id = hashlib.sha256(read(os.path.join(appdir, "index.html")).encode() + read(os.path.join(appdir, "manifest.webmanifest")).encode()).hexdigest()[:10]
sw = read(os.path.join(SRC, "sw.js")).replace("__VERSION__", version + "-" + build_id).replace("__SHELL__", json.dumps(shell))
write(os.path.join(appdir, "sw.js"), sw)
write(os.path.join(appdir, ".nojekyll"), "")

# ---- CLI
shutil.copy(os.path.join(SRC, "cli.js"), os.path.join(DIST, "pcaptriage-cli.js"))
print("built", version, "->", DIST)
