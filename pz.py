#!/usr/bin/env python3
"""
PlayZ TV (com.playz.tv v2.6) API helper - fetch/decrypt live events & streams.
Supports both the current interceptor-wrapped payloads and the classic format
(still used by event_cats.txt).

Usage:
  python pz.py live
  python pz.py watch [seconds]
  python pz.py streams <event_id>
  python pz.py play <event_id> [--stream N] [--player ffplay]
  python pz.py export [-o live.json]
"""
import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from Crypto.Cipher import AES

# আপডেট করা সঠিক সার্ভার URL
BASE_URL = "https://india-bs.shop/"
UA = "okhttp/4.12.0"
KEY = b"cz14RStkN01PVE5w"
IV = b"WTlEvckd2UR41sdk"

# LIVE সবসময় আগে, তারপর UPCOMING, শেষে ENDED
STATUS_ORDER = {"LIVE": 0, "UPCOMING": 1, "ENDED": 2}


def http_get(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP {e.code} for {url}") from e


def _b64_decode(data) -> bytes:
    if isinstance(data, str):
        data = data.encode("latin1")
    data = data.strip()
    pad = (-len(data)) % 4
    if pad:
        data += b"=" * pad
    return base64.b64decode(data)


def _decrypt_classic(raw) -> bytes:
    s = _b64_decode(raw).decode("latin1")
    a = list(s)
    for i in range(0, len(a) - 1, 2):
        a[i], a[i + 1] = a[i + 1], a[i]
    ct = _b64_decode("".join(a)[::-1])
    if not ct or len(ct) % 16:
        raise ValueError("bad ciphertext length")
    pt = AES.new(KEY, AES.MODE_CBC, IV).decrypt(ct)
    pad = pt[-1]
    if pad < 1 or pad > 16 or pt[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad PKCS7 padding (wrong key or data)")
    return pt[:-pad]


def decrypt_payload(raw: bytes) -> bytes:
    text = raw.decode("utf-8", "replace").strip()
    if text.startswith("[") or text.startswith("{"):
        return text.encode("utf-8")
    try:
        return _decrypt_classic(raw)
    except Exception as classic_err:
        try:
            a = list(text)
            for i in range(0, len(a) - 1, 2):
                a[i], a[i + 1] = a[i + 1], a[i]
            stage1 = _b64_decode("".join(a)[::-1]).decode("utf-8")
            if not stage1.endswith("BA@GB"):
                raise ValueError("missing BA@GB trailer")
            return _decrypt_classic(stage1[:-5].encode("utf-8"))
        except Exception:
            raise classic_err


def fetch_json(path: str):
    return json.loads(decrypt_payload(http_get(BASE_URL + path.lstrip("/"))).decode("utf-8"))


def fetch_events():
    raw = fetch_json("events.txt")
    events = []
    for item in raw:
        ev = json.loads(item["event"]) if isinstance(item, dict) and "event" in item else item
        events.append(ev)
    return events


def parse_event_dt(d, tm=None):
    dd, mm, yy = d.split("/")
    hh, mi, ss = (tm or "00:00:00").split(":")
    return dt.datetime(int(yy), int(mm), int(dd), int(hh), int(mi), int(ss))


def event_status(ev, now=None, default_hours=6):
    now = now or dt.datetime.now()
    start = parse_event_dt(ev["date"], ev.get("time"))
    if ev.get("end_date") and ev.get("end_time"):
        end = parse_event_dt(ev["end_date"], ev["end_time"])
    else:
        end = start + dt.timedelta(hours=default_hours)
    if now < start:
        return "UPCOMING", start, end
    if now <= end:
        return "LIVE", start, end
    return "ENDED", start, end


def parse_header_suffix(suffix: str):
    headers = {}
    if not suffix:
        return headers
    parts = re.split(r"&(?=[A-Za-z][A-Za-z0-9_-]*=)", suffix)
    for part in parts:
        if "=" in part:
            k, v = part.split("=", 1)
            k = k.strip()
            kl = k.lower()
            if kl == "user-agent":
                k = "User-Agent"
            elif kl == "referer":
                k = "Referer"
            elif kl == "origin":
                k = "Origin"
            elif kl == "cookie":
                k = "Cookie"
            headers[k] = v
    return headers


def split_url_headers(link: str):
    if "|" in link:
        url, suffix = link.split("|", 1)
        return url, parse_header_suffix(suffix)
    return link, {}


def resolve_sp(token_api):
    data = json.loads(http_get(token_api["api"]).decode("utf-8", "replace"))
    if not data.get("success"):
        raise RuntimeError(f"sp resolver failed: {data}")
    pb = data.get("playback_url", "")
    url, headers = split_url_headers(pb)
    url = urllib.parse.unquote(url)
    return url, headers


def resolve_embed(token_api):
    body = http_get(token_api["api"]).decode("utf-8", "replace")
    key = token_api.get("link_key") or "playback_url"
    try:
        obj = json.loads(body)
        if isinstance(obj, dict) and obj.get(key):
            return split_url_headers(str(obj[key]))
    except Exception:
        pass
    m = re.search(rf'["\']?{re.escape(key)}["\']?\s*[:=]\s*["\']([^"\']+)', body)
    if not m:
        raise RuntimeError(f"embed resolver: '{key}' not found in response")
    val = m.group(1).replace("\\/", "/")
    return split_url_headers(val)


def resolve_streams(ev):
    if not ev.get("links"):
        return []
    streams = fetch_json(ev["links"])
    out = []
    for s in streams:
        item = dict(s)
        headers = {}
        url = ""
        token_api = None
        raw_token = s.get("tokenApi")
        if raw_token:
            try:
                token_api = json.loads(raw_token) if isinstance(raw_token, str) else raw_token
            except Exception:
                token_api = None
        if token_api:
            item["_type"] = token_api.get("type", "unknown")
            item["_resolver"] = token_api.get("api", "")
            try:
                if token_api.get("type") == "sp":
                    url, headers = resolve_sp(token_api)
                elif token_api.get("type") == "embed":
                    url, headers = resolve_embed(token_api)
                elif str(s.get("link", "")).startswith("http"):
                    url, headers = split_url_headers(s["link"])
            except Exception as ex:
                item["_error"] = str(ex)
        else:
            if str(s.get("link", "")).startswith("http"):
                url, headers = split_url_headers(s["link"])
        item["_url"] = url
        item["_headers"] = headers
        item["_drm"] = s.get("api") or ""
        out.append(item)
    return out


def visible_events(events):
    vis = [e for e in events if e.get("visible")]
    return sorted(vis, key=lambda e: parse_event_dt(e.get("date", "01/01/1900"), e.get("time")))


def print_events(events, only_status=None):
    now = dt.datetime.now()
    visible = visible_events(events)
    rows = []
    for i, e in enumerate(visible, 1):
        st, start, end = event_status(e, now)
        if only_status and st != only_status:
            continue
        rows.append((i, st, e, start, end))
    # LIVE আগে, তারপর UPCOMING, শেষে ENDED
    rows.sort(key=lambda r: (STATUS_ORDER.get(r[1], 99), r[3]))
    print(f"Now: {now:%Y-%m-%d %H:%M:%S} | visible events: {len(visible)}")
    for i, st, e, start, end in rows:
        mark = {"LIVE": "[LIVE]", "UPCOMING": "[UPCOMING]", "ENDED": "[ENDED]"}[st]
        print(f"{i:>3} {mark:<10} {e.get('date')} {str(e.get('time'))[:5]} | {e.get('category')} | "
              f"{e.get('eventName')} | {e.get('teamAName')} vs {e.get('teamBName')} | streams={len(e.get('link_names') or [])}")


def get_event_by_id(events, idx):
    visible = visible_events(events)
    if idx < 1 or idx > len(visible):
        raise SystemExit(f"event id out of range (1..{len(visible)})")
    return visible[idx - 1]


def launch_player(player, url, headers):
    exe = shutil.which(player)
    if not exe:
        raise SystemExit(f"player not found: {player}")
    if player == "ffplay":
        cmd = [exe, "-hide_banner", "-loglevel", "warning"]
        if headers:
            hdr = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
            cmd += ["-headers", hdr]
        cmd.append(url)
    elif player == "mpv":
        cmd = [exe]
        for k, v in headers.items():
            cmd += [f"--http-header-fields={k}: {v}"]
        cmd.append(url)
    elif player == "vlc":
        cmd = [exe]
        if headers:
            cmd += ["--http-referrer", headers.get("Referer", ""), "--http-user-agent", headers.get("User-Agent", "")]
        cmd.append(url)
    else:
        cmd = [exe, url]
    print("Running:", " ".join(cmd[:8]), "..." if len(cmd) > 8 else "")
    subprocess.run(cmd, check=False)


def cmd_streams(events, idx):
    ev = get_event_by_id(events, idx)
    print(f"Event: {ev.get('category')} | {ev.get('eventName')} | "
          f"{ev.get('teamAName')} vs {ev.get('teamBName')} | {ev.get('date')} {ev.get('time')}")
    streams = resolve_streams(ev)
    if not streams:
        print("No stream links.")
        return
    for i, s in enumerate(streams, 1):
        kind = s.get("_type", "direct")
        drm = " DRM(ClearKey)" if s.get("_drm") else ""
        err = f" ERROR={s['_error']}" if s.get("_error") else ""
        print(f"[{i}] {s.get('name')} ({kind}{drm}){err}")
        if s.get("_url"):
            print(f"    URL: {s['_url'][:240]}")
        if s.get("_headers"):
            hdrs = ", ".join(f"{k}={v[:70]}" for k, v in s["_headers"].items())
            print(f"    HDR: {hdrs}")
        if s.get("_drm"):
            print(f"    KID:KEY = {s['_drm']}")
    return streams


def cmd_play(events, idx, stream_no, player):
    ev = get_event_by_id(events, idx)
    streams = cmd_streams(events, idx)
    if not streams:
        return
    candidates = [streams[stream_no - 1]] if stream_no else streams
    for s in candidates:
        if s.get("_drm"):
            print(f"Stream '{s.get('name')}' is DRM-protected (ClearKey {s['_drm']}); "
                  f"ffplay cannot decrypt ClearKey DASH. Use ExoPlayer/Shaka Player.")
            continue
        if s.get("_url"):
            launch_player(player, s["_url"], s.get("_headers") or {})
            return
    print("No directly playable non-DRM stream resolved. Use `streams` to inspect resolvers/DRM.")


def _stable_id(ev):
    """প্রতিটি ইভেন্টের জন্য ইউনিক ও ডিটারমিনিস্টিক আইডি তৈরি করে।"""
    if ev.get("id"):
        return str(ev["id"])
    basis = "|".join(str(ev.get(k, "")) for k in
                     ("eventName", "teamAName", "teamBName", "date", "time"))
    return "evt_" + hashlib.md5(basis.encode("utf-8")).hexdigest()[:12]


def _build_export_data(events):
    """Builds the full export dictionary sorted with LIVE first."""
    now = dt.datetime.now()
    visible = visible_events(events)
    matches = []

    def process(ev):
        try:
            streams = resolve_streams(ev)
        except Exception as ex:
            print(f"[warn] {ev.get('teamAName')} vs {ev.get('teamBName')}: {ex}", file=sys.stderr)
            streams = []
        st, start, end = event_status(ev, now)

        # স্ট্রিম ডেটা তৈরি
        out_streams = []
        for s in streams:
            url = s.get("_url") or ""
            if not url and str(s.get("link", "")).startswith("http"):
                url = str(s["link"]).split("|", 1)[0]
            if not url:
                continue
            hdr = s.get("_headers") or {}
            st_item = {
                "channel_name": s.get("name", "") or "",
                "stream_url": url,
            }
            if hdr.get("User-Agent"):
                st_item["user_agent"] = hdr["User-Agent"]
            if hdr.get("Referer"):
                st_item["referer"] = hdr["Referer"]
            if s.get("_drm"):
                st_item["drm_key"] = s["_drm"]
            out_streams.append(st_item)

        return {
            "status": st,
            "Category": ev.get("category", "") or "",
            "event_name": ev.get("eventName", "") or f"{ev.get('teamAName', '')} Vs {ev.get('teamBName', '')}",
            "eventInfo": {
                "teamA": ev.get("teamAName", "") or "",
                "teamB": ev.get("teamBName", "") or "",
                "teamAFlag": ev.get("teamAFlag") or ev.get("teamAImage") or "",
                "teamBFlag": ev.get("teamBFlag") or ev.get("teamBImage") or "",
                "eventName": ev.get("eventName", "") or "",
                "event_logo": ev.get("event_logo") or ev.get("eventLogo") or ev.get("logo") or "",
                "startTime": start.strftime("%d/%m/%Y %I:%M:%S %p") if start else "",
            },
            "streams": out_streams,
            "isHot": bool(ev.get("isHot") or ev.get("hot")),
            "id": _stable_id(ev),
            # সর্টিংয়ের জন্য ভেতরে start টাইম রাখি (পরে বাদ দেওয়া হবে না)
            "_start_ms": start.timestamp() if start else 0,
        }

    with ThreadPoolExecutor(max_workers=6) as pool:
        matches = list(pool.map(process, visible))

    # সর্টিং: আগে LIVE, তারপর UPCOMING, শেষে ENDED; একই স্ট্যাটাসে শুরু সময় অনুযায়ী
    matches.sort(key=lambda m: (STATUS_ORDER.get(m["status"], 99), m.get("_start_ms", 0)))

    # সর্টিংয়ের সহায়ক ফিল্ডটি বাদ দিই
    for m in matches:
        m.pop("_start_ms", None)

    live = sum(1 for m in matches if m["status"] == "LIVE")
    upcoming = sum(1 for m in matches if m["status"] == "UPCOMING")
    ended = sum(1 for m in matches if m["status"] == "ENDED")

    return {
        "name": "Live and Upcoming Sports Data",
        "last_update_time": now.strftime("%I:%M:%S %p %d-%m-%Y"),
        "total_matches": len(matches),
        "live_match": live,
        "upcoming_match": upcoming,
        "ended_match": ended,
        "matches": matches,
    }


def cmd_export(events, output):
    data = _build_export_data(events)
    with open(output, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print(f"Wrote {output}: total={data['total_matches']} "
          f"live={data['live_match']} upcoming={data['upcoming_match']} ended={data['ended_match']}",
          file=sys.stderr)


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("live")
    w = sub.add_parser("watch")
    w.add_argument("seconds", nargs="?", type=int, default=60)
    s = sub.add_parser("streams")
    s.add_argument("event_id", type=int)
    p = sub.add_parser("play")
    p.add_argument("event_id", type=int)
    p.add_argument("--stream", type=int, default=None)
    p.add_argument("--player", default="ffplay")
    e = sub.add_parser("export")
    e.add_argument("-o", "--output", default="live.json")
    args = ap.parse_args()

    if args.cmd == "watch":
        while True:
            os.system("cls" if os.name == "nt" else "clear")
            events = fetch_events()
            print_events(events, only_status="LIVE")
            print(f"\nRefreshing in {args.seconds}s ... Ctrl+C to stop")
            time.sleep(args.seconds)
    elif args.cmd == "export":
        events = fetch_events()
        cmd_export(events, args.output)
    else:
        events = fetch_events()
        if args.cmd == "live":
            print_events(events)
        elif args.cmd == "streams":
            cmd_streams(events, args.event_id)
        elif args.cmd == "play":
            cmd_play(events, args.event_id, args.stream, args.player)


if __name__ == "__main__":
    main()
