"""Low-interaction HTTP collector for DarkSword 2026-12-25 recon.

GET/HEAD only, manual redirect handling, 1 request per ~1.2-1.6 s with jitter.
Raw headers and bodies saved under the caller's evidence directory.
"""
import hashlib, json, os, random, re, subprocess, time, datetime, urllib.parse

CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
IPHONE_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
CURL_UA = "curl/8.24.0"
GOOGLEBOT_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

class Collector:
    def __init__(self, outdir, prefix, min_interval=1.15, max_interval=1.65, resume=False):
        self.outdir = outdir
        self.prefix = prefix
        self.min_interval = min_interval
        self.max_interval = max_interval
        self.last_req = 0.0
        self.seq = 0
        os.makedirs(outdir, exist_ok=True)
        self.logpath = os.path.join(outdir, f"{prefix}-http-requests.jsonl")
        self.meta_all_path = os.path.join(outdir, f"{prefix}-http-manifest-2026-12-25.json")
        if resume and os.path.exists(self.meta_all_path):
            self.manifest = json.load(open(self.meta_all_path))
            if os.path.exists(self.logpath):
                self.seq = sum(1 for _ in open(self.logpath))
        else:
            self.manifest = {"collected_start_utc": self.utcnow(), "ua_chrome": CHROME_UA, "ua_iphone": IPHONE_UA,
                             "rate_limit": f"{min_interval}-{max_interval}s between requests", "requests": []}
        self.manifest_dirty = True

    @staticmethod
    def utcnow():
        return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def _sleep(self):
        now = time.monotonic()
        wait = self.last_req + random.uniform(self.min_interval, self.max_interval) - now
        if wait > 0:
            time.sleep(wait)
        self.last_req = time.monotonic()

    def _curl(self, url, method="GET", ua=CHROME_UA, referer=None, resolve=None, host_header=None,
              timeout=20, connect_timeout=8, insecure=True, max_filesize=None, extra=None):
        self._sleep()
        self.seq += 1
        seq = self.seq
        args = ["curl", "-sS", "--max-time", str(timeout), "--connect-timeout", str(connect_timeout),
                "--compressed", "-D", "-", "-o", "-", "--write-out", "\n__CURLMETA__ %{http_code} %{remote_ip} %{remote_port} %{size_download} %{time_total} %{ssl_verify_result} %{url_effective}\n"]
        if method == "HEAD":
            args = ["curl", "-sS", "--head", "--max-time", str(timeout), "--connect-timeout", str(connect_timeout),
                    "--write-out", "\n__CURLMETA__ %{http_code} %{remote_ip} %{remote_port} %{size_download} %{time_total} %{ssl_verify_result} %{url_effective}\n", "-D", "-", "-o", "/dev/null"]
        if insecure:
            args.append("-k")
        if ua is not None:
            args += ["-A", ua]
        if referer:
            args += ["-e", referer]
        if resolve:
            for r in resolve:
                args += ["--resolve", r]
        if host_header:
            args += ["-H", "Host: " + host_header]
        if max_filesize:
            args += ["--max-filesize", str(max_filesize)]
        if extra:
            args += extra
        args.append(url)
        started = self.utcnow()
        p = subprocess.run(args, capture_output=True, timeout=timeout + 15)
        ended = self.utcnow()
        out = p.stdout
        err = p.stderr.decode("utf-8", "replace")
        meta = None
        marker = b"\n__CURLMETA__ "
        idx = out.rfind(marker)
        raw = out
        if idx >= 0:
            meta_line = out[idx + len(marker):].decode("utf-8", "replace").strip()
            raw = out[:idx]
            parts = meta_line.split(" ")
            if len(parts) >= 7:
                meta = {"http_code": parts[0], "remote_ip": parts[1], "remote_port": parts[2],
                        "size_download": parts[3], "time_total": parts[4], "ssl_verify_result": parts[5],
                        "url_effective": " ".join(parts[6:])}
        # split headers from body
        sep = b"\r\n\r\n"
        if method == "HEAD":
            hdr, body = raw, b""
        else:
            # handle one or more header blocks (e.g. 100 Continue); body follows last header block
            pos = raw.find(sep)
            if pos < 0:
                hdr, body = raw, b""
            else:
                # If multiple HTTP/ status blocks are present, find last header block before body.
                # Heuristic: scan consecutive header blocks at start.
                hdr = raw[:pos + len(sep)]
                body = raw[pos + len(sep):]
                while body.startswith(b"HTTP/"):
                    p2 = body.find(sep)
                    if p2 < 0:
                        break
                    hdr += body[:p2 + len(sep)]
                    body = body[p2 + len(sep):]
        if method == "HEAD":
            hdr = raw
        return {"seq": seq, "started_utc": started, "ended_utc": ended, "curl_exit": p.returncode,
                "stderr": err.strip(), "headers_raw": hdr, "body": body, "meta": meta,
                "method": method, "url": url, "ua": ua, "referer": referer, "resolve": resolve,
                "host_header": host_header, "insecure": insecure}

    def request(self, name, url, method="GET", ua=CHROME_UA, referer=None, resolve=None, host_header=None,
                follow=True, max_hops=4, same_host_only=False, timeout=20, connect_timeout=8, save_body=True, max_filesize=None, extra=None):
        """Perform one logical request, following redirects manually up to max_hops."""
        hops = []
        current = url
        final_name = name
        for hop in range(max_hops + 1):
            r = self._curl(current, method=method, ua=ua, referer=referer, resolve=resolve, host_header=host_header,
                           timeout=timeout, connect_timeout=connect_timeout, max_filesize=max_filesize, extra=extra)
            hdr_text = r["headers_raw"].decode("latin-1", "replace")
            body = r["body"]
            base = f"{self.prefix}-{name}-hop{hop}"
            hdr_path = os.path.join(self.outdir, base + ".hdr.txt")
            with open(hdr_path, "wb") as f:
                f.write(r["headers_raw"])
            body_path = None
            body_sha = None
            if save_body and method != "HEAD":
                body_path = os.path.join(self.outdir, base + ".body")
                with open(body_path, "wb") as f:
                    f.write(body)
                body_sha = hashlib.sha256(body).hexdigest()
            # parse status and location
            status = None
            location = None
            m = re.search(r"^HTTP/[0-9.]+\s+(\d{3})", hdr_text, re.M)
            if m:
                status = int(m.group(1))
            lm = re.findall(r"^[Ll]ocation:\s*(.+?)\r?$", hdr_text, re.M)
            if lm:
                location = lm[-1].strip()
            hop_rec = {"hop": hop, "url": current, "status": status, "location": location,
                       "remote_ip": (r["meta"] or {}).get("remote_ip"), "remote_port": (r["meta"] or {}).get("remote_port"),
                       "size": len(body), "body_sha256": body_sha, "bbody_path": body_path, "hdr_path": hdr_path,
                       "started_utc": r["started_utc"], "ended_utc": r["ended_utc"], "curl_exit": r["curl_exit"],
                       "stderr": r["stderr"], "meta": r["meta"], "method": method, "ua_name": None}
            hops.append(hop_rec)
            # log line
            logrec = {"seq": r["seq"], "group": self.prefix, "name": name, "hop": hop, "method": method,
                      "url": current, "started_utc": r["started_utc"], "ended_utc": r["ended_utc"],
                      "curl_exit": r["curl_exit"], "status": status, "remote_ip": hop_rec["remote_ip"],
                      "size": len(body), "sha256": body_sha, "location": location,
                      "ua": (ua or "")[:60], "referer": referer, "resolve": resolve, "host_header": host_header}
            with open(self.logpath, "a") as lf:
                lf.write(json.dumps(logrec, ensure_ascii=False) + "\n")
            # decide follow
            if not (follow and method != "HEAD" and status in (301, 302, 303, 307, 308) and location):
                break
            nxt = urllib.parse.urljoin(current, location)
            pu = urllib.parse.urlparse(current)
            nu = urllib.parse.urlparse(nxt)
            if same_host_only and nu.netloc != pu.netloc:
                break
            # if redirect to unrelated third party, allow at most 1 hop
            if nu.netloc != pu.netloc and hop >= 1:
                break
            current = nxt
            if host_header and nu.netloc == pu.netloc:
                host_header = host_header
            else:
                host_header = None
        rec = {"name": name, "requested_url": url, "method": method, "ua": ua, "referer": referer,
               "resolve": resolve, "host_header": host_header, "hops": hops, "collected_utc": self.utcnow()}
        self.manifest["requests"].append(rec)
        self.manifest_dirty = True
        self._flush_manifest()
        return rec

    def _flush_manifest(self):
        self.manifest["collected_end_last_utc"] = self.utcnow()
        with open(self.meta_all_path, "w") as f:
            json.dump(self.manifest, f, indent=1)

    def close(self):
        self.manifest["collected_end_utc"] = self.utcnow()
        self._flush_manifest()


def find_links(html_bytes, base_url):
    """Extract same-origin script/link/form/iframe URLs from HTML (static parsing, no JS execution)."""
    try:
        text = html_bytes.decode("utf-8", "replace")
    except Exception:
        text = ""
    urls = []
    for m in re.finditer(r"<(?:script|link|img|iframe|source)[^>]+?(?:src|href)\s*=\s*[\"']([^\"']+)[\"']", text, re.I):
        urls.append((m.group(0)[:30], m.group(1)))
    for m in re.finditer(r"<form[^>]*>", text, re.I):
        urls.append(("form", m.group(0)))
    return urls
