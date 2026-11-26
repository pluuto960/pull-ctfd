"""Pull challenges from a CTFd instance into this repo's challenge folder format.

Each challenge becomes challenges/<Category>/<slug>/ with prompt.txt plus the attachment files,
exactly like a hand-made challenge (see README-challenge-format.md). Read-only: it never
submits flags. The only optional write is unlocking free hints, and only when asked.
"""
import re
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests

# A browser User-Agent. CTFd sites behind Cloudflare/a WAF (e.g. demo.ctfd.io) serve an
# HTML interstitial with HTTP 200 to the default python-requests UA, so API calls come back
# as HTML instead of JSON no matter how valid the token is. Pretend to be a browser.
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")

# File names that would clash with our own files in a challenge folder.
RESERVED = re.compile(r"^(prompt\.txt|\[(Solved|Unsolved)\].*)$", re.I)


def slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (name or "").lower()).strip("-")
    return slug or "challenge"


def category_folder(name: str) -> str:
    """A filesystem-safe folder name for a category, keeping its original casing.

    e.g. "Crypto" -> "Crypto", "Web Exploitation" -> "Web Exploitation",
    a missing/blank category -> "Uncategorized".
    """
    # Drop characters that are illegal in Windows paths; collapse whitespace.
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "", (name or "").strip())
    name = re.sub(r"\s+", " ", name).strip(" .")
    return name or "Uncategorized"


def safe_filename(name: str) -> str:
    """A downloaded file's bare name, never clashing with our own files."""
    name = Path((name or "").replace("\\", "/")).name.strip() or "file"
    return f"_{name}" if RESERVED.match(name) else name


def html_to_text(raw: str) -> str:
    """Turn a CTFd HTML description into readable plain text (no extra dependency)."""
    if not raw:
        return ""
    import html as _html
    text = raw
    text = re.sub(r"(?i)<\s*br\s*/?>", "\n", text)
    text = re.sub(r"(?i)</\s*(p|div|li|tr|h[1-6]|pre)\s*>", "\n", text)
    text = re.sub(r"(?i)<\s*li[^>]*>", "- ", text)
    # Keep link targets: "<a href=X>t</a>" -> "t (X)".
    text = re.sub(r'(?i)<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>', r"\2 (\1)", text)
    text = re.sub(r"(?s)<[^>]+>", "", text)          # drop any remaining tags
    text = _html.unescape(text)
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


class CTFd:
    def __init__(self, url, token="", username="", password="", verify=False):
        self.base = url.rstrip("/") + "/"
        self.host = urlparse(self.base).hostname
        self.http = requests.Session()
        self.http.headers["User-Agent"] = USER_AGENT
        self.http.verify = verify
        if not verify:
            # We deliberately skip cert checks (many CTF sites use self-signed certs);
            # don't spam the console with a warning on every request.
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        if token:
            self.http.headers["Authorization"] = f"Token {token}"
            self._api("users/me")   # validate the token now, with a clear error
        elif username:
            self._login(username, password)

    def _login(self, username, password):
        page = self.http.get(urljoin(self.base, "login"), timeout=30).text
        m = re.search(r'name="nonce"[^>]*value="([^"]+)"', page)
        r = self.http.post(urljoin(self.base, "login"), timeout=30, allow_redirects=False,
                           data={"name": username, "password": password,
                                 "nonce": m.group(1) if m else "", "_submit": "Submit"})
        if r.status_code not in (200, 302):
            raise RuntimeError(f"CTFd login failed (HTTP {r.status_code}) — check the username "
                               f"and password.")

    def _api(self, path):
        url = urljoin(self.base, f"api/v1/{path}")
        # Don't follow redirects: an expired/disabled token makes CTFd 302 to /login, and
        # following it would hand us an HTML page with a confusing 200.
        r = self.http.get(url, timeout=30, allow_redirects=False)
        loc = r.headers.get("location", "")
        if r.is_redirect or "login" in loc.lower():
            raise RuntimeError(
                f"CTFd redirected /{path} to the login page — your credentials were not "
                f"accepted.\n"
                f"  • If using a token: regenerate it (Settings -> Access Tokens). Some CTFd "
                f"instances disable API tokens entirely — then use CTFD_USER / CTFD_PASS in "
                f".env instead (leave CTFD_TOKEN blank).\n"
                f"  • If the event is over, the site may require login for everything.")
        ctype = r.headers.get("content-type", "")
        if "json" not in ctype.lower():
            # CTFd serves an HTML login page (HTTP 200) when the token is bad or the URL
            # points at the wrong place. Turn that into an actionable message.
            hint = ("the token is missing/invalid or expired" if "login" in r.text[:2000].lower()
                    else f"got {ctype or 'non-JSON'} instead of JSON (HTTP {r.status_code})")
            raise RuntimeError(
                f"CTFd API did not return JSON for /{path} — {hint}.\n"
                f"  • URL: is CTFD_URL the site root (e.g. https://ctf.example.com), not a "
                f"sub-page?  (currently {self.base})\n"
                f"  • Token: regenerate it on the CTF site (Settings -> Access Tokens) and put "
                f"it in .env as CTFD_TOKEN.")
        if r.status_code == 403:
            raise RuntimeError(f"CTFd refused /{path} (HTTP 403) — the token lacks access or is "
                               f"invalid.")
        r.raise_for_status()
        return r.json().get("data")

    # ---- listing -----------------------------------------------------------------------

    def challenges(self):
        """Visible, non-hidden challenges."""
        out = []
        for c in self._api("challenges?per_page=500") or []:
            if str(c.get("state", "")).lower() == "hidden":
                continue
            out.append(c)
        return out

    def challenge(self, cid):
        return self._api(f"challenges/{cid}") or {}

    # ---- pulling one challenge ---------------------------------------------------------

    @staticmethod
    def _relocate_stale(out_dir, slug, target):
        """Move an existing copy of this challenge that lives under a different category.

        A challenge whose category changed on CTFd was previously pulled into
        challenges/<OldCategory>/<slug>/. Find any such folder and move it to the new
        <target> so edits/files aren't orphaned, instead of leaving a duplicate behind.
        """
        target = Path(target)
        out = Path(out_dir)
        if not out.is_dir():
            return
        for existing in out.glob(f"*/{slug}"):
            if not existing.is_dir() or existing.resolve() == target.resolve():
                continue
            if target.exists():
                # Target already populated (e.g. a genuine same-name challenge in the new
                # category); leave the old copy alone rather than clobbering anything.
                return
            target.parent.mkdir(parents=True, exist_ok=True)
            existing.rename(target)
            try:
                existing.parent.rmdir()   # drop the old category folder if now empty
            except OSError:
                pass
            return

    def pull(self, cid, out_dir, unlock_free_hints=False, force=False):
        """Write challenges/<Category>/<slug>/. Returns the folder, or None if gone."""
        data = self.challenge(cid)
        if not data:
            return None
        slug = slugify(data.get("name", str(cid)))
        folder = Path(out_dir) / category_folder(data.get("category")) / slug
        self._relocate_stale(out_dir, slug, folder)
        folder.mkdir(parents=True, exist_ok=True)

        names = []
        for url in data.get("files", []) or []:
            saved = self._download(url, folder)
            if saved:
                names.append(saved)

        # Images embedded in the description (e.g. <img src="...">) aren't listed in
        # "files", but they're sometimes the actual challenge data — grab them too.
        for src in self._description_images(data.get("description", "")):
            saved = self._save_image(src, folder)
            if saved and saved not in names:
                names.append(saved)

        hints = self._hints(data, unlock_free_hints)
        prompt = folder / "prompt.txt"
        if force or not prompt.exists():
            prompt.write_text(self._prompt_text(data, names, hints), encoding="utf-8")
        return folder

    def _prompt_text(self, data, filenames, hints):
        lines = []
        cat, pts, solves = data.get("category"), data.get("value"), data.get("solves")
        meta = cat or ""
        extra = []
        if pts is not None:
            extra.append(f"{pts} points")
        if solves is not None:
            extra.append(f"{solves} solves")
        if meta or extra:
            lines.append(f"Category: {meta}" + (f" ({', '.join(extra)})" if extra else ""))
            lines.append("")
        desc = html_to_text(data.get("description", ""))
        if desc:
            lines.append(desc)
            lines.append("")
        conn = (data.get("connection_info") or "").strip()
        if conn:
            lines.append(f"Remote service: {conn}")
            lines.append("(The real flag is on this service; local files may hold a fake one.)")
            lines.append("")
        if filenames:
            lines.append("Files provided (in this folder):")
            lines += [f"  - {n}" for n in filenames]
            lines.append("")
        if hints:
            lines.append("Hints:")
            lines += [f"  - {h}" for h in hints]
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"

    def _hints(self, data, unlock_free):
        out = []
        for h in data.get("hints", []) or []:
            if h.get("content"):
                out.append(h["content"])
            elif unlock_free and (h.get("cost") or 0) <= 0 and h.get("id") is not None:
                content = self._unlock_hint(h["id"])
                if content:
                    out.append(content)
        return out

    def _unlock_hint(self, hint_id):
        try:
            r = self.http.post(urljoin(self.base, "api/v1/unlocks"), timeout=30,
                               json={"target": hint_id, "type": "hints"})
            if r.status_code == 200:
                return (self._api(f"hints/{hint_id}") or {}).get("content")
        except requests.RequestException:
            pass
        return None

    def _download(self, url, dest):
        full = url if url.startswith("http") else urljoin(self.base, url.lstrip("/"))
        try:
            if urlparse(full).hostname == self.host:
                r = self.http.get(full, timeout=60)        # auth header only to the CTFd host
            else:
                r = requests.get(full, timeout=60, verify=self.http.verify,
                                 headers={"User-Agent": USER_AGENT})
            r.raise_for_status()
        except requests.RequestException:
            return None
        name = safe_filename(Path(urlparse(full).path).name)
        (dest / name).write_bytes(r.content)
        return name

    @staticmethod
    def _description_images(html):
        """URLs/data-URIs of <img src="..."> in a description, in order, de-duplicated."""
        if not html:
            return []
        seen, out = set(), []
        for src in re.findall(r'(?is)<img[^>]*\bsrc\s*=\s*["\']([^"\']+)["\']', html):
            src = src.strip()
            if src and src not in seen:
                seen.add(src)
                out.append(src)
        return out

    def _save_image(self, src, dest):
        """Save one embedded image (http/relative URL or a data: URI). Returns its filename."""
        if src.lower().startswith("data:"):
            return self._save_data_uri(src, dest)
        return self._download(src, dest)

    @staticmethod
    def _save_data_uri(src, dest):
        import base64
        import mimetypes
        m = re.match(r"(?is)data:([^;,]*)(;base64)?,(.*)", src)
        if not m:
            return None
        mime, is_b64, payload = m.group(1), bool(m.group(2)), m.group(3)
        try:
            from urllib.parse import unquote_to_bytes
            raw = base64.b64decode(payload) if is_b64 else unquote_to_bytes(payload)
        except Exception:
            return None
        ext = mimetypes.guess_extension((mime or "").strip()) or ".img"
        # Pick a non-clashing name: embedded-image.png, embedded-image-2.png, ...
        name = safe_filename(f"embedded-image{ext}")
        stem, suffix = Path(name).stem, Path(name).suffix
        candidate, i = name, 1
        while (dest / candidate).exists():
            i += 1
            candidate = f"{stem}-{i}{suffix}"
        (dest / candidate).write_bytes(raw)
        return candidate
