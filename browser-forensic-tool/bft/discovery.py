"""Find Chrome/Edge installations, profiles and versions under a source tree
(a read-only mounted image, a logical collection, or a single profile)."""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path

from .knowledge import ARTEFACTS, INSTALL_ROOTS, LEGACY_EDGE_ROOTS

PROFILE_MARKERS = ("Preferences", "History", "Bookmarks", "Web Data")


@dataclass
class Profile:
    name: str
    path: Path
    display_name: str = ""


@dataclass
class Installation:
    browser: str            # chrome | edge | chrome-beta | ... | chromium-unknown
    user: str
    user_data: Path
    version: str = "unknown"
    version_source: str = ""
    profiles: list = field(default_factory=list)

    @property
    def label(self) -> str:
        return f"{self.browser} {self.version} ({self.user})"

    @property
    def family(self) -> str:
        return "edge" if self.browser.startswith("edge") else "chrome" if self.browser.startswith("chrome") else "chromium"


def _read_json(path: Path) -> dict:
    try:
        with open(path, "rb") as fh:
            return json.loads(fh.read().decode("utf-8", "replace"))
    except (OSError, ValueError):
        return {}


def detect_version(user_data: Path, profile_dirs: list[Path]) -> tuple[str, str]:
    lv = user_data / "Last Version"
    if lv.is_file():
        try:
            text = open(lv, "rb").read(64).decode("ascii", "ignore").strip()
            if text:
                return text, "Last Version"
        except OSError:
            pass
    ls = _read_json(user_data / "Local State")
    sv = ls.get("user_experience_metrics", {}).get("stability", {}).get("stats_version", "")
    if sv:
        return sv.split("-")[0], "Local State stats_version"
    for p in profile_dirs:
        prefs = _read_json(p / "Preferences")
        v = prefs.get("extensions", {}).get("last_chrome_version", "")
        if v:
            return v, "Preferences extensions.last_chrome_version"
    return "unknown", ""


def is_profile_dir(p: Path) -> bool:
    return p.is_dir() and any((p / m).exists() for m in PROFILE_MARKERS)


def find_profiles(user_data: Path) -> list[Profile]:
    names = _read_json(user_data / "Local State").get("profile", {}).get("info_cache", {})
    out = []
    for child in sorted(user_data.iterdir()) if user_data.is_dir() else []:
        if child.name in ("System Profile",):
            continue
        if is_profile_dir(child):
            out.append(Profile(child.name, child, names.get(child.name, {}).get("name", "")))
    return out


def guess_browser(path: Path) -> str:
    s = path.as_posix().lower()
    for key, roots in INSTALL_ROOTS.items():
        for r in roots:
            if s.endswith(r.lower()) or ("/" + r.lower() + "/") in s + "/":
                return key
    if "microsoft/edge" in s:
        return "edge"
    if "google/chrome" in s:
        return "chrome"
    ls = _read_json(path / "Local State")
    blob = json.dumps(ls)[:200000].lower()
    if "edge" in blob and "msedge" in blob or '"edge' in blob:
        return "edge"
    return "chromium-unknown"


def discover(source: Path, browser_hint: str | None = None) -> list[Installation]:
    source = Path(source)
    installs: list[Installation] = []

    def add(user_data: Path, user: str, browser: str):
        profiles = find_profiles(user_data)
        if not profiles:
            return
        ver, vsrc = detect_version(user_data, [p.path for p in profiles])
        installs.append(Installation(browser_hint or browser, user, user_data, ver, vsrc, profiles))

    # 1. Source is a single profile directory
    if is_profile_dir(source) and not (source / "Local State").exists():
        ver, vsrc = detect_version(source.parent, [source])
        b = browser_hint or guess_browser(source.parent)
        installs.append(Installation(b, "unknown", source.parent, ver, vsrc, [Profile(source.name, source)]))
        return installs
    # 2. Source is a User Data directory
    if (source / "Local State").exists():
        add(source, "unknown", guess_browser(source))
        return installs
    # 3. Source is a volume root, a Users dir, or a single user home
    candidates = []
    if (source / "Users").is_dir():
        candidates = [d for d in sorted((source / "Users").iterdir()) if d.is_dir()]
    elif (source / "AppData").is_dir():
        candidates = [source]
    else:
        candidates = [d for d in sorted(source.iterdir()) if d.is_dir() and (d / "AppData").is_dir()]
    for home in candidates:
        for browser, roots in INSTALL_ROOTS.items():
            for r in roots:
                ud = home / r
                if ud.is_dir():
                    add(ud, home.name, browser)
    return installs


def find_legacy_edge(source: Path) -> list[dict]:
    """Locate Legacy (EdgeHTML) Edge artefacts under a volume root/user homes."""
    source = Path(source)
    homes = []
    if (source / "Users").is_dir():
        homes = [d for d in sorted((source / "Users").iterdir()) if d.is_dir()]
    elif (source / "AppData").is_dir():
        homes = [source]
    found = []
    for home in homes:
        wc = home / LEGACY_EDGE_ROOTS["webcache"]
        pkg = home / LEGACY_EDGE_ROOTS["package"]
        spartan = list(pkg.glob("AC/MicrosoftEdge/User/Default/DataStore/Data/*/*/DBStore/spartan.edb")) if pkg.is_dir() else []
        if wc.is_file() or pkg.is_dir():
            found.append({"user": home.name, "webcache": wc if wc.is_file() else None,
                          "package": pkg if pkg.is_dir() else None, "spartan": spartan})
    return found


def artefact_files(base: Path, artefact: dict, max_files: int = 20000) -> list[Path]:
    """Resolve the files of one artefact under a profile/user-data directory.
    Returns (found_path_pattern, files) for the first candidate path that exists."""
    files: list[Path] = []
    for pattern in artefact["paths"]:
        if artefact["kind"] == "glob":
            parent = base / Path(pattern).parent
            if parent.is_dir():
                pat = Path(pattern).name
                files += [f for f in sorted(parent.iterdir()) if f.is_file() and fnmatch.fnmatch(f.name, pat)]
            continue
        target = base / pattern
        if artefact["kind"] == "file" and target.is_file():
            files.append(target)
            if artefact["id"] not in ("history_journal", "preferences", "bookmarks", "login_data"):
                break
        elif artefact["kind"] == "dir" and target.is_dir():
            for f in sorted(target.rglob("*")):
                if f.is_file():
                    files.append(f)
                    if len(files) >= max_files:
                        break
            break
    return files


def all_profile_artefacts():
    return [a for a in ARTEFACTS if a["scope"] == "profile"]


def all_userdata_artefacts():
    return [a for a in ARTEFACTS if a["scope"] == "userdata"]
