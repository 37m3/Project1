"""Evidence-location knowledge base: where Chrome and Edge keep potential
digital evidence on Windows, and how that changed across versions.

This is the source of the report's comparison table. Paths are relative to
the browser's *profile* directory (e.g. ...\\User Data\\Default) unless the
scope says otherwise. Candidate paths are listed newest-first; the tool records
which one it actually found, which also helps date the browser build.
"""

from __future__ import annotations

# Browser installation roots, relative to a Windows user's home directory.
INSTALL_ROOTS = {
    "chrome": ["AppData/Local/Google/Chrome/User Data"],
    "chrome-beta": ["AppData/Local/Google/Chrome Beta/User Data"],
    "chrome-canary": ["AppData/Local/Google/Chrome SxS/User Data"],
    "edge": ["AppData/Local/Microsoft/Edge/User Data"],
    "edge-beta": ["AppData/Local/Microsoft/Edge Beta/User Data"],
    "edge-dev": ["AppData/Local/Microsoft/Edge Dev/User Data"],
}

LEGACY_EDGE_ROOTS = {
    "webcache": "AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat",
    "package": "AppData/Local/Packages/Microsoft.MicrosoftEdge_8wekyb3d8bbwe",
}

CHROME_DISPLAY = r"%LOCALAPPDATA%\Google\Chrome\User Data\<Profile>"
EDGE_DISPLAY = r"%LOCALAPPDATA%\Microsoft\Edge\User Data\<Profile>"

# kind: file | dir | glob
ARTEFACTS = [
    # ---------------- Browsing history & counts ----------------
    dict(id="history", name="Browsing history, visit counts, downloads, searches", category="History",
         scope="profile", kind="file", paths=["History"], fmt="SQLite",
         tables="urls (visit_count, typed_count, last_visit_time), visits (visit_time, transition, from_visit, "
                "visit_duration), downloads, downloads_url_chains, keyword_search_terms",
         value="Every URL visited with how many times and when; how each visit happened (typed, link, form, "
               "reload); downloads with local path; search terms typed in the omnibox.",
         versions="Same schema family in Chrome and Edge. 'Archived History' was removed around v37. Visits older "
                  "than 90 days are expired. Newer builds add columns (e.g. visited_link_id, app_id).",
         browsers="both", parser="history"),
    dict(id="history_journal", name="History rollback journal / WAL", category="History",
         scope="profile", kind="file", paths=["History-journal", "History-wal"], fmt="SQLite journal/WAL",
         tables="raw page images", value="Older page versions: can hold deleted URLs or earlier visit counts.",
         versions="Chromium uses rollback journal by default; WAL appears in some builds/configs.",
         browsers="both", parser="sqlite_companion"),
    dict(id="visited_links", name="Visited links hash table", category="History",
         scope="profile", kind="file", paths=["Visited Links"], fmt="Binary hash table",
         tables="-", value="Fingerprints of visited URLs (salted); can confirm a known URL was visited even after "
                           "history entries were removed.",
         versions="Present in both; format stable.", browsers="both", parser="presence"),
    dict(id="top_sites", name="Top Sites (most visited)", category="History",
         scope="profile", kind="file", paths=["Top Sites"], fmt="SQLite",
         tables="top_sites (url, url_rank, title); older builds: thumbnails table",
         value="The user's most-visited sites as ranked by the browser.",
         versions="Thumbnails removed in newer builds.", browsers="both", parser="top_sites"),
    dict(id="shortcuts", name="Omnibox shortcuts", category="User input",
         scope="profile", kind="file", paths=["Shortcuts"], fmt="SQLite",
         tables="omni_box_shortcuts (text, url, last_access_time, number_of_hits)",
         value="Exact text the user typed in the address bar and the URL it led to.",
         versions="Both.", browsers="both", parser="shortcuts"),
    dict(id="network_action_predictor", name="Network action predictor", category="User input",
         scope="profile", kind="file", paths=["Network Action Predictor"], fmt="SQLite",
         tables="network_action_predictor (user_text, url, number_of_hits, number_of_misses)",
         value="Typed prefixes mapped to URLs; survives some history clearing.",
         versions="Both.", browsers="both", parser="predictor"),
    # ---------------- Cache ----------------
    dict(id="cache", name="HTTP cache", category="Cache",
         scope="profile", kind="dir", paths=["Cache/Cache_Data", "Cache"], fmt="Blockfile (index, data_0-3, f_*) "
         "or Simple cache (*_0)", tables="-",
         value="Copies of pages, images and scripts fetched; URLs and server timestamps of resources.",
         versions="Older builds: files directly in Cache\\. Newer builds (from about 2021) use Cache\\Cache_Data. Keys are "
                  "double-keyed (_dk_ prefix, partitioned by top-frame site) since ~v86.", browsers="both", parser="cache"),
    dict(id="code_cache", name="Code cache (JS/WASM)", category="Cache",
         scope="profile", kind="dir", paths=["Code Cache"], fmt="Simple cache", tables="-",
         value="URLs of scripts that executed, implying pages that were rendered.",
         versions="Added ~v66.", browsers="both", parser="cache"),
    # ---------------- Cookies / credentials / autofill ----------------
    dict(id="cookies", name="Cookies", category="Cookies & credentials",
         scope="profile", kind="file", paths=["Network/Cookies", "Cookies"], fmt="SQLite",
         tables="cookies (host_key, name, creation_utc, last_access_utc, expires_utc, encrypted_value)",
         value="Sites the user interacted with, logged-in sessions, first/last access times.",
         versions="Moved to Network\\Cookies at v96. Values DPAPI-encrypted (v10) since v80 with key in Local "
                  "State; app-bound encryption (v20) since Chrome v127, which blocks offline decryption.",
         browsers="both", parser="cookies"),
    dict(id="login_data", name="Saved logins", category="Cookies & credentials",
         scope="profile", kind="file", paths=["Login Data", "Login Data For Account"], fmt="SQLite",
         tables="logins (origin_url, username_value, date_created, date_last_used, times_used)",
         value="Accounts (usernames) the user saved for each site and how often they were used.",
         versions="'Login Data For Account' added for account-scoped storage in newer builds.",
         browsers="both", parser="logins"),
    dict(id="web_data", name="Autofill / form data", category="User input",
         scope="profile", kind="file", paths=["Web Data"], fmt="SQLite",
         tables="autofill (name, value, count, date_created, date_last_used), keywords, credit_cards, addresses",
         value="Values the user typed into web forms (names, emails, search boxes) with counts and dates.",
         versions="Address tables renamed several times (autofill_profiles -> local_addresses).",
         browsers="both", parser="web_data"),
    # ---------------- Sessions ----------------
    dict(id="sessions", name="Current/last session and tabs", category="Sessions",
         scope="profile", kind="glob",
         paths=["Sessions/Session_*", "Sessions/Tabs_*", "Current Session", "Current Tabs", "Last Session",
                "Last Tabs"],
         fmt="SNSS", tables="-",
         value="Tabs/windows open at the time, including back/forward navigation stacks.",
         versions="Before ~v86: Current/Last Session & Tabs files. From v86: Sessions\\Session_<time> and "
                  "Tabs_<time>.", browsers="both", parser="sessions"),
    # ---------------- Configuration / account ----------------
    dict(id="preferences", name="Preferences", category="Configuration",
         scope="profile", kind="file", paths=["Preferences", "Secure Preferences"], fmt="JSON",
         tables="-", value="Signed-in account, download directory, last clear-browsing-data time, "
                           "site permissions, installed extensions.",
         versions="Both; Edge adds Edge-specific keys.", browsers="both", parser="preferences"),
    dict(id="bookmarks", name="Bookmarks / Favorites", category="Configuration",
         scope="profile", kind="file", paths=["Bookmarks", "Bookmarks.bak"], fmt="JSON",
         tables="-", value="Saved sites with date added; .bak may hold removed bookmarks.",
         versions="Both. Edge calls them Favorites.", browsers="both", parser="bookmarks"),
    dict(id="favicons", name="Favicons", category="History",
         scope="profile", kind="file", paths=["Favicons"], fmt="SQLite",
         tables="icon_mapping (page_url), favicon_bitmaps (last_updated)",
         value="Page URLs often survive here after history is cleared.",
         versions="Both.", browsers="both", parser="favicons"),
    dict(id="extensions", name="Installed extensions", category="Configuration",
         scope="profile", kind="dir", paths=["Extensions"], fmt="Folders with manifest.json",
         tables="-", value="Extensions (e.g. VPNs, privacy tools) that may explain or hide activity.",
         versions="Both; Edge also installs from the Edge Add-ons store.", browsers="both", parser="extensions"),
    # ---------------- Web storage ----------------
    dict(id="local_storage", name="Local Storage", category="Web storage",
         scope="profile", kind="dir", paths=["Local Storage/leveldb"], fmt="LevelDB",
         tables="-", value="Per-site stored data (origins visited, app state, sometimes message drafts).",
         versions="LevelDB since ~v61 (SQLite before).", browsers="both", parser="leveldb_origins"),
    dict(id="session_storage", name="Session Storage", category="Web storage",
         scope="profile", kind="dir", paths=["Session Storage"], fmt="LevelDB",
         tables="-", value="Per-tab storage of recently open sites.", versions="Both.",
         browsers="both", parser="leveldb_origins"),
    dict(id="indexeddb", name="IndexedDB", category="Web storage",
         scope="profile", kind="dir", paths=["IndexedDB"], fmt="LevelDB/blob dirs",
         tables="-", value="Offline data of web apps (webmail, chat, docs).", versions="Both.",
         browsers="both", parser="indexeddb"),
    # ---------------- Edge-specific ----------------
    dict(id="edge_collections", name="Collections", category="Edge-specific",
         scope="profile", kind="file", paths=["Collections/collectionsSQLite"], fmt="SQLite",
         tables="collections, items", value="Pages, notes and images the user deliberately saved into Collections.",
         versions="Edge 79+ only (no Chrome equivalent).", browsers="edge", parser="generic_sqlite"),
    # ---------------- User Data level ----------------
    dict(id="local_state", name="Local State", category="Configuration",
         scope="userdata", kind="file", paths=["Local State"], fmt="JSON",
         tables="-", value="List of profiles and their names, OS-crypt key for cookies/passwords, browser build.",
         versions="'app_bound_encrypted_key' appears with app-bound encryption (Chrome v127+).",
         browsers="both", parser="local_state"),
    dict(id="last_version", name="Last Version", category="Configuration",
         scope="userdata", kind="file", paths=["Last Version"], fmt="Text",
         tables="-", value="Exact browser build last run, key for interpreting all other artefacts.",
         versions="Both.", browsers="both", parser="presence"),
]

# Locations outside the profile tree (reported in the comparison table; the
# tool handles them in the memory/image/legacy modules).
SYSTEM_LOCATIONS = [
    dict(id="ram", name="Process memory (RAM)", category="Volatile",
         chrome="chrome.exe processes (browser, renderer, GPU, network service)",
         edge="msedge.exe processes (browser, renderer, GPU, network service)",
         fmt="Memory dump (raw/.mem/.vmem)",
         value="URLs, page text, form input, Incognito/InPrivate activity that never touches disk.",
         versions="Site isolation (v67+) splits each site into its own renderer, which helps attribute URLs to "
                  "processes."),
    dict(id="pagefile", name="pagefile.sys / hiberfil.sys / swapfile.sys", category="Volatile on disk",
         chrome=r"C:\pagefile.sys, C:\hiberfil.sys", edge=r"C:\pagefile.sys, C:\hiberfil.sys",
         fmt="Paged/compressed memory", value="Paged-out browser memory, including private-mode data.",
         versions="Win10+ compresses memory; hiberfil needs decompression."),
    dict(id="slack", name="File slack of browser files", category="Slack / unallocated",
         chrome="Slack after the logical end of History, Cookies, Cache data files, etc.",
         edge="Same files under the Edge profile",
         fmt="Raw cluster bytes", value="Fragments of earlier, larger versions of the file (e.g. URLs from "
                                        "before history was cleared).",
         versions="Independent of browser version; depends on NTFS cluster size (usually 4 KiB)."),
    dict(id="sqlite_free", name="SQLite free pages / freeblocks", category="Slack / unallocated",
         chrome="Inside History, Cookies, Web Data...", edge="Same files under the Edge profile",
         fmt="SQLite free-list", value="Deleted records (URLs, visit counts) until the database is vacuumed.",
         versions="Chromium does not enable secure_delete for History by default, so deleted rows often "
                  "persist until vacuum."),
    dict(id="legacy_edge_webcache", name="Legacy Edge (EdgeHTML) history/cache/cookies index", category="Legacy Edge",
         chrome="n/a", edge=r"%LOCALAPPDATA%\Microsoft\Windows\WebCache\WebCacheV01.dat",
         fmt="ESE (JET Blue) database", value="Legacy Edge 20-44 / IE history with AccessCount and timestamps.",
         versions="Edge Legacy (Windows 10 2015-2021). Replaced by Chromium Edge 79+."),
    dict(id="legacy_edge_spartan", name="Legacy Edge favorites & settings", category="Legacy Edge",
         chrome="n/a",
         edge=r"%LOCALAPPDATA%\Packages\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\AC\MicrosoftEdge\User\Default"
              r"\DataStore\Data\nouser1\<GUID>\DBStore\spartan.edb",
         fmt="ESE", value="Favorites, reading list, top sites of Legacy Edge.", versions="Edge Legacy only."),
]


def artefact_by_id(aid: str) -> dict:
    for a in ARTEFACTS:
        if a["id"] == aid:
            return a
    raise KeyError(aid)


def comparison_rows() -> list[dict]:
    """Rows of the Chrome vs Edge evidence-location table."""
    rows = []
    for a in ARTEFACTS:
        base = CHROME_DISPLAY if a["scope"] == "profile" else CHROME_DISPLAY.replace(r"\<Profile>", "")
        ebase = EDGE_DISPLAY if a["scope"] == "profile" else EDGE_DISPLAY.replace(r"\<Profile>", "")
        paths = " | ".join(p.replace("/", "\\") for p in a["paths"])
        rows.append({
            "Category": a["category"], "Artefact": a["name"],
            "Chrome location": "n/a (no equivalent)" if a["browsers"] == "edge" else f"{base}\\{paths}",
            "Edge location": "n/a" if a["browsers"] == "chrome" else f"{ebase}\\{paths}",
            "Format": a["fmt"], "Key tables / fields": a["tables"], "Evidential value": a["value"],
            "Version differences": a["versions"],
        })
    for s in SYSTEM_LOCATIONS:
        rows.append({
            "Category": s["category"], "Artefact": s["name"], "Chrome location": s["chrome"],
            "Edge location": s["edge"], "Format": s["fmt"], "Key tables / fields": "-",
            "Evidential value": s["value"], "Version differences": s["versions"],
        })
    return rows
