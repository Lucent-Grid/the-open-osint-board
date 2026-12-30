"""The Windows app: TOOB in its own window, and what a program without a console needs.

The window shows the same pages as a browser, using the Edge component built into
Windows 10 and 11 (WebView2). If that is missing, TOOB opens in the browser instead.
"""
import atexit, collections, ctypes, itertools, json, logging, logging.handlers, os, re, sys, threading, time

WINDOWS = sys.platform == "win32"
FROZEN = bool(getattr(sys, "frozen", False))
CONSOLE_FLAGS = {"--no-browser", "--open-browser", "--create-admin", "--export-library", "--help", "-h"}
_own_console = False
window = None


# ── Console, only when a command needs one ────────────────────────────────────
def prepare(argv=None):
    """TOOB.exe has no console. Commands that print or ask something get one."""
    argv = sys.argv[1:] if argv is None else argv
    if sys.stdout is not None and sys.stderr is not None:
        return
    if WINDOWS and any(a.split("=")[0] in CONSOLE_FLAGS for a in argv):
        open_console()
        if "--no-browser" not in argv and "--open-browser" not in argv:
            atexit.register(lambda: _pause("\nPress Enter to close..."))
    quiet = None
    for name in ("stdout", "stderr"):
        if getattr(sys, name) is None:
            quiet = quiet or open(os.devnull, "w", encoding="utf-8")
            setattr(sys, name, quiet)

def open_console():
    global _own_console
    if _own_console or not WINDOWS or not ctypes.windll.kernel32.AllocConsole():
        return
    _own_console = True
    ctypes.windll.kernel32.SetConsoleTitleW("TOOB")
    sys.stdout = sys.stderr = open("CONOUT$", "w", encoding="utf-8", errors="replace", buffering=1)
    ctypes.windll.kernel32.SetConsoleOutputCP(65001)
    sys.stdin = open("CONIN$", "r")

def _pause(text):
    try:
        input(text)
    except (EOFError, OSError, RuntimeError):
        pass

def ask(text, default=True):
    """Yes or no: a message box in the app, a question in a console."""
    if WINDOWS and FROZEN and not _own_console:
        return ctypes.windll.user32.MessageBoxW(None, text, "TOOB", 0x4 | 0x20 | 0x10000) == 6       # Yes/No, question mark, in front
    try:
        return (input(f"  {text} [Y/n] ").strip().lower() or ("y" if default else "n")) in ("y", "yes")
    except (EOFError, OSError):
        return False

def tell(text):
    if WINDOWS and FROZEN and not _own_console:
        ctypes.windll.user32.MessageBoxW(None, text, "TOOB", 0x40 | 0x10000)
    else:
        print("  " + text.replace("\n", "\n  "))


# ── Server log: kept in memory for the Settings page, and in a file ───────────
class ServerLog(logging.Handler):
    """The last lines of the log. Keys and passwords from config.json are masked."""
    def __init__(self, config, size=4000):
        super().__init__(logging.INFO)
        self.config, self.lines, self.number = config, collections.deque(maxlen=size), itertools.count(1)

    def secrets(self):
        out = []
        for k, v in list(self.config.items()):
            if isinstance(v, dict):
                out += [str(x) for x in v.values()]
            elif re.search(r"KEY|SECRET|TOKEN|PASS", k):
                out.append(str(v))
        return [s for s in out if len(s) >= 8]

    def clean(self, text):
        for s in self.secrets():
            text = text.replace(s, "•••")
        return text

    def emit(self, record):
        try:
            text = record.getMessage()
            if record.exc_info:
                text += "\n" + logging.Formatter().formatException(record.exc_info)
            self.lines.append((next(self.number), record.created, record.levelname, self.clean(text)[:4000]))
        except Exception:
            pass                                    # logging must never stop the server

    def after(self, n, limit=4000):
        return [x for x in list(self.lines) if x[0] > n][-limit:]

def start_log(folder, config):
    memory = ServerLog(config)
    root = logging.getLogger()
    root.addHandler(memory)
    try:
        f = logging.handlers.RotatingFileHandler(folder / "toob.log", maxBytes=2_000_000, backupCount=2, encoding="utf-8", delay=True)
        plain = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
        f.format = lambda record: memory.clean(plain.format(record))
        root.addHandler(f)
    except OSError:
        pass
    return memory


# ── Window ────────────────────────────────────────────────────────────────────
class Bridge:
    """The only thing the page can ask of the window."""
    def __init__(self):
        self._full, self._was_max, self._size = False, False, {}

    def fullscreen(self, on):
        if window and bool(on) != self._full:
            if on:
                self._was_max = self._size.get("max")
            self._full = bool(on)
            window.toggle_fullscreen()
            if not on and self._was_max:            # pywebview comes back as a normal window
                window.maximize()

def _has_dotnet():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full") as k:
            return winreg.QueryValueEx(k, "Release")[0] >= 461808
    except OSError:
        return False

def engine():
    """pywebview with the modern Edge engine, or None."""
    try:
        if WINDOWS and not _has_dotnet():               # loading it anyway could freeze the program
            raise RuntimeError("Microsoft .NET Framework 4.7.2 is missing")
        import webview
        if WINDOWS:
            from webview.platforms import winforms
            if winforms.renderer != "edgechromium":     # it would fall back to Internet Explorer
                logging.getLogger("toob").warning("[window] Microsoft Edge WebView2 is not installed, using the browser instead")
                return None
        return webview
    except Exception as e:
        logging.getLogger("toob").warning(f"[window] Not available ({type(e).__name__}: {e}), using the browser instead")
        return None

def show_window():
    """Bring the running app to the front. Used when TOOB.exe is started again."""
    if not window:
        return False
    try:
        if WINDOWS:
            handle = window.native.Handle.ToInt32()
            if ctypes.windll.user32.IsIconic(handle):
                ctypes.windll.user32.ShowWindow(handle, 9)      # back to the size it had, maximised or not
        window.on_top = True
        window.on_top = False
        return True
    except Exception:
        return False

def run_window(url, folder, may_close, fallback, load=None, patience=25):
    """Blocks until the window is closed. If no page appears in it, `fallback`
    opens the browser: once, also when Windows gets stuck loading the parts."""
    global window
    loaded, once = threading.Event(), threading.Lock()

    def give_up(why=""):
        if once.acquire(blocking=False):
            if why:
                logging.getLogger("toob").warning(f"[window] {why}, opening the browser")
            fallback()
    def watch():
        if not loaded.wait(patience):
            give_up("The window did not appear in time")
    threading.Thread(target=watch, daemon=True).start()

    webview = (load or engine)()
    if not webview or once.locked():
        loaded.set()
        give_up()
        return False
    saved = folder / "window.json"
    try:
        s = json.loads(saved.read_text())
        width, height, big = min(max(int(s["w"]), 900), 6000), min(max(int(s["h"]), 600), 4000), bool(s["max"])
    except (OSError, ValueError, KeyError, TypeError):
        width, height, big = 1440, 900, True
    webview.settings["ALLOW_DOWNLOADS"] = True
    webview.settings["ALLOW_FILE_URLS"] = False
    webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
    size = {"w": width, "h": height, "max": big}
    bridge = Bridge()
    bridge._size = size
    try:
        window = webview.create_window("The Open OSINT Board", url, js_api=bridge, width=width, height=height, min_size=(900, 600), maximized=big, background_color="#0B1022", text_select=True, zoomable=True)
    except Exception as e:
        loaded.set()
        give_up(f"{type(e).__name__}: {e}")
        return False

    def on_loaded():
        first = not loaded.is_set()
        loaded.set()
        if first:
            logging.getLogger("toob").info("[window] Open")
        if first and WINDOWS:
            _browser_habits()
    def on_resized(w, h):
        if not size["max"] and not bridge._full:
            size.update(w=int(w), h=int(h))
    def on_closing():
        if not may_close():
            return False
        try:
            saved.write_text(json.dumps(size))
        except OSError:
            pass
        return None
    window.events.loaded += on_loaded
    window.events.resized += on_resized
    def on_maximized():
        if not bridge._full:
            size.update(max=True)
    def on_restored():
        if not bridge._full:
            size.update(max=False)
    window.events.maximized += on_maximized
    window.events.restored += on_restored
    window.events.closing += on_closing

    try:
        webview.start(gui="edgechromium" if WINDOWS else None, private_mode=False, storage_path=str(folder / "window"))
    except Exception as e:
        shown = loaded.is_set()
        loaded.set()
        if not shown:
            give_up(f"{type(e).__name__}: {e}")
        return shown
    finally:
        window = None
        loaded.set()
    return not once.locked()                        # if the browser took over, TOOB keeps running for it

def _browser_habits():
    """Right-click to copy, Ctrl+F and F5, which pywebview switches off."""
    try:
        from System import Action
        form = window.native
        def apply():
            s = form.browser.webview.CoreWebView2.Settings
            s.AreDefaultContextMenusEnabled = True
            s.AreBrowserAcceleratorKeysEnabled = True
        form.Invoke(Action(apply))
    except Exception as e:
        logging.getLogger("toob").info(f"[window] Right-click menu not available: {type(e).__name__}")

def scan_warning(db):
    """Asked when the window is closed while nmap is at work."""
    try:
        busy = db.one("SELECT COUNT(*) n FROM scan_jobs WHERE status='Running'")["n"]
    except Exception:
        busy = 0
    return not busy or ask("A network scan is still running. Stop it and close TOOB?")

def wait_for(port, seconds=20):
    import socket
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        with socket.socket() as s:
            s.settimeout(1)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(.1)
    return False
