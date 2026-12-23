"""Upload a local folder to a remote directory over SSH.

Connect the proxy yourself at the system level (VPN or a tool that routes
all traffic). This script opens a normal SSH connection and uploads.

  1. Connect to the server over SSH and authenticate.
  2. Upload every file and subfolder under the local directory.
     A file that already exists at the destination is skipped.
     Finished files are recorded in upload_progress.txt. If the connection
     drops, run the same command again and the upload continues from the
     first file that did not finish.
     Several files are uploaded at the same time. Use --workers to change
     how many.

Put server details in settings.local.py, which stays on this computer and is
not committed. Command-line flags override those values.
Leave the password blank to be prompted when the script runs.

Examples:
  python upload_via_ssh.py
  python upload_via_ssh.py --local D:\\site --remote /var/www/html
"""

from __future__ import annotations

import argparse
import getpass
import importlib.util
import os
import posixpath
import queue
import stat
import sys
import threading
import time
from pathlib import Path

import paramiko


# ---------------------------------------------------------------------------
# SETTINGS — leave these blank in the committed script.
# Put real values in settings.local.py. Command-line flags override them.
# Leave the password blank to be prompted (it is not printed).
# ---------------------------------------------------------------------------
SETTINGS = {
    "ssh": {
        "host": "",                # server IP or hostname
        "port": 22,
        "username": "",
        "password": "",
    },
    "local_dir": "",               # folder on this computer to upload
    "remote_dir": "",              # destination directory on the server
}

CONNECT_TIMEOUT = 30
DEFAULT_WORKERS = 4
MAX_WORKERS = 16
PROGRESS_FILE = Path(__file__).resolve().parent / "upload_progress.txt"
LOCAL_SETTINGS_FILE = Path(__file__).resolve().parent / "settings.local.py"


def apply_local_settings() -> None:
    """Load machine-specific settings that must not be committed."""
    if not LOCAL_SETTINGS_FILE.is_file():
        return
    spec = importlib.util.spec_from_file_location("settings_local", LOCAL_SETTINGS_FILE)
    if spec is None or spec.loader is None:
        raise SystemExit(f"Could not read {LOCAL_SETTINGS_FILE}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    local = getattr(module, "SETTINGS", None)
    if not isinstance(local, dict):
        raise SystemExit(f"{LOCAL_SETTINGS_FILE} must define a SETTINGS dictionary.")
    ssh = local.get("ssh")
    if isinstance(ssh, dict):
        SETTINGS["ssh"].update(ssh)
    for key in ("local_dir", "remote_dir"):
        if key in local:
            SETTINGS[key] = local[key]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Upload a local folder to a server over SSH."
    )
    parser.add_argument("--local", help="Local folder to upload")
    parser.add_argument("--remote", help="Destination directory on the server")
    parser.add_argument("--host", help="SSH server IP or hostname")
    parser.add_argument("--port", type=int, help="SSH port (default 22)")
    parser.add_argument("--username", help="SSH username")
    parser.add_argument(
        "--password",
        help="SSH password. Prefer leaving this unset so you are prompted.",
    )
    parser.add_argument(
        "--accept-new-host-key",
        action="store_true",
        help="Trust and save an unseen SSH host key without asking",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="List what would be uploaded without connecting",
    )
    parser.add_argument(
        "--workers",
        type=int,
        help=f"Files to upload at the same time (default {DEFAULT_WORKERS}, max {MAX_WORKERS})",
    )
    return parser.parse_args()


def resolve_settings(args: argparse.Namespace) -> dict:
    ssh = dict(SETTINGS["ssh"])

    if args.host:
        ssh["host"] = args.host
    if args.port:
        ssh["port"] = args.port
    if args.username:
        ssh["username"] = args.username
    if args.password is not None:
        ssh["password"] = args.password

    settings = {
        "ssh": ssh,
        "local_dir": args.local or SETTINGS["local_dir"],
        "remote_dir": args.remote or SETTINGS["remote_dir"],
        "accept_new_host_key": args.accept_new_host_key,
        "dry_run": args.dry_run,
        "workers": args.workers if args.workers is not None else DEFAULT_WORKERS,
    }
    if settings["workers"] < 1 or settings["workers"] > MAX_WORKERS:
        raise SystemExit(f"--workers must be between 1 and {MAX_WORKERS}.")
    _require(settings)
    if not settings["dry_run"]:
        _prompt_secrets(settings)
    return settings


def _require(settings: dict) -> None:
    missing = []
    if not str(settings["ssh"]["host"]).strip():
        missing.append("SSH host")
    if not str(settings["ssh"]["username"]).strip():
        missing.append("SSH username")
    if not str(settings["local_dir"]).strip():
        missing.append("local folder")
    if not str(settings["remote_dir"]).strip():
        missing.append("remote directory")
    if missing:
        joined = ", ".join(missing)
        raise SystemExit(
            f"Missing {joined}. Set them in SETTINGS at the top of this script "
            "or pass them as flags. Run with --help for the flag list."
        )

    local = Path(settings["local_dir"]).expanduser()
    if not local.is_dir():
        raise SystemExit(f"Local folder does not exist or is not a directory: {local}")
    settings["local_dir"] = local

    remote = settings["remote_dir"].replace("\\", "/").rstrip("/")
    if not remote.startswith("/"):
        raise SystemExit(
            f"Remote directory must be an absolute path, for example /var/www/html. Got: {remote!r}"
        )
    settings["remote_dir"] = remote


def _prompt_secrets(settings: dict) -> None:
    ssh = settings["ssh"]

    if not ssh["password"]:
        ssh["password"] = getpass.getpass(
            f"SSH password for {ssh['username']}@{ssh['host']}: "
        )
    if not ssh["password"]:
        raise SystemExit("SSH password is empty.")


def known_hosts_path() -> Path:
    path = Path.home() / ".ssh" / "known_hosts"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


class AskHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    """Ask before trusting a host key, then save it to known_hosts."""

    def __init__(self, accept: bool, hosts_file: Path) -> None:
        self.accept = accept
        self.hosts_file = hosts_file

    def missing_host_key(self, client: paramiko.SSHClient, hostname: str, key: paramiko.PKey) -> None:
        fingerprint = ":".join(f"{byte:02x}" for byte in key.get_fingerprint())
        print(f"The SSH host key for {hostname} is not in {self.hosts_file}.")
        print(f"  {key.get_name()} fingerprint: {fingerprint}")
        if self.accept:
            print("Trusting it because --accept-new-host-key was set.")
        elif not sys.stdin.isatty():
            raise paramiko.SSHException(
                "Unseen host key. Re-run in a terminal to confirm it, "
                "or pass --accept-new-host-key."
            )
        else:
            answer = input("Trust this host and continue? [y/N]: ").strip().lower()
            if answer not in {"y", "yes"}:
                raise paramiko.SSHException("Host key rejected.")

        client.get_host_keys().add(hostname, key.get_name(), key)
        client.save_host_keys(str(self.hosts_file))
        print(f"Saved host key to {self.hosts_file}")


def connect_ssh(settings: dict) -> paramiko.SSHClient:
    ssh = settings["ssh"]
    hosts_file = known_hosts_path()
    print(f"[1/2] Connecting SSH to {ssh['username']}@{ssh['host']}:{ssh['port']} ...")

    client = paramiko.SSHClient()
    if hosts_file.exists():
        client.load_host_keys(str(hosts_file))
    client.set_missing_host_key_policy(
        AskHostKeyPolicy(settings["accept_new_host_key"], hosts_file)
    )
    try:
        client.connect(
            hostname=ssh["host"],
            port=int(ssh["port"]),
            username=ssh["username"],
            password=ssh["password"],
            timeout=CONNECT_TIMEOUT,
            banner_timeout=CONNECT_TIMEOUT,
            auth_timeout=CONNECT_TIMEOUT,
            look_for_keys=False,
            allow_agent=False,
        )
    except Exception:
        client.close()
        raise
    print("[1/2] SSH authenticated.")
    return client


def ensure_remote_dir(
    sftp: paramiko.SFTPClient,
    remote_dir: str,
    known: set[str] | None = None,
) -> None:
    remote_dir = posixpath.normpath(remote_dir)
    if known is not None and remote_dir in known:
        return
    is_abs = remote_dir.startswith("/")
    parts = [part for part in remote_dir.split("/") if part]
    current = "/" if is_abs else ""
    for part in parts:
        current = posixpath.join(current, part)
        if known is not None and current in known:
            continue
        try:
            attrs = sftp.stat(current)
        except FileNotFoundError:
            sftp.mkdir(current)
            if known is not None:
                known.add(current)
            continue
        except OSError as exc:
            if getattr(exc, "errno", None) in {2, None} and "no such file" in str(exc).lower():
                sftp.mkdir(current)
                if known is not None:
                    known.add(current)
                continue
            raise
        if not _is_dir(attrs):
            raise SystemExit(f"Remote path exists and is not a directory: {current}")
        if known is not None:
            known.add(current)


def _is_dir(attrs: paramiko.SFTPAttributes) -> bool:
    return attrs.st_mode is not None and stat.S_ISDIR(attrs.st_mode)


def _missing_remote(exc: OSError) -> bool:
    return isinstance(exc, FileNotFoundError) or getattr(exc, "errno", None) == 2 or "no such file" in str(exc).lower()


def remote_listing(
    sftp: paramiko.SFTPClient,
    remote_dir: str,
    cache: dict[str, dict[str, paramiko.SFTPAttributes]],
) -> dict[str, paramiko.SFTPAttributes]:
    """List a remote folder once and reuse that listing for its files."""
    if remote_dir not in cache:
        try:
            cache[remote_dir] = {item.filename: item for item in sftp.listdir_attr(remote_dir)}
        except OSError as exc:
            if _missing_remote(exc):
                cache[remote_dir] = {}
            else:
                raise
    return cache[remote_dir]


def iter_upload_plan(local_root: Path, remote_root: str):
    """Yield (local_path, remote_path, is_dir) for every folder and file."""
    yield local_root, remote_root, True
    for dirpath, dirnames, filenames in os.walk(local_root):
        current = Path(dirpath)
        # Skip symlink directories so a link cycle cannot recurse forever.
        kept = []
        for name in dirnames:
            if (current / name).is_symlink():
                print(f"Skipping symlink: {current / name}")
            else:
                kept.append(name)
        dirnames[:] = kept
        rel_dir = current.relative_to(local_root).as_posix()
        remote_dir = remote_root if rel_dir == "." else posixpath.join(remote_root, rel_dir)

        for name in sorted(dirnames):
            local_path = current / name
            yield local_path, posixpath.join(remote_dir, name), True

        for name in sorted(filenames):
            local_path = current / name
            if local_path.is_symlink():
                print(f"Skipping symlink: {local_path}")
                continue
            yield local_path, posixpath.join(remote_dir, name), False


def _enable_windows_ansi() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        return


def _bar(percent: float, width: int = 28) -> str:
    filled = int(round(width * max(0.0, min(percent, 100.0)) / 100.0))
    return "[" + "#" * filled + "-" * (width - filled) + "]"


class StatusBoard:
    """One live summary of overall progress and the files now uploading."""

    def __init__(self, total_files: int) -> None:
        self.total = total_files
        self.completed = 0
        self.uploaded = 0
        self.skipped = 0
        self.resumed = 0
        self.active: dict[str, dict] = {}
        self.lock = threading.Lock()
        self.live = sys.stdout.isatty()
        self.drawn_lines = 0
        self.last_draw = 0.0
        self.last_plain = 0.0
        if self.live:
            _enable_windows_ansi()

    def add_resumed(self, count: int) -> None:
        with self.lock:
            self.resumed = count
            self.completed = count
            self._draw(force=count == self.total or count % 5000 == 0)

    def start_file(self, key: str, name: str, size: int) -> None:
        with self.lock:
            self.active[key] = {"name": name, "sent": 0, "size": size}
            self._draw(force=True)

    def update_file(self, key: str, sent: int, size: int) -> None:
        with self.lock:
            current = self.active.get(key)
            if current is None:
                return
            current["sent"] = sent
            current["size"] = size or current["size"]
            self._draw()

    def finish_file(self, key: str, uploaded: bool) -> None:
        with self.lock:
            self.active.pop(key, None)
            self.completed += 1
            if uploaded:
                self.uploaded += 1
            else:
                self.skipped += 1
            self._draw(force=True)

    def close(self) -> None:
        with self.lock:
            self._draw(force=True)
            if self.live and self.drawn_lines:
                print()

    def _snapshot(self) -> list[str]:
        percent = (100.0 * self.completed / self.total) if self.total else 100.0
        lines = [
            f"Files  {self.completed} / {self.total}   {percent:5.1f}%  {_bar(percent)}",
            (
                f"Done   uploaded {self.uploaded}   "
                f"skipped existing {self.skipped}   "
                f"already finished {self.resumed}"
            ),
            f"Now    {len(self.active)} file(s) uploading",
        ]
        for item in self.active.values():
            size = item["size"]
            sent = item["sent"]
            file_pct = (100.0 * sent / size) if size else 100.0
            name = item["name"]
            if len(name) > 42:
                name = name[:39] + "..."
            lines.append(
                f"  {name:<42} {file_pct:5.1f}%  {_format_bytes(sent)} / {_format_bytes(size)}"
            )
        return lines

    def _draw(self, force: bool = False) -> None:
        now = time.monotonic()
        if self.live:
            if not force and now - self.last_draw < 0.25:
                return
            self.last_draw = now
            lines = self._snapshot()
            if self.drawn_lines:
                sys.stdout.write(f"\x1b[{self.drawn_lines}A")
            for line in lines:
                sys.stdout.write("\x1b[2K" + line + "\n")
            extra = self.drawn_lines - len(lines)
            for _ in range(max(extra, 0)):
                sys.stdout.write("\x1b[2K\n")
            if extra > 0:
                sys.stdout.write(f"\x1b[{extra}A")
            sys.stdout.flush()
            self.drawn_lines = len(lines)
            return
        if not force and now - self.last_plain < 5:
            return
        self.last_plain = now
        print(self._snapshot()[0], flush=True)


class ProgressLog:
    """Append-only record of files that finished uploading.

    A file is marked started before the transfer and done only after it
    succeeds. A started file with no done line was interrupted, so the next
    run uploads it again instead of keeping a partial copy.
    """

    def __init__(self, path: Path, host: str, port: int, remote_dir: str, local_dir: Path) -> None:
        self.path = path
        self.host = host
        self.port = int(port)
        self.remote_dir = remote_dir
        self.local_dir = str(local_dir.resolve())
        self.done: set[str] = set()
        self.started: set[str] = set()
        self._fh = None
        self._pending_flush = 0
        self._lock = threading.Lock()
        self._load()

    def _header_lines(self) -> list[str]:
        return [
            "# upload-progress v1",
            f"# host={self.host}",
            f"# port={self.port}",
            f"# remote={self.remote_dir}",
            f"# local={self.local_dir}",
        ]

    def _load(self) -> None:
        if not self.path.exists() or self.path.stat().st_size == 0:
            self.path.write_text("\n".join(self._header_lines()) + "\n", encoding="utf-8")
        else:
            lines = self.path.read_text(encoding="utf-8").splitlines()
            self._check_header(lines)
            for line in lines:
                if line.startswith("done "):
                    rel = line[5:]
                    self.started.discard(rel)
                    self.done.add(rel)
                elif line.startswith("started "):
                    rel = line[8:]
                    if rel not in self.done:
                        self.started.add(rel)
        self._fh = self.path.open("a", encoding="utf-8", newline="\n")

    def _check_header(self, lines: list[str]) -> None:
        expected = {
            "host": self.host,
            "port": str(self.port),
            "remote": self.remote_dir,
            "local": self.local_dir,
        }
        found = {}
        for line in lines:
            if not line.startswith("# ") or "=" not in line:
                continue
            key, value = line[2:].split("=", 1)
            if key in expected:
                found[key] = value
        if found != expected:
            other_local = found.get("local", "unknown folder")
            other_host = found.get("host", "unknown host")
            other_remote = found.get("remote", "unknown path")
            raise SystemExit(
                f"{self.path} belongs to another upload: "
                f"{other_local} -> {other_host}:{other_remote}. "
                "Delete that file to start this upload fresh."
            )

    def _write(self, line: str, durable: bool = True) -> None:
        if self._fh is None:
            raise RuntimeError("Progress file is closed.")
        self._fh.write(line + "\n")
        self._fh.flush()
        if durable:
            os.fsync(self._fh.fileno())
        else:
            self._pending_flush += 1
            if self._pending_flush >= 100:
                os.fsync(self._fh.fileno())
                self._pending_flush = 0

    def mark_started(self, rel: str) -> None:
        with self._lock:
            if rel in self.started or rel in self.done:
                return
            self._write(f"started {rel}")
            self.started.add(rel)

    def mark_done(self, rel: str, durable: bool = True) -> None:
        with self._lock:
            if rel in self.done:
                return
            self._write(f"done {rel}", durable=durable)
            self.done.add(rel)
            self.started.discard(rel)

    def was_started(self, rel: str) -> bool:
        with self._lock:
            return rel in self.started

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                if self._pending_flush:
                    self._fh.flush()
                    os.fsync(self._fh.fileno())
                    self._pending_flush = 0
                self._fh.close()
                self._fh = None

    def finish(self) -> None:
        """Drop the log after every file has been handled."""
        self.close()
        self.path.unlink(missing_ok=True)


def _format_bytes(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"


def _open_worker_channels(client: paramiko.SSHClient, workers: int) -> list[paramiko.SFTPClient]:
    channels = []
    for _ in range(workers):
        try:
            channels.append(client.open_sftp())
        except Exception:
            if not channels:
                raise
            print(
                f"Server allowed {len(channels)} upload channel(s), so continuing with that many.",
                flush=True,
            )
            break
    return channels


def upload_tree(
    client: paramiko.SSHClient,
    local_root: Path,
    remote_root: str,
    progress: ProgressLog,
    workers: int,
) -> None:
    print(f"Scanning {local_root} ...", flush=True)
    plan = []
    for item in iter_upload_plan(local_root, remote_root):
        plan.append(item)
        if len(plan) % 10000 == 0:
            print(f"Scanned {len(plan)} local entries ...", flush=True)
    files = [item for item in plan if not item[2]]
    print(f"[2/2] Uploading {len(files)} file(s) from {local_root} to {remote_root}")
    print(f"Progress file: {progress.path}")
    if progress.done or progress.started:
        print(
            f"Resuming: {len(progress.done)} file(s) already finished, "
            f"{len(progress.started)} interrupted file(s) will be uploaded again."
        )
        print("Already finished files are skipped locally, without checking the server again.")

    resumed = 0
    seen = 0
    pending = []
    announced_resume = False
    for local_path, remote_path, is_dir in plan:
        if is_dir:
            continue
        seen += 1
        rel = local_path.relative_to(local_root).as_posix()
        if rel in progress.done:
            resumed += 1
            if resumed == 1 or resumed % 5000 == 0 or seen == len(files):
                print(f"Passed {resumed} already finished file(s).", flush=True)
            continue
        if resumed and not announced_resume:
            print(f"Continuing from file {seen} of {len(files)}.", flush=True)
            announced_resume = True
        pending.append((seen, local_path, remote_path, rel))

    channels = _open_worker_channels(client, workers)
    print(f"Uploading with {len(channels)} file(s) at a time.", flush=True)

    board = StatusBoard(len(files))
    board.add_resumed(resumed)

    known_dirs: set[str] = set()
    listings: dict[str, dict[str, paramiko.SFTPAttributes]] = {}
    remote_lock = threading.Lock()
    jobs: queue.Queue = queue.Queue()
    stop = threading.Event()
    errors: list[BaseException] = []

    def handle(sftp: paramiko.SFTPClient, seen_no: int, local_path: Path, remote_path: str, rel: str) -> None:
        parent = posixpath.dirname(remote_path)
        name = posixpath.basename(remote_path)
        with remote_lock:
            ensure_remote_dir(sftp, parent, known_dirs)
            existing = remote_listing(sftp, parent, listings).get(name)
        if existing is not None and _is_dir(existing):
            raise RuntimeError(f"Remote path exists and is a directory: {remote_path}")
        # An interrupted transfer is marked started and must be sent again,
        # even when a partial copy is already on the server.
        if existing is not None and not progress.was_started(rel):
            progress.mark_done(rel, durable=False)
            board.finish_file(rel, uploaded=False)
            return
        size = local_path.stat().st_size
        progress.mark_started(rel)
        board.start_file(rel, local_path.name, size)

        def callback(transferred: int, total: int) -> None:
            board.update_file(rel, transferred, total or size)

        sftp.put(str(local_path), remote_path, callback=callback)
        progress.mark_done(rel)
        board.finish_file(rel, uploaded=True)

    def worker(sftp: paramiko.SFTPClient) -> None:
        while not stop.is_set():
            item = jobs.get()
            try:
                if item is None or stop.is_set():
                    return
                handle(sftp, *item)
            except BaseException as exc:
                errors.append(exc)
                stop.set()
                return
            finally:
                jobs.task_done()

    threads = [
        threading.Thread(target=worker, args=(sftp,), name=f"upload-{index}", daemon=True)
        for index, sftp in enumerate(channels, start=1)
    ]
    try:
        for thread in threads:
            thread.start()
        for item in pending:
            if stop.is_set():
                break
            jobs.put(item)
        for _ in channels:
            jobs.put(None)
        for thread in threads:
            thread.join()
    finally:
        for sftp in channels:
            sftp.close()
        board.close()

    if errors:
        raise errors[0]
    print(
        f"Done. Uploaded {board.uploaded} file(s), skipped {board.skipped} existing file(s), "
        f"already finished {resumed} file(s)."
    )


def main() -> None:
    apply_local_settings()
    args = parse_args()
    settings = resolve_settings(args)

    if settings["dry_run"]:
        files = 0
        for local_path, remote_path, is_dir in iter_upload_plan(
            settings["local_dir"], settings["remote_dir"]
        ):
            kind = "dir " if is_dir else "file"
            print(f"{kind}  {local_path} -> {remote_path}")
            if not is_dir:
                files += 1
        print(f"Dry run: {files} file(s) would be uploaded. No connection was opened.")
        return

    client = None
    progress = None
    error = None
    try:
        client = connect_ssh(settings)
        progress = ProgressLog(
            PROGRESS_FILE,
            settings["ssh"]["host"],
            settings["ssh"]["port"],
            settings["remote_dir"],
            settings["local_dir"],
        )
        upload_tree(
            client,
            settings["local_dir"],
            settings["remote_dir"],
            progress,
            settings["workers"],
        )
        progress.finish()
        progress = None
    except paramiko.AuthenticationException:
        error = "SSH authentication failed. Check the username and password."
    except paramiko.SSHException as exc:
        error = f"SSH error: {exc}"
    except KeyboardInterrupt:
        error = "Upload interrupted."
    except SystemExit as exc:
        if progress is None:
            raise
        error = str(exc) if exc.code else "Upload stopped."
    except Exception as exc:
        error = f"Upload failed: {exc}"
    finally:
        if progress is not None:
            progress.close()
        if client is not None:
            client.close()
    if error:
        saved = ""
        if PROGRESS_FILE.exists():
            saved = f" Progress saved to {PROGRESS_FILE}. Run this script again to resume."
        raise SystemExit(f"{error}{saved}")


if __name__ == "__main__":
    main()
