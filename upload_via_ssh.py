"""Upload a local folder to a remote directory over SSH.

Connect the proxy yourself at the system level (VPN or a tool that routes
all traffic). This script opens a normal SSH connection and uploads.

  1. Connect to the server over SSH and authenticate.
  2. Upload every file and subfolder under the local directory.
     A file that already exists at the destination is skipped.
     Finished files are recorded in upload_progress.txt. If the connection
     drops, run the same command again and the upload continues from the
     first file that did not finish.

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
import stat
import sys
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
    }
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


def ensure_remote_dir(sftp: paramiko.SFTPClient, remote_dir: str) -> None:
    remote_dir = posixpath.normpath(remote_dir)
    is_abs = remote_dir.startswith("/")
    parts = [part for part in remote_dir.split("/") if part]
    current = "/" if is_abs else ""
    for part in parts:
        current = posixpath.join(current, part)
        try:
            attrs = sftp.stat(current)
        except FileNotFoundError:
            sftp.mkdir(current)
            continue
        except OSError as exc:
            if getattr(exc, "errno", None) in {2, None} and "no such file" in str(exc).lower():
                sftp.mkdir(current)
                continue
            raise
        if not _is_dir(attrs):
            raise SystemExit(f"Remote path exists and is not a directory: {current}")


def _is_dir(attrs: paramiko.SFTPAttributes) -> bool:
    return attrs.st_mode is not None and stat.S_ISDIR(attrs.st_mode)


def remote_stat(sftp: paramiko.SFTPClient, remote_path: str) -> paramiko.SFTPAttributes | None:
    try:
        return sftp.stat(remote_path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if getattr(exc, "errno", None) == 2 or "no such file" in str(exc).lower():
            return None
        raise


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


def _job_label(seen: int, total: int) -> str:
    overall = (100.0 * seen / total) if total else 100.0
    return f"[{seen}/{total} | {overall:.1f}%]"


def _live_progress(label: str):
    """Rewrite one line as bytes are sent. Updates every 1% or 5 MB."""
    state = {"next_pct": 1, "last_bytes": -1}
    step = 5 * 1024 * 1024

    def callback(transferred: int, total: int) -> None:
        total = total or 0
        pct = 100 if total == 0 else int(transferred * 100 / total)
        moved = transferred - state["last_bytes"]
        finished = total == 0 or transferred >= total
        if pct < state["next_pct"] and moved < step and not finished:
            return
        state["last_bytes"] = transferred
        if pct >= state["next_pct"]:
            state["next_pct"] = pct + 1
        print(
            f"\r{label} {pct:3d}% ({_format_bytes(transferred)} / {_format_bytes(total)})   ",
            end="",
            flush=True,
        )

    return callback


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

    def _write(self, line: str) -> None:
        if self._fh is None:
            raise RuntimeError("Progress file is closed.")
        self._fh.write(line + "\n")
        self._fh.flush()
        os.fsync(self._fh.fileno())

    def mark_started(self, rel: str) -> None:
        if rel in self.started or rel in self.done:
            return
        self._write(f"started {rel}")
        self.started.add(rel)

    def mark_done(self, rel: str) -> None:
        if rel in self.done:
            return
        self._write(f"done {rel}")
        self.done.add(rel)
        self.started.discard(rel)

    def close(self) -> None:
        if self._fh is not None:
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


def upload_tree(
    sftp: paramiko.SFTPClient,
    local_root: Path,
    remote_root: str,
    progress: ProgressLog,
) -> None:
    plan = list(iter_upload_plan(local_root, remote_root))
    files = [item for item in plan if not item[2]]
    print(f"[2/2] Uploading {len(files)} file(s) from {local_root} to {remote_root}")
    print(f"Progress file: {progress.path}")
    if progress.done or progress.started:
        print(
            f"Resuming: {len(progress.done)} file(s) already finished, "
            f"{len(progress.started)} interrupted file(s) will be uploaded again."
        )
    ensure_remote_dir(sftp, remote_root)

    uploaded = 0
    skipped = 0
    resumed = 0
    seen = 0
    for local_path, remote_path, is_dir in plan:
        if is_dir:
            if remote_path != remote_root:
                ensure_remote_dir(sftp, remote_path)
            continue
        seen += 1
        label = _job_label(seen, len(files))
        rel = local_path.relative_to(local_root).as_posix()
        if rel in progress.done:
            resumed += 1
            print(f"{label} Already finished: {remote_path}", flush=True)
            continue
        existing = remote_stat(sftp, remote_path)
        if existing is not None and _is_dir(existing):
            raise SystemExit(f"Remote path exists and is a directory: {remote_path}")
        # An interrupted transfer is marked started and must be sent again,
        # even when a partial copy is already on the server.
        if existing is not None and rel not in progress.started:
            skipped += 1
            progress.mark_done(rel)
            print(f"{label} Skipping existing file: {remote_path}", flush=True)
            continue
        uploaded += 1
        size = local_path.stat().st_size
        progress.mark_started(rel)
        print(
            f"{label} {local_path.name}   0% (0 B / {_format_bytes(size)})",
            end="",
            flush=True,
        )
        try:
            sftp.put(str(local_path), remote_path, callback=_live_progress(label + " " + local_path.name))
        finally:
            print()
        progress.mark_done(rel)
    print(
        f"Done. Uploaded {uploaded} file(s), skipped {skipped} existing file(s), "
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
        sftp = client.open_sftp()
        try:
            progress = ProgressLog(
                PROGRESS_FILE,
                settings["ssh"]["host"],
                settings["ssh"]["port"],
                settings["remote_dir"],
                settings["local_dir"],
            )
            upload_tree(sftp, settings["local_dir"], settings["remote_dir"], progress)
            progress.finish()
            progress = None
        finally:
            sftp.close()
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
