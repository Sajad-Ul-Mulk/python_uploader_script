# SSH folder uploader

Upload a local folder, including its files and subfolders, to a directory on a server over SSH.

The script connects directly to the server. If the server is only reachable through a proxy or VPN, connect that at the system level first. A normal Windows proxy setting usually affects browsers only, so SSH will not use it on its own.

## What it does

- Creates missing folders on the server.
- Skips a file that already exists at the destination. Existing server files are not overwritten or deleted.
- Skips symbolic links.
- Uploads several files at the same time. The default is 4.
- Shows one live summary: finished files, overall percent, and the files uploading now.
- Records finished files in `upload_progress.txt`. If the connection drops, run the same command again and the upload continues from the first file that did not finish.

A file that was interrupted mid-transfer is sent again. A file that was already complete on the server is left unchanged.

## Setup

```powershell
python -m pip install -r requirements.txt
```

Create `settings.local.py` in this folder. That file stays on this computer and is not committed.

```python
SETTINGS = {
    "ssh": {
        "host": "SERVER_IP",
        "port": 22,
        "username": "SERVER_USER",
        "password": "",
    },
    "local_dir": r"D:\path\to\local\folder",
    "remote_dir": "/absolute/path/on/server",
}
```

Leave the password blank so the script asks for it when it runs. On Windows, put `r` before the local path so backslashes are kept as written.

The remote path must be absolute, for example `/var/www/html`. Contents of the local folder are uploaded into that remote folder. A trailing slash is not required.

## Run

```powershell
python -u upload_via_ssh.py
```

On the first connection, the script shows the server fingerprint and asks you to trust it. The key is then saved in your `known_hosts` file.

Useful flags:

```powershell
python upload_via_ssh.py --help
python upload_via_ssh.py --dry-run
python -u upload_via_ssh.py --accept-new-host-key
python -u upload_via_ssh.py --workers 4
```

`--dry-run` lists the files without connecting. `--accept-new-host-key` trusts an unseen server key without asking.

Command-line flags override `settings.local.py`:

- `--local`
- `--remote`
- `--host`
- `--port`
- `--username`
- `--workers`

## Resume

Progress is stored in `upload_progress.txt` beside the script. The file is removed after every local file has been handled. If an upload stops early, leave that file in place and run the script again.

On resume, files already recorded as finished are skipped from that local progress file. The script does not ask the server about those files again, so it reaches the last stopping point without rechecking the whole folder.

If you change the server or the local folder while `upload_progress.txt` is still there, delete the progress file first so the new upload starts clean.

## Do not commit secrets

Do not put the server password, host, or username in `upload_via_ssh.py`. Keep them in `settings.local.py`. Git ignores that file and `upload_progress.txt`.
