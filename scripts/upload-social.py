"""Upload rendered PNG sets with a short-lived, media-only identity."""
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

spec = importlib.util.spec_from_file_location("gateway", Path(__file__).with_name("publish-apt-snapshot.py"))
gateway = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gateway)


def token():
    url = gateway.github_oidc_url()
    url += ("&" if "?" in url else "?") + urllib.parse.urlencode({"audience": "getpatched-social-media"})
    request = urllib.request.Request(url, headers={"Authorization": "Bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})
    with gateway.open_without_redirect(request, timeout=20) as response:
        return json.load(response)["value"]


def upload(folder):
    files = sorted(folder.glob("*.json"))
    if len(files) != int((folder / "count.txt").read_text()):
        raise RuntimeError("Incomplete render artifact")
    expires = 0
    failed = 0
    for path in files:
        match = re.fullmatch(r"([a-f0-9]{64})-(light|dark)\.json", path.name)
        if not match or path.is_symlink() or path.stat().st_size > 10 * 1024 * 1024:
            failed += 1
            print("Skipped invalid artwork artifact")
            continue
        url = "https://getpatched.dev/internal/media/" + "/".join(match.groups())
        for attempt in range(4):
            if time.monotonic() >= expires:
                identity = token()
                expires = time.monotonic() + 120
            request = urllib.request.Request(url, method="PUT", data=path.read_bytes(), headers={
                "Authorization": "Bearer " + identity, "Content-Type": "application/json"})
            try:
                with gateway.open_without_redirect(request, timeout=60) as response:
                    if response.status not in (201, 204):
                        raise RuntimeError("Unexpected media response")
                break
            except (urllib.error.URLError, TimeoutError) as error:
                status = getattr(error, "code", 503)
                if status in (401, 403):
                    raise
                if attempt == 3 or status not in (429, 500, 502, 503, 504):
                    failed += 1
                    print(f"Skipped {path.stem} after upload error {status}")
                    break
                time.sleep(2 ** attempt)
    print(f"Processed {len(files) - failed} public media kits")
    if failed:
        raise RuntimeError(f"{failed} kits skipped. Refresh the media plan.")


if __name__ == "__main__":
    upload(Path(sys.argv[1]))
