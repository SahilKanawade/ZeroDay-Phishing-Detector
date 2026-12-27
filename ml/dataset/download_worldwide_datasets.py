from pathlib import Path
import io
import zipfile

import requests


RAW_DIR = Path(__file__).resolve().parent / "raw"
RAW_DIR.mkdir(parents=True, exist_ok=True)

HEADERS = {"User-Agent": "ZeroDayPhishingDetector-Research/2.0"}
TIMEOUT = (10, 60)
MAX_DOWNLOAD_BYTES = 120 * 1024 * 1024

FEEDS = [
    ("openphish.txt", "https://openphish.com/feed.txt"),
    (
        "openphish_github.txt",
        "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
    ),
    (
        "phishing_db_links_coza.txt",
        "https://phish.co.za/latest/phishing-links-ACTIVE.txt",
    ),
    (
        "phishing_db_domains_coza.txt",
        "https://phish.co.za/latest/phishing-domains-ACTIVE.txt",
    ),
    (
        "phishing_army.txt",
        "https://phishing.army/download/phishing_army_blocklist_extended.txt",
    ),
    ("tranco_top1m.csv.zip", "https://tranco-list.eu/top-1m.csv.zip"),
]


def download_feed(filename: str, url: str) -> None:
    target = RAW_DIR / filename
    try:
        with requests.get(
            url,
            headers=HEADERS,
            timeout=TIMEOUT,
            stream=True,
            verify=True,
        ) as response:
            response.raise_for_status()
            buf = bytearray()
            for chunk in response.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                buf.extend(chunk)
                if len(buf) > MAX_DOWNLOAD_BYTES:
                    print(f"[SKIP] {filename}: exceeded {MAX_DOWNLOAD_BYTES // (1024 * 1024)} MB cap")
                    return

        if filename.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(buf)) as zf:
                csv_name = next(n for n in zf.namelist() if n.lower().endswith(".csv"))
                out_path = RAW_DIR / "tranco_top1m.csv"
                out_path.write_bytes(zf.read(csv_name))
                lines = sum(1 for _ in out_path.open("rb"))
                print(f"[OK] {out_path.name}: {out_path.stat().st_size / 1048576:.2f} MB, {lines:,} lines")
            return

        target.write_bytes(bytes(buf))
        lines = sum(1 for _ in target.open("rb"))
        print(f"[OK] {filename}: {target.stat().st_size / 1048576:.2f} MB, {lines:,} lines")
    except Exception as exc:
        print(f"[FAIL] {filename} ({url}): {type(exc).__name__}: {exc}")


def main():
    for filename, url in FEEDS:
        download_feed(filename, url)


if __name__ == "__main__":
    main()
