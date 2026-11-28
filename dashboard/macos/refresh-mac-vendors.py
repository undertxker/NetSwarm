"""Build the local prefix database from IEEE Registration Authority listings."""

import csv
import json
import re
from pathlib import Path
from urllib.request import urlopen


REGISTRIES = {"oui/oui.csv": 6, "oui28/mam.csv": 7, "oui36/oui36.csv": 9}


def build_database(read_table):
    vendors = {}
    for table, length in REGISTRIES.items():
        for row in csv.DictReader(read_table(table).splitlines()):
            prefix = row["Assignment"].strip().upper()
            name = " ".join(row["Organization Name"].split())
            if re.fullmatch(rf"[0-9A-F]{{{length}}}", prefix) and name:
                if name not in ("Private", "IEEE Registration Authority"):
                    vendors[prefix] = name
    return vendors


def download(table):
    with urlopen(f"https://standards-oui.ieee.org/{table}", timeout=60) as response:
        return response.read().decode("utf-8-sig")


if __name__ == "__main__":
    target = Path(__file__).with_name("mac-vendors.json")
    vendors = build_database(download)
    target.write_text(json.dumps(vendors, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
