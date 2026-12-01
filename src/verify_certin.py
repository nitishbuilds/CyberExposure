
import requests
import re
import json

from bs4 import BeautifulSoup
from pathlib import Path
from datetime import datetime, timezone

url = "https://www.cert-in.org.in/s2cMainServlet"

params = {
    "pageid": "VLNLIST02",
    "year": "2026"
}

response = requests.get(url, params=params, timeout=60)
response.raise_for_status()

soup = BeautifulSoup(response.content, "html.parser")

records = {}

for link in soup.find_all("a"):
    text = link.get_text(strip=True)
    match = re.search(r"CIVN-\d{4}-\d+", text)

    if match:
        note_id = match.group()

        records[note_id] = {
            "advisory_id": note_id,
            "title": text,
            "href": link.get("href")
        }

if not records:
    raise ValueError("No CERT-In records found")

timestamp = datetime.now(timezone.utc).strftime(
    "%Y%m%dT%H%M%S%fZ"
)

folder = Path("data/raw/certin")
folder.mkdir(parents=True, exist_ok=True)

html_file = folder / f"listing_{timestamp}.html"
html_file.write_bytes(response.content)

json_file = folder / f"index_{timestamp}.json"

with json_file.open("w", encoding="utf-8") as file:
    json.dump(
        list(records.values()),
        file,
        indent=4,
        ensure_ascii=False
    )

print("HTTP Status:", response.status_code)
print("Unique advisories:", len(records))
print("HTML saved:", html_file)
print("JSON saved:", json_file)

print("\nFirst extracted record:")
print(json.dumps(next(iter(records.values())), indent=4))
