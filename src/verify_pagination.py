
"""Verify CERT-In historical listing pagination."""

import re
import time
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


START_URL = (
    "https://www.cert-in.org.in/s2cMainServlet"
    "?pageid=VLNLIST02&year=2026"
)

REQUEST_DELAY = 3
TIMEOUT = (10, 60)

ADVISORY_PATTERN = re.compile(r"CIVN-\d{4}-\d+")


def extract_advisory_ids(soup):
    """Extract unique advisory IDs in listing order."""

    advisory_ids = []

    for link in soup.find_all("a", href=True):

        match = ADVISORY_PATTERN.search(
            link.get_text(" ", strip=True)
        )

        if match:
            note_id = match.group()

            if note_id not in advisory_ids:
                advisory_ids.append(note_id)

    return advisory_ids


def find_next_page(soup, current_url):
    """Discover the next page from the actual HTML."""

    for link in soup.find_all("a", href=True):

        label = link.get_text(" ", strip=True)

        if label.lower().startswith("next"):

            next_url = urljoin(
                current_url,
                link["href"]
            )

            parsed = urlparse(next_url)

            if (
                parsed.scheme != "https"
                or parsed.hostname != "www.cert-in.org.in"
            ):
                raise ValueError("Unexpected pagination URL")

            return next_url

    return None

def create_session():
    """Create an HTTP session with controlled retries."""

    retry_strategy = Retry(
        total=2,
        connect=2,
        read=2,
        backoff_factor=2,
        status_forcelist=[500, 502, 503, 504],
        allowed_methods=["GET"],
        respect_retry_after_header=True,
    )

    adapter = HTTPAdapter(
        max_retries=retry_strategy
    )

    session = requests.Session()

    session.mount("https://", adapter)

    return session

def main():

    with create_session() as session:

        # Fetch the first listing page
        first_response = session.get(
            START_URL,
            timeout=TIMEOUT
        )

        print("Page 1 HTTP status:", first_response.status_code)

        first_response.raise_for_status()

        first_soup = BeautifulSoup(
            first_response.content,
            "html.parser"
        )

        first_ids = extract_advisory_ids(first_soup)

        if not first_ids:
            raise RuntimeError("No advisories found on page 1")

        print("Page 1 records:", len(first_ids))
        print("First ID:", first_ids[0])
        print("Last ID:", first_ids[-1])

        # Discover the actual next page URL
        next_url = find_next_page(
            first_soup,
            first_response.url
        )

        print("\nNext page URL:", next_url)

        if not next_url:
            raise RuntimeError("Pagination link not found")

        time.sleep(REQUEST_DELAY)

        # Fetch the next listing page
        second_response = session.get(
            next_url,
            timeout=TIMEOUT
        )

        print("\nPage 2 HTTP status:", second_response.status_code)

        second_response.raise_for_status()

        second_soup = BeautifulSoup(
            second_response.content,
            "html.parser"
        )

        second_ids = extract_advisory_ids(second_soup)
        print("\n--- PAGE 2 DEBUG REPORT ---")

        print("Final URL:", second_response.url)

        print("Content type:",
              second_response.headers.get("Content-Type"))

        print("Response size:",
              len(second_response.content), "bytes")

        print("Page title:",
              second_soup.title.get_text(strip=True)
              if second_soup.title else "No title")

        print("Redirect status codes:",
              [r.status_code for r in second_response.history])

        print("Anchor tags:",
              len(second_soup.find_all("a")))

        raw_ids = sorted(set(
            ADVISORY_PATTERN.findall(second_response.text)
        ))

        print("Advisory IDs anywhere in HTML:", len(raw_ids))
        print("First 10 IDs:", raw_ids[:10])

        print("\nVisible page content:")
        print(second_soup.get_text(" ", strip=True)[:2000])

        print("Page 2 records:", len(second_ids))

        if not second_ids:
            raise RuntimeError("No advisories found on page 2")

        print("First ID:", second_ids[0])
        print("Last ID:", second_ids[-1])

        # Compare records from both pages
        overlap = set(first_ids) & set(second_ids)
        new_ids = set(second_ids) - set(first_ids)

        print("\n--- PAGINATION REPORT ---")
        print("Page 1:", len(first_ids))
        print("Page 2:", len(second_ids))
        print("Overlapping records:", len(overlap))
        print("New records:", len(new_ids))
        print("Total unique:", len(set(first_ids + second_ids)))

        if not new_ids:
            raise RuntimeError("Pagination returned no new records")

        if overlap:
            print("WARNING: Duplicate records across pages")

        print("Pagination verification passed")


if __name__ == "__main__":
    main()
