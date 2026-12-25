#!/usr/bin/env python3
"""Print the direct download URL of a MediaFire file page.

The page carries the storage link as a plain href; the rest of the page is
noise, so the first https://download...mediafire.com href is the answer.
Exactly one line goes to stdout, or one line to stderr and exit 1.
"""
import re
import sys
import urllib.request

USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"
)


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: resolve.py <page or direct URL>", file=sys.stderr)
        return 2

    url = sys.argv[1]
    if re.match(r"https://download\d+\.mediafire\.com/", url):
        print(url)
        return 0

    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=90) as response:
        html = response.read().decode("utf-8", "replace")

    match = re.search(r'href="(https://download[^"]+)"', html)
    if not match:
        print("no direct download href on the page", file=sys.stderr)
        return 1

    print(match.group(1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
