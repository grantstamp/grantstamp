#!/usr/bin/env python3
"""Post a short announcement to Bluesky and/or Mastodon (free APIs, no paid tools).

Environment:
  TEXT                  the message (<= 300 characters for Bluesky)
  BLUESKY_HANDLE        e.g. grantstamp.bsky.social
  BLUESKY_APP_PASSWORD  an app password from Bluesky settings (not your main password)
  MASTODON_INSTANCE     e.g. https://mastodon.social
  MASTODON_TOKEN        access token with write:statuses scope
Any platform whose credentials are missing is skipped.
"""

from __future__ import annotations

import os
import re
import sys
from datetime import datetime, timezone

import httpx

URL_RE = re.compile(r"https?://[^\s)]+")


def bluesky(text: str, handle: str, password: str) -> str:
    with httpx.Client(base_url="https://bsky.social/xrpc", timeout=20) as c:
        s = c.post("/com.atproto.server.createSession", json={"identifier": handle, "password": password})
        s.raise_for_status()
        session = s.json()
        facets = []
        raw = text.encode("utf-8")
        for m in URL_RE.finditer(text):
            start = len(text[: m.start()].encode("utf-8"))
            end = start + len(m.group(0).encode("utf-8"))
            facets.append({"index": {"byteStart": start, "byteEnd": end},
                           "features": [{"$type": "app.bsky.richtext.facet#link", "uri": m.group(0)}]})
        record = {"$type": "app.bsky.feed.post", "text": text,
                  "createdAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")}
        if facets:
            record["facets"] = facets
        r = c.post("/com.atproto.repo.createRecord", headers={"Authorization": f"Bearer {session['accessJwt']}"},
                   json={"repo": session["did"], "collection": "app.bsky.feed.post", "record": record})
        r.raise_for_status()
        assert len(raw) <= 3000
        return r.json().get("uri", "posted")


def mastodon(text: str, instance: str, token: str) -> str:
    r = httpx.post(instance.rstrip("/") + "/api/v1/statuses", headers={"Authorization": f"Bearer {token}"},
                   data={"status": text, "visibility": "public"}, timeout=20)
    r.raise_for_status()
    return r.json().get("url", "posted")


def main() -> None:
    text = os.environ.get("TEXT", "").strip()
    if not text:
        sys.exit("TEXT is empty")
    done = False
    if os.environ.get("BLUESKY_HANDLE") and os.environ.get("BLUESKY_APP_PASSWORD"):
        if len(text) > 300:
            sys.exit("Bluesky posts are limited to 300 characters")
        print("bluesky:", bluesky(text, os.environ["BLUESKY_HANDLE"], os.environ["BLUESKY_APP_PASSWORD"]))
        done = True
    if os.environ.get("MASTODON_INSTANCE") and os.environ.get("MASTODON_TOKEN"):
        print("mastodon:", mastodon(text, os.environ["MASTODON_INSTANCE"], os.environ["MASTODON_TOKEN"]))
        done = True
    if not done:
        print("no credentials configured; nothing posted")


if __name__ == "__main__":
    main()
