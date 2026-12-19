"""Publish one release of this action to the GitHub Marketplace, from CI.

GitHub has no API for this: it is only a checkbox on the release's edit page. So this signs in to github.com in
Google Chrome (not Chromium or Chrome for Testing) with Playwright, ticks "Publish this Action to the GitHub
Marketplace" and saves, then checks the public release page for the Marketplace link.

Environment: MARKETPLACE_LOGIN, MARKETPLACE_PASSWORD, MARKETPLACE_TOTP_SECRET (the account's authenticator-app
setup key), REPOSITORY (owner/name) and TAG. On failure it saves marketplace-failure.png and exits 1.
"""

import base64
import hashlib
import hmac
import os
import struct
import sys
import time
import urllib.request

MARKETPLACE_LINK = 'href="/marketplace/actions/'
CHECKBOX = "Publish this Action to the GitHub Marketplace"


def totp(secret, now=None, digits=6, step=30):
    """RFC 6238 code for a base32 setup key, as authenticator apps show it."""
    key = secret.replace(" ", "").upper()
    key = base64.b32decode(key + "=" * (-len(key) % 8))
    counter = int((time.time() if now is None else now) // step)
    # RFC 6238 TOTP is HMAC-SHA-1, as authenticator apps and GitHub compute it; HMAC-SHA-1 is not a weak use of SHA-1.
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()  # NOSONAR
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code).zfill(digits)


def on_marketplace(repository, tag):
    url = f"https://github.com/{repository}/releases/tag/{tag}"
    with urllib.request.urlopen(url, timeout=30) as response:
        return MARKETPLACE_LINK in response.read().decode("utf-8", "replace")


def wait_until_published(repository, tag, tries=12, delay=5):
    for _ in range(tries):
        if on_marketplace(repository, tag):
            return True
        time.sleep(delay)
    return False


def sign_in(page, login, password, totp_secret):
    page.goto("https://github.com/login")
    page.fill("#login_field", login)
    page.fill("#password", password)
    page.click('input[type="submit"][name="commit"]')
    page.wait_for_load_state("domcontentloaded")
    if "/sessions/two-factor" in page.url:
        if "/sessions/two-factor/app" not in page.url:
            page.goto("https://github.com/sessions/two-factor/app")
        code = totp(totp_secret)
        print(f"::add-mask::{code}")
        page.fill("#app_totp", code)
        try:
            page.wait_for_url(lambda url: "/sessions/two-factor" not in url, timeout=20000)
        except Exception:
            page.click('button[type="submit"]')
            page.wait_for_url(lambda url: "/sessions/two-factor" not in url, timeout=20000)
    if "/sessions/verified-device" in page.url:
        raise RuntimeError("GitHub asked for an emailed device code. Turn on two-factor authentication for the account.")
    signed_in_as = page.get_attribute('meta[name="user-login"]', "content") or ""
    if signed_in_as.lower() != login.lower():
        raise RuntimeError(f"Sign-in did not finish; the page is {page.url}")


def publish(page, repository, tag):
    page.goto(f"https://github.com/{repository}/releases/edit/{tag}")
    page.wait_for_load_state("domcontentloaded")
    box = page.get_by_label(CHECKBOX)
    box.check()
    page.get_by_role("button", name="Update release").click()
    page.wait_for_load_state("domcontentloaded")


def main():
    repository, tag = os.environ["REPOSITORY"], os.environ["TAG"]
    if on_marketplace(repository, tag):
        print(f"{repository} {tag} is already on the Marketplace.")
        return 0
    login = os.environ.get("MARKETPLACE_LOGIN", "")
    password = os.environ.get("MARKETPLACE_PASSWORD", "")
    totp_secret = os.environ.get("MARKETPLACE_TOTP_SECRET", "")
    if not (login and password and totp_secret):
        # Not set up yet: warn on the run instead of failing the release.
        print(
            f"::warning::{tag} was not published to the Marketplace: the marketplace environment has no "
            "MARKETPLACE_LOGIN, MARKETPLACE_PASSWORD and MARKETPLACE_TOTP_SECRET."
        )
        return 0

    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=False)
        page = browser.new_page()
        try:
            sign_in(page, login, password, totp_secret)
            publish(page, repository, tag)
            if not wait_until_published(repository, tag):
                raise RuntimeError("The release page shows no Marketplace link after saving.")
        except Exception as error:
            page.screenshot(path="marketplace-failure.png", full_page=True)
            print(f"::error::Publishing {tag} to the Marketplace failed: {error}")
            return 1
        finally:
            browser.close()
    print(f"{repository} {tag} is on the Marketplace.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
