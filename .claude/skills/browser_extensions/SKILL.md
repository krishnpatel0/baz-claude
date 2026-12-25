---
name: browser_extensions
description: "Browser extension security (Chrome MV2/MV3, Firefox, Safari): unpacking, message passing, externally_connectable, web_accessible_resources, privileged API abuse, DOM XSS in extension pages, data leakage."
---

# Browser Extensions

Extensions sit between every website and powerful browser APIs (cookies, tabs,
storage, native messaging). Bounty-worthy bugs: a **website** can make the
extension leak data or perform privileged actions, or can inject script into an
extension origin. Password managers, wallets (`web3_offchain`) and
productivity extensions are common targets.

## Get the code

```bash
# Chrome Web Store by id (Edge and Firefox: asset_acquisition)
# prodversion must be a current Chrome major, or extensions that require a newer one return nothing
curl -sSL -o ext.crx "https://clients2.google.com/service/update2/crx?response=redirect&prodversion=156.0&acceptformat=crx2,crx3&x=id%3D<EXTENSION_ID>%26uc"
unzip -q ext.crx -d ext    # unzip skips the CRX header itself
```

Firefox: `.xpi` is a plain zip. Beautify minified JS before reading.

## Read first: manifest.json

| Key | Why |
|---|---|
| `permissions`, `host_permissions` | blast radius: `<all_urls>`, `cookies`, `tabs`, `scripting`, `nativeMessaging`, `debugger`, `webRequest` |
| `content_scripts.matches` | which sites get scripts injected |
| `externally_connectable.matches` | which websites can `chrome.runtime.sendMessage(extId, ...)` to the background directly |
| `web_accessible_resources` | extension pages/files any site can load (iframe) — clickjacking, fingerprinting, DOM XSS entry |
| `content_security_policy` | MV2 `unsafe-eval` etc. |
| `background` (service worker / page) | the privileged code |

## Attack paths — probe and signal

| Path | Probe | Signal |
|---|---|---|
| Web page → content script | content script listens to `window.addEventListener('message', ...)` / DOM events without origin checks; forwards to background | from your page `window.postMessage({type:'GET_DATA'}, '*')` returns data or triggers privileged actions |
| Web page → background (externally_connectable) | `chrome.runtime.sendMessage('<id>', {...})` from a matched origin: any subdomain under a `*.` match, so look for XSS or takeover there (Chrome and Edge; Firefox does not give web pages this) | privileged handler runs without validating `sender.origin`/`sender.url` |
| Background trusts its content script | `onMessage` handler takes a URL, origin or account id from the message instead of `sender.tab`/`sender.url` | a page that controls the content script's input fetches cross-origin or reads another site's data |
| DOM XSS in extension pages | data from websites/storage rendered with `innerHTML` in popup/options/injected UI | script in `chrome-extension://` origin → full extension privileges |
| Content-script DOM injection | injected UI built with `innerHTML` from page content | XSS into the page (lower) or extension context leakage |
| `web_accessible_resources` | frame `chrome-extension://<id>/page.html?param=` from your site | clickjacking of extension actions; parameter-driven XSS |
| Autofill / password-manager logic | origin matching (subdomains, iframes, `about:blank`, form `action` mismatches) | credentials filled into attacker-controlled frames/forms |
| Data sent to backends | extension sends visited URLs/page content to vendor APIs | privacy issue; IDOR on vendor API (normal web skills) |
| Native messaging host | messages from extension to native app with weak validation | escalate to local code execution (`desktop_applications`) |

Test dynamically: the sandbox's Chromium loads unpacked extensions headless (branded Chrome no
longer takes `--load-extension`; MV2 no longer runs in current builds, so test MV2 code in Firefox or
prove it statically):

```bash
chromium --headless=new --no-sandbox --load-extension=$PWD/ext --disable-extensions-except=$PWD/ext \
  --remote-debugging-port=9339 --user-data-dir=/tmp/extprof about:blank &
curl -s http://127.0.0.1:9339/json/list    # the service_worker entry shows the extension id
```

Drive the PoC page and the service worker over that CDP port. Without a `key` in the manifest the
unpacked id differs from the store id. Control: the same message from an unmatched origin is refused.

## Proof standard

- Extension id and version, the vulnerable code (file:line), a hosted PoC page, and the effect in a browser with the extension installed (data exfiltrated to your listener, action performed). Screen recording recommended.

## Anti-patterns

- Reporting broad permissions or MV2 usage as vulnerabilities.
- Attacks requiring another malicious extension already installed.
- Clickjacking of extension pages with no sensitive action.
