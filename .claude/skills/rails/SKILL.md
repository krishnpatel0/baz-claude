---
name: rails
description: "Ruby on Rails targets: secret_key_base leaks and cookie forgery, dynamic render/file disclosure, strong-parameter and nested-attribute mass assignment, Ransack, ActiveStorage, ActionCable, YAML/Marshal."
---

# Ruby on Rails

## Fingerprint

`_<app>_session` cookies (signed: `data--digest`; encrypted since Rails 5.2: `data--iv--tag`),
`X-Request-Id`/`X-Runtime` headers, `authenticity_token` in forms, `csrf-token`
meta tag, `/rails/active_storage/`, `/cable`, Turbo/Stimulus (`data-turbo`),
error pages "We're sorry, but something went wrong".

## High-value checks

| Probe | Vulnerable signal | Next |
|---|---|---|
| Development error pages: `/rails/info/properties`, `/rails/info/routes`, `/rails/mailers`, a bad route with `Accept: text/html` | full routes list, env, source excerpts, web console | `information_disclosure`; routes feed every other test |
| `secret_key_base` from `config/secrets.yml`, `config/master.key`, `credentials.yml.enc`+key, `.env`, public repo, error page | key leaked | forge session cookie (sign/encrypt `{"user_id":<id>}` / Warden `warden.user.user.key`) → login as any user; on apps with `:marshal` cookie serializer → RCE via Marshal gadget |
| `render params[:template]`, `render file:` with input (CVE-2016-0752 style), `?template=../../../../etc/passwd`, `Accept: ../../../../../../etc/passwd{{` (CVE-2019-5418, Rails < 5.2.2.1) | file content in response | `path_traversal_lfi_rfi` |
| Image upload that Active Storage processes with libvips (`vips` is the `load_defaults 7.0` default): CVE-2026-66066, arbitrary file read and possible RCE; activestorage < 7.2.3.2, 8.0 < 8.0.5.1, 8.1 < 8.1.3.1 | version evidence plus an image upload feature | report the version and the upload point; do not send exploit files without permission |
| Mass assignment: nested attributes `user[role]=admin`, `user[account_attributes][id]=<other>`, `user[memberships_attributes][0][role]=owner`, `permit!` in code | privileged fields set; nested records of other users attached/modified | `mass_assignment` |
| Ransack search params `q[...]` | filter on hidden attributes (`q[reset_password_token_start]=a`) | `orm_leak` |
| `find_by(token: params[:token])` sent as JSON `{"token":null}` or an array `{"token":["a","b",null]}` | a record with a NULL token matches; arrays become `IN (...)` | `type_juggling`; try on your own account's reset/invite flow |
| `/rails/active_storage/blobs/redirect/<signed_id>/file` | signed ids leaked in pages of other users; direct-upload endpoint `/rails/active_storage/direct_uploads` usable without auth | file access/upload |
| `/cable` ActionCable | channel subscriptions to other users' streams (`stream_from "user_#{params[:id]}"`) | `websocket` |
| YAML/Marshal: `YAML.load` on uploads/params (Psych < 4 unsafe by default), `Marshal.load` of cookies/cache | deserialization RCE | `insecure_deserialization` |
| `redirect_to params[:url]`, `redirect_back` with `Referer` | open redirect (apps on `load_defaults 7.0` raise on external hosts unless `allow_other_host`; upgraded apps often do not) | `open_redirect` |
| `html_safe`, `raw`, `<%==` with input | XSS | `xss` |
| `Model.where("name = '#{params[:q]}'")`, `order(params[:sort])`, `pluck`, `calculate` with input | SQL injection (order/pluck are classic) | `sql_injection` |
| Devise: confirmable/reset flows, `config.paranoid`, recoverable token reuse; `devise_token_auth` multiple-token headers | ATO patterns | `account_takeover` |
| Sidekiq Web `/sidekiq`, Flipper `/flipper`, RailsAdmin `/admin`, ActiveAdmin | dashboards without auth | |

Proof on your own session: derive the key with PBKDF2 (1000 iterations) from
`secret_key_base` and the salt `signed cookie` (signed) or `authenticated
encrypted cookie` (AES-256-GCM, 32-byte key). The digest is SHA1 up to Rails 6.1
and SHA256 for apps on `load_defaults 7.0` or later, so try both before calling
the key wrong. `badsecrets <cookie>` checks known keys.

## Real-world patterns

`search_reports(query="rails secret_key_base")`, `query="rails render file"`, `query="nested attributes"`:
review the hits for Rails-specific chains; GitLab reports (Rails app) are a rich
source — `search_reports(query="gitlab")`.

## Proof standard

- Key leaks: decrypt/verify your own session cookie with the key, then forge a cookie for your second account's id and show `/me` as that account. Describe RCE only with version and serializer evidence.
- File disclosure: one harmless file (`/etc/hostname`, app `Gemfile`) is enough; don't dump secrets beyond proof.
- Mass assignment / authorization: two accounts, before/after state.

## Anti-patterns

- Reporting `X-Runtime`, the Rails error page or `authenticity_token` presence.
- Assuming Marshal RCE on Rails ≥ 7 apps using the default JSON cookie serializer.
- Testing the cookie forgery against real users' ids.
