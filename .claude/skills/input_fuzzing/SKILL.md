---
name: input_fuzzing
description: "Put strange values (the Big List of Naughty Strings, probe pairs, wrong types) into every query, path, header, cookie and body field of a real request, group the answers, and turn a 500, a stack trace or an odd difference into a bug."
---

# Input fuzzing: make every field show how it is handled

An app is tested with the values its own pages send. Send something else into
every place it accepts a value and it starts talking: a 500 with the database,
framework, file path or query in it, a validation error that lists the fields
it knows, an internal host name, a slow answer. That tells you what is behind
this field, and sometimes it already is the bug.

Do this with every interesting request you capture, in the background, while
you think about something else. It takes minutes, and few people do it on the
fifth step of a wizard, the export job or the mobile API.

## Rules for this one
- A real, working request of **our own** account that touches only our own objects. Not on forms that reach people (support, contact, invites, mail), not on delete or pay actions, not on login fields of real users.
- About 5 requests a second per host, less when it slows down. If the program forbids scanners, send the short set by hand with `proxy_replay`.
- Leave out the few strings that would do something if they worked (`Kernel.exit`, `touch`, `exec`, `DROP`). `fuzz-inputs` does.
- Garbage you store stays in our own objects. Look at those pages afterwards, in the browser and as the second user, and in exports, mails and PDFs: that is where stored bugs show up.

## 1. The short set, on every field

Around thirty values that each ask one question. Always next to a harmless twin: only the difference between the two means something.

| Ask | Broken value | Harmless twin | The broken one alone differs |
|---|---|---|---|
| Quote ends a string? | `z'z` , `z"z` | `z\'z` , `z''z` , `z\"z` | SQL, NoSQL, LDAP or code built by joining text: `sql_injection`, `query_language_injection` |
| Numbers calculated? | `7/0` | `7/1` | code or SQL evaluates it |
| Template or expression? | `${{<%[%'"}}%\` , `(3*4/2` | `(3*4/2)` | `ssti` (its error-based part when nothing is printed) |
| Backslash eaten? | `\` at the end | `\\` | an escaping layer you can turn against itself |
| Comment closes? | `/*z*/` | `/z*/` | raw code or SQL, or a WAF that strips comments (then `waf_bypass`) |
| Sort or column name? | `id,99` | `id,1` | ORDER BY injection |
| Value becomes a path? | `../x` , `..%2fx` , `x%23` , `x%3f` | `./` + the real value | file path or an internal API path (section 4) |
| Type checked? | `[]` , `{}` , `null` , `true` , `-1` , `1e309` , `99999999999999999999` , `""` | the normal value | `type_juggling`, `nosql_injection`, `mass_assignment`; the error often names the model |
| Length checked? | 300 , 5,000 characters | 20 characters | column names, truncation, a different code path |
| Odd text? | `%00` , `%0d%0a` , `\ud800` , `ß` , `ı` , `K` (Kelvin sign), right-to-left mark, an emoji | plain text | two layers disagree: `semantic_confusion`, `header_injection` |

Then the whole request once each way: body missing, body cut off in the middle, the same data as JSON, form, multipart and XML, a wrong or empty `Content-Type`, `Accept: application/xml`, another method, a parameter twice, one field left out, one unknown field added.

Headers and cookies count as fields: `Accept-Language`, `User-Agent`, `Referer`, `Origin`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Original-URL`, `X-HTTP-Method-Override`, `X-Debug`, tracing and tenant headers, and every cookie the app sets, decoded and encoded again.

## 2. The big list

`/usr/share/seclists/Fuzzing/big-list-of-naughty-strings.txt` has about 500 strings that broke real software: numbers that aren't, encodings, quotes, invisible characters, reserved file names. Run it where the short set got any reaction, and on fields with a parser behind them: names, search, filters, dates, amounts, file names, templates, imports. More lists beside it: `Unicode.txt`, `JSON.Fuzzing.txt`, `FormatString-Jhaddix.txt`, `special-chars.txt`, `template-engines-*.txt`; for one field that matters, write your own list from what the field is for.

Save a request exactly as `proxy_view` shows it (`part=request`, all of it) and `fuzz-inputs` puts every string into every query, path, header, form and JSON field, one at a time. It groups the answers, so you read ten lines, not ten thousand:

```bash
fuzz-inputs /workspace/notes/req.txt https://app.example.com > /workspace/recon/fuzz_req.txt          # the short set, plus wrong JSON types
fuzz-inputs /workspace/notes/req.txt https://app.example.com /usr/share/seclists/Fuzzing/big-list-of-naughty-strings.txt > /workspace/recon/fuzz_req_big.txt
```

Start it with `background`. If the request carries a CSRF token or nonce that changes, or the session dies, every answer looks the same: check the `normal:` line and one answer yourself before you believe a quiet result.

## 3. Read the answer

One odd answer is noise. Send the broken value and its twin three times each, in mixed order, on a fresh session. Then:

| Answer | Usually | Do next |
|---|---|---|
| 500 for `'`, normal for `''` or `\'` | text joined into a query or code | confirm with a true/false pair, then the matching skill |
| 500 for everything unusual | strict input, no error handling | what does the message say? Use values it accepts, and join two of them (`ab` as `a'||'b`) |
| Stack trace, file path, query, class name | verbose errors | product and version to `version_1day`, table and field names to `mass_assignment` and `orm_leak`, internal hosts to `ssrf`, and break it at another point: each error shows another layer |
| "unknown field", "expected one of", a schema | the validator is listing its model | send the fields it names, the privileged ones first |
| The value comes back changed (decoded, cut, lower-cased, doubled) | a transformation after the check | check and use see different values: `creative_hunting`, `xss` |
| 502, 504, an empty answer, another server's error page | you reached the next system | section 4, `http_request_smuggling` |
| Slow only for one value | heavy query, regex, lookup or outgoing request | compare lengths; an out-of-band address in the same field (`blind_oob_exploitation`). Don't push the load |
| 200 where the twin is refused, or data you didn't ask for | a check that crashed or was skipped | this may be the bug: whose data is it? |
| Nothing now | it may be stored | look at every place that shows, exports, mails or imports the value |

A 500 or a stack trace alone is a `fact` on the board, not a finding: programs close it as informative. Put it there with the exact value, since it saves everyone the fingerprinting. It becomes a finding through what it gives you: secrets in the trace, an injection behind it, another user's data.

## 4. When your value travels to another system

Many APIs are a thin front that builds a second request from your value: `POST /pay {"user_id":"456"}` becomes `GET http://users.internal/v1/users/456`. The front checks who you are, the second system trusts the front.

- **Suspect it** when an id or name accepts more than it should, errors come in another style than the rest of the app (other JSON shape, other server header), or `..`, `#`, `?`, `%2f` in the value change the answer.
- **Prove the path:** `456/../456` and `456/.` answer like `456`, but `456/../zzz` doesn't. `456%23` and `456%3fx=1` answer like `456` when the rest of the internal URL was cut off.
- **Then walk it:** one level at a time (`../`, `../../`), reading routes that only show data, with the words from `hidden_surface` (`users`, `admin`, `internal`, `health`, `swagger.json`, `openapi.json`). Add parameters with an encoded `&`. Double encoding when the front decodes once.
- What it gives: another user's object with the front's own rights, internal admin routes, sometimes a full read of the internal API. See `proxy_path_confusion`, `parameter_discovery`, `idor`.

## Keep it going
Keep a line per request in `/workspace/notes/fuzzed.md` (method, path, set used, what reacted), so nobody repeats it and new requests stand out. New endpoints from `hidden_surface`, a new role, a new form step or a changed script bundle: fuzz those next. Fields that reacted come first, and the understanding you gained there is worth more than the next list.

## Proof
Show the harmless twin and the broken value side by side, repeated, and then what the bug gives. "The server returns 500" is where the work starts.
