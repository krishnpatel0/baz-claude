# search_dorks: platform sources

Reference material for the `search_dorks` skill, moved out of SKILL.md unchanged.

## 2. API and collaboration platforms

**Postman first**: `pm "{domain}"` (then `pm "{domain}" 25`, `50`, ... while
results keep coming), then `pm "{brand}"` and each internal domain.
Open each workspace or collection in the browser
(`https://www.postman.com/<publisherHandle>/...`) and read the **environments**
and request headers: `currentValue` fields, `Authorization`, `x-api-key`. Most
tokens are expired; one live admin key is a critical.

| Query (`dork_search`) | Finds |
|---|---|
| `site:postman.com OR site:documenter.getpostman.com "{domain}"` | Postman, as indexed by Google |
| `site:app.swaggerhub.com OR site:apiary.io OR site:readme.io OR site:stoplight.io OR site:rapidapi.com "{domain}"` | API definitions with servers, keys, internal routes |
| `site:trello.com "{domain}"` | public boards (credentials in cards and attachments) |
| `site:{brand}.atlassian.net OR site:atlassian.net "{domain}"` | public Jira issues and filters, Confluence pages |
| `site:notion.site OR site:coda.io OR site:gitbook.io "{domain}"` | public wikis |
| `site:docs.google.com inurl:"/d/" "{domain}"` / `site:drive.google.com "{domain}"` | shared documents and sheets |
| `site:airtable.com inurl:shr "{brand}"` / `site:miro.com OR site:figma.com "{brand}"` | shared bases, boards, designs |
| `site:stackoverflow.com OR site:stackexchange.com "{domain}" (key OR token OR password OR secret)` | developers pasting real config |
| `site:pastebin.com OR site:paste.ee OR site:justpaste.it OR site:hastebin.com OR site:dpaste.org OR site:ghostbin.com "{domain}"` | pastes: credentials, internal hosts, dumps |
| `site:jsfiddle.net OR site:codepen.io OR site:codebeautify.org OR site:replit.com OR site:codesandbox.io OR site:glitch.me "{domain}"` | code playgrounds with live keys |
| `site:gist.github.com "{domain}"` | gists |
| `site:npmjs.com OR site:pypi.org OR site:hub.docker.com OR site:huggingface.co "{brand}"` | packages and images to download and scan (`trufflehog docker --image ...`) |
| `site:groups.google.com "{domain}"` | mailing lists with config and internal names |
| `site:box.com/s OR site:dropbox.com/s OR site:onedrive.live.com OR site:sharepoint.com "{domain}"` | shared files |
| `site:scribd.com OR site:slideshare.net OR site:issuu.com "{brand}" (internal OR confidential)` | uploaded internal documents |

## 5. Cloud buckets

Generate the names below for the brand (and the apex without its TLD), then
probe each provider at a low rate and keep only the ones that exist:

```
{brand}-assets     {brand}-backup     {brand}-backups    {brand}-dev
{brand}-staging    {brand}-prod       {brand}-production {brand}-uploads
{brand}-static     {brand}-media      {brand}-data       {brand}-logs
{brand}-documents  {brand}-files      {brand}-images     {brand}-public
{brand}-private    {brand}-internal   {brand}-test       {brand}-qa
{brand}-builds     {brand}-artifacts  {brand}-ios        {brand}-android
backup-{brand}     assets-{brand}     static-{brand}     {brand}
```

```bash
for n in $(cat names.txt); do
  for u in "https://$n.s3.amazonaws.com/?list-type=2" "https://storage.googleapis.com/$n" \
           "https://$n.blob.core.windows.net/?comp=list"; do
    printf '%s %s\n' "$(curl -s -o /tmp/b -w '%{http_code}' -m 8 "$u")" "$u"; head -c 200 /tmp/b; echo
  done; sleep 0.3
done
```

`NoSuchBucket` / `404` / DNS failure: does not exist. `AccessDenied` / `403`:
exists, closed (try object paths seen in HTML, JavaScript and mobile apps).
`ListBucketResult` / `200` with keys: publicly listable. A bucket that denies
listing but serves a known key is also a finding (unauthenticated object read).
Test write only with a harmless marker file where the program allows it.
