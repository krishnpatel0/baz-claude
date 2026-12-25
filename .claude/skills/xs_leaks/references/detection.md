# xs_leaks: detection

Reference material for the `xs_leaks` skill, moved out of SKILL.md unchanged.

## Detection (continued)
### False-positive checks (do all)

1. Test with **three** states (victim, other user, logged-out). A leak that
   separates only "logged in" from "logged out" is login detection, not a
   user-specific leak.
2. Run **randomized interleaved trials** (≥ 30 per state, alternate order,
   fresh browser context each time). Report mean/stdev for timing oracles;
   a signal inside noise is not a finding.
3. Confirm that the cookies are sent: check the `Set-Cookie` `SameSite` value
   (see Defences). `Lax` blocks cookies on cross-site subresource loads and
   iframes; only top-level GET navigations (`window.open`, `<a>`) carry them.
4. Confirm in a **current Chrome and Firefox**; state the version. Safari ITP
   and Firefox TCP/dFPI change the cache and cookie story.
5. Verify the oracle works against a **real private datum**, not only against
   a toy endpoint you created.
