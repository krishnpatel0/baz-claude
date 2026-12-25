# ssti: disclosed report tells

Reference material for the `ssti` skill, moved out of SKILL.md unchanged.

## Tells from disclosed reports
- **Emails are the oracle.** Names and message fields that appear in invite, welcome or notification emails get rendered by a different template engine than the web UI: Glovo `{{7*7}}` in first name → 49 in the welcome email (#1104349), Smarty `{7*7}` raised a template error in an Unikrn invite and `{$smarty.version}` / `{php}…{/php}` confirmed it (#164224), Return Magic's Handlebars email templates (`{{this}}` → `[Object object]`, `{{this.__proto__.constructor.name}}` → Object, Shopify #423541). Set the payload in profile/name/shop fields, then trigger every email.
- **Liquid and Drop objects leak without RCE.** Shopify notification templates exposed `{{ methods | json }}`, `{{ class }}`, `{{ to_yaml }}` on Drop objects, an information disclosure rather than code execution (#98259); report as such unless a method reaches the shell.
- **Merchant-editable templates are the surface.** Notification, invoice, theme and report templates that admins or merchants edit are rendered server-side (Twig in Ubiquiti UCRM billing #301406, Velocity/Freemarker in VMware Workspace ONE CVE-2022-22954 #1537543, Velocity in Solr's `VelocityResponseWriter` DoD #822002, MediaWiki Lua via WikiCloth `{{#luaexpr:…}}` GitLab #1401444).
- **Node templating libs.** lodash `_.template`, `dot`, amplify-velocity-template (no prototype guards → Function constructor) turn an attacker-supplied template into code (#904672, #390929, #3897236). Prototype pollution plus a template engine is a common pair.
- **Admin-only and sandboxed severity.** The Twig report (#301406, Ubiquiti, 47 upvotes) was accepted but rated low impact: admin credentials required, demo host, Docker container with no sensitive data. If you need admin to reach the template, say what a non-admin can reach or chain to a role that can edit templates.
- **Engine behaviours worth probing.** A parse error from `{7*7}` (single braces) pointed at Smarty; `${…}` Freemarker/Velocity/EL (Primefaces `pfdrt`, ELs in DynamicContent) can be proven blind by DNS when outbound HTTP is blocked (DoD #248116).
