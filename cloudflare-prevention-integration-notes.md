# Akamai API Security — Cloudflare Prevention Integration

**Environment:** API Security 3.69 lab (`michaelc-lab.nonamesec.com`) · Cloudflare Free plan, 3 zones
**Date:** 2026-08-13
**Status:** Resolved

---

## Summary

The Cloudflare Prevention integration form rejected valid credentials with
`Invalid account ID, token, or permissions`. The credentials were never the problem.

**Root cause:** all three Cloudflare zones had zero WAF custom rules. A Cloudflare zone
with no custom rules has **no `http_request_firewall_custom` phase ruleset** — the
entrypoint does not exist until the first rule is created. The integration's backend
appears to fetch that ruleset without handling the not-found case, throws an unhandled
exception, and returns HTTP 500. The UI renders any failure as the generic
"Invalid account ID, token, or permissions" message.

**Fix:** create one placeholder WAF custom rule in each zone, forcing the ruleset into
existence. The integration then saved successfully on the first try.

---

## Symptom

- Form returns `Invalid account ID, token, or permissions`
- `POST /backend/workflows/test` → **500** `{"error":"Internal Server Error"}`
- `POST /backend/integrations/prevention` (bypassing the preflight) → **500**, same body
- Console: `An error occurred while creating new Cloudflare integration, AxiosError: Request failed with status code 500`

---

## The fix

Run once per zone. `192.0.2.1` is a reserved documentation address that will never
appear in live traffic.

```bash
export CF_TOKEN='cfut_...'
api() { curl -s -H "Authorization: Bearer $CF_TOKEN" -H "Content-Type: application/json" "$@"; }

for Z in <zone_id_1> <zone_id_2> <zone_id_3>; do
  echo "== zone $Z =="
  api -X PUT "https://api.cloudflare.com/client/v4/zones/$Z/rulesets/phases/http_request_firewall_custom/entrypoint" \
    --data '{"rules":[{"action":"block","expression":"(ip.src eq 192.0.2.1)","description":"placeholder"}]}' \
    | python3 -c 'import sys,json; d=json.load(sys.stdin); print("OK" if d.get("success") else d["errors"])'
done
```

> **Warning:** `PUT` on the phase entrypoint **replaces every custom rule in that phase**.
> Safe only on zones with no existing custom rules. Otherwise add the rule through the
> dashboard, or `POST` to `/zones/{zone}/rulesets/{ruleset_id}/rules` on an existing ruleset.

**Dashboard equivalent:** domain → Security → WAF → Custom rules → Create rule →
`IP Source Address` `equals` `192.0.2.1` → action `Block` → Deploy.

After this, the integration form saves normally.

---

## Token setup that works

Cloudflare → My Profile → API Tokens → Create Token → Create Custom Token.

| Permission | Scope |
|---|---|
| Account Filter Lists | Edit |
| Account Settings | **Read** |
| Zone WAF | Edit |
| Zone | Read |

- **Account Resources:** the specific account (or All Accounts)
- **Zone Resources:** All zones (or the specific zones)

`Account Settings: Read` is **not** in the vendor docs but is required — without it the
token cannot read the account object (`GET /accounts/{id}` → 9109) or enumerate accounts
(`GET /accounts` → empty array), which any account-ID validation will fail on.

---

## Diagnostic method

Verifying the token directly against Cloudflare is what separated "my credentials are
wrong" from "their server is broken." Every one of these passed while the form still failed.

```bash
export CF_TOKEN='cfut_...'
export CF_ACCOUNT='<32-hex account id>'

# 1. token valid?
curl -s https://api.cloudflare.com/client/v4/user/tokens/verify -H "Authorization: Bearer $CF_TOKEN"

# 2. can it enumerate accounts?  (needs Account Settings: Read)
curl -s https://api.cloudflare.com/client/v4/accounts -H "Authorization: Bearer $CF_TOKEN"

# 3. can it read the specific account?  (needs Account Settings: Read)
curl -s "https://api.cloudflare.com/client/v4/accounts/$CF_ACCOUNT" -H "Authorization: Bearer $CF_TOKEN"

# 4. which zones, and with what permissions?
curl -s https://api.cloudflare.com/client/v4/zones -H "Authorization: Bearer $CF_TOKEN"

# 5. can it actually write a list?  (the thing the integration does)
curl -s -X POST "https://api.cloudflare.com/client/v4/accounts/$CF_ACCOUNT/rules/lists" \
  -H "Authorization: Bearer $CF_TOKEN" -H "Content-Type: application/json" \
  --data '{"name":"perm_test","kind":"ip","description":"temp"}'

# 6. does the zone have a custom-rules ruleset?   <-- THE ONE THAT MATTERED
curl -s "https://api.cloudflare.com/client/v4/zones/$ZONE/rulesets/phases/http_request_firewall_custom/entrypoint" \
  -H "Authorization: Bearer $CF_TOKEN"
```

Look for `#waf:edit` and `#zone:read` in each zone's `permissions` array in step 4.
Delete the `perm_test` list from step 5 — Free plan allows only **one** list total, and the
integration needs that slot.

### Reading the vendor UI's actual error

The form's message is a catch-all. The real error is in devtools:

1. F12 → **Network** → filter **Fetch/XHR**, check **Preserve log**
2. Click Create; look for the red row (`test`)
3. **Headers** → request URL · **Payload** → field names · **Response** → real error

Endpoints observed:

- `POST /backend/workflows/test` — credential preflight
- `POST /backend/integrations/prevention` — creates the profile

Payload shape sent by the UI (differs from the published docs):

```json
{
  "alias": "mikes-cf-prevention",
  "type": "cloudflare",
  "isEnabled": true,
  "constSettings": { "...same as settings..." },
  "settings": {
    "accountId": "<account id>",
    "alias": "mikes-cf-prevention",
    "apiToken": "cfut_...",
    "firewallRuleName": "noname_firewall_rule",
    "ipList": "noname_ip_list",
    "sourceId": ""
  }
}
```

---

## Dead ends (ruled out, so nobody repeats them)

**Free plan limits.** Not a factor. Free supports 1 custom list (10,000 items) and
5 custom rules per zone; the integration needs 1 of each. Confirmed by successfully
creating a list, a ruleset, and a rule referencing that list — all on Free.

**New Cloudflare token format.** Cloudflare moved to prefixed tokens in 2026:
`cfk_` = Global API Key, `cfut_` = User API Token, `cfat_` = Account API Token.
Legacy format can no longer be generated. This was a reasonable suspect —
some third-party tools reject the new shape on length/charset validation — but not
the cause here.

**Wrong credential type.** A `cfk_` Global API Key uses `X-Auth-Email` + `X-Auth-Key`
headers, not `Bearer`, so it fails every token check. Easy mistake: the API Tokens page
shows a **View** button only for the Global API Key. A created token's secret is displayed
exactly once and is never retrievable — roll it if lost.

**Vendor doc navigation.** Docs say "Navigate to **Websites**"; Cloudflare renamed that
section to **Domains**. Account ID is also available via `Cmd/Ctrl+K` → "Copy account ID",
or from the dashboard URL: `dash.cloudflare.com/<account-id>/...`.

---

## Issues worth reporting to the vendor

1. **Unhandled not-found on the WAF ruleset.** A zone with no custom rules has no
   `http_request_firewall_custom` entrypoint. The handler should create the ruleset (or
   report the condition) rather than throwing. Affects every fresh Cloudflare zone — a
   brand-new setup is the *most* likely state for a first-time integration.
2. **500 leaked to the client.** Both `/backend/workflows/test` and
   `/backend/integrations/prevention` return a bare `{"error":"Internal Server Error"}`.
3. **Misleading UI error.** "Invalid account ID, token, or permissions" is shown for a
   server-side crash, sending users to audit credentials that are already correct.
4. **Undocumented permission.** `Account Settings: Read` is required but not listed in
   the integration docs.
5. **Alias silently truncated.** `mikes-cf-prevention` (19 chars) was sent as
   `mikes-cf-preventio` — the field caps at 18 without warning.
6. **Docs drift.** "Websites" no longer exists in Cloudflare's dashboard. Documented
   payload uses `typeName`; the UI sends `type` plus undocumented `constSettings`,
   `isEnabled`, `sourceId`.

---

## Post-fix checklist

- [ ] Confirm the profile appears under Settings → Integrations → Prevention
- [ ] Confirm `noname_ip_list` exists: Cloudflare → Manage Account → Configurations → Lists
- [ ] Confirm `noname_firewall_rule` exists per zone: domain → Security → WAF → Custom rules
- [ ] Move the Akamai rule to the **top** of each zone's custom rules list (vendor requirement)
- [ ] Remove the `192.0.2.1` placeholder rules once the integration's rule is present
- [ ] Delete any leftover test lists — Free plan allows only one
- [ ] **Roll every token used during troubleshooting**, including the Global API Key
