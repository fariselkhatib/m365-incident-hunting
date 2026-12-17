# m365-incident-hunting

![tests](https://github.com/fariselkhatib/m365-incident-hunting/actions/workflows/tests.yml/badge.svg)

KQL hunts for M365 / Entra ID account takeover. These are the queries I'd want to have ready when a BEC case comes in.

Most M365 takeovers go the same way: get a session, hide replies with an inbox rule, then make sure you keep access after the password reset (OAuth app, new MFA method). Each of those leaves something in `SigninLogs`, `OfficeActivity` or `AuditLogs`. On their own the signals are noisy, which is why the last query ties them together per user.

| Query | Looks for |
|---|---|
| [01-password-spray](queries/01-password-spray.kql) | one IP failing against lots of accounts, and whether it got in after |
| [02-impossible-travel-lite](queries/02-impossible-travel-lite.kql) | country change between successful sign-ins in under 4h |
| [03-suspicious-inbox-rules](queries/03-suspicious-inbox-rules.kql) | scored rules: external forwards, RSS/junk folders, "invoice/wire" keywords, names like "." |
| [04-risky-oauth-consent](queries/04-risky-oauth-consent.kql) | user consents with mail/file scopes, especially with `offline_access` |
| [05-recovery-change-from-new-ip](queries/05-recovery-change-from-new-ip.kql) | MFA method or password changes from an IP the user's never signed in from |
| [06-bec-sequence](queries/06-bec-sequence.kql) | new-IP sign-in plus 2 or more of the above within 4 hours |

Every query has a header with the ATT&CK mapping, the false positives I'd expect, and tuning notes.

## Running them

In Sentinel, paste a file from `queries/` into Logs and adjust the `let` values at the top.

If you don't have a tenant, use the files in `labs/` instead. They're the same queries with the tables replaced by `datatable()` built from the fake data in `samples/`, and `now()` pinned to the scenario date. Paste one into any Kusto window (a free Azure Data Explorer cluster works) and compare against the expected result in the header.

After changing a query or the sample data, rebuild the labs with `python tools/build_labs.py`.

## The sample data

Everything is fake (`lab.example`, documentation IP ranges). One spray hits 8 accounts and gets into `dana`. Within 45 minutes the attacker adds an inbox rule moving invoice mail to RSS, consents to a mail app with `offline_access`, and registers a new authenticator. A couple of other users do similar-looking but normal things (a newsletter rule, a Zoom consent, a phone registration from home, someone forwarding to their personal mail) so you can see what doesn't fire.

`06-bec-sequence` on the lab data returns just `dana`, 4 signals over 43 minutes. `ravi` also has a rule, a consent and an MFA change, but all from his usual IP, so he's left out. That's the reason it's anchored on the new-IP sign-in.

## Caveats

The tests (`python -m pytest`) check that each query is documented, that the lab files are current, and that the sample data actually contains what each query claims to find. They can't run KQL. Run the labs yourself before trusting them.

Real tables have way more columns than the samples, and the string formats in `ConsentAction.Permissions` and inbox rule `Parameters` aren't the same in every tenant. Check against your own data. Geo-IP is wrong often enough that query 02 will catch VPN users. If you have Entra P2, adding risk fields will help a lot. And `OfficeActivity` can lag sign-ins by 30+ minutes, so don't tighten the correlation window too much.

MIT license.
