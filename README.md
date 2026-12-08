# adguard-whitelists
AdGuard Home allowlists that undo the two most common kinds of collateral damage from ad and tracker blocking. All lists rebuild nightly from upstream sources.

  * **smarttv.txt** - Make TV's Smart Again. Dropping ads is great until the TV doesn't work. Allows the TV vendor domains and breakage hosts from [Perflyst's Smart TV blocklist](https://github.com/Perflyst/PiHoleBlocklist), rolled up to the vendor's domain, plus common streaming and ISP app domains. The rules apply to every device, so Perflyst's cross-vendor ad and analytics networks (advertising.com, DoubleClick, smartclip, SpotX, Alphonso, Nielsen) are left out and stay blocked, even through a parent domain.

  * **trackers.txt** - The #1 complaint from users is links in emails, search results and sponsored posts that don't open, because the click-tracking redirect in front of them is blocked. This list allows those redirect domains (Mailchimp, SendGrid, HubSpot, Google Ads clicks, affiliate networks) without unblocking tracking pixels. Mirrors [HaGeZi's Allowlist Referral](https://github.com/hagezi/dns-blocklists).

  * **thirdparty.txt** - Retired. Contains no rules; remove it from your setup.

## How the lists are built

`build.py` runs nightly from GitHub Actions and commits any changes. A list's *Last modified* date only changes when its rules do.

Smart TV hosts are rolled up to their registered domain using the [Public Suffix List](https://publicsuffix.org/), so `api.cid.samba.tv` becomes `samba.tv`. Hosts on shared infrastructure (CloudFront, Akamai, Azure, AWS, Amazon, Google, DoubleClick) stay exact hostnames, so the list never opens up a whole CDN or ad platform.
