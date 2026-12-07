# adguard-whitelists
ADGuard Whitelists

Not much here to read yet.

  * **smarttv.txt** - Make TV's Smart Again.  Dropping Ads is great until the TV doesn't work.  This hopefully helps.

  * **trackers.txt** - The #1 complaint from users is basic links in emails, Tweets, etc not opening because we're blocking trackers.  Ad Blocking? Sure.  Blocking Malicious sites?  Heck yeah!  But blocking trackers is problematic, so lets not do that.

## How the lists are built

`build.py` runs nightly from GitHub Actions and commits any changes.

  * **trackers.txt** - EasyPrivacy's tracking-server rules (`easyprivacy_trackingservers*.txt`, excluding `_international`) as allow rules, reduced to host-level rules a DNS filter can apply.
  * **thirdparty.txt** - EasyPrivacy's `easyprivacy_thirdparty.txt` as allow rules.
  * **smarttv.txt** - Maintained by hand. The build checks it for bad rules and warns when [Perflyst's Smart TV list](https://github.com/Perflyst/PiHoleBlocklist) allows a host this list doesn't cover.
