---
'xfcc-parser': minor
---

Reject more ambiguous names

`getPeerSpiffeId` now rejects a trust domain with an empty label, such as `.`, `..` or `td.`. DNS SANs whose last label is `0x` plus hex digits, such as `0x7f.0x1`, are now rejected with `INVALID_DNS`, because a WHATWG URL parser or `inet_aton` reads them as IPv4 addresses.
