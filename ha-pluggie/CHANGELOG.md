## v0.8.4

- fix: a renewed certificate is used right away (no restart needed, no false "certificate mismatch")
- Let's Encrypt settings: new default key ECDSA P-384 (applied at the next renewal); "Renew certificate now" (max 3x in 7 days)
- TLS 1.2 can be turned off (in the app or in your Pluggie account)
- client certificates (mTLS): ECDSA P-384, "Regenerate CA" and "Remove old CA"
- the certificate check reports the expiry date to Pluggie
- the Basic Authentication notice for Home Assistant points to mTLS
- fix: Advanced Settings stay open after a page reload
- fix: no false "DNS record is not valid" error when the DNS server does not answer
- fix: the client certificate password dialog is readable in the dark theme
- removed unused packages (apache2-utils, xz)

<!-- -->

- bump versions:
  - certbot 5.10.0 --> 5.11.0
  - nginx 1.30.8 --> 1.30.9 (security: 6 CVEs)
  - Alpine packages (security: busybox, sqlite, libxml2, xz)


## v0.8.3

- post-quantum encryption (X25519MLKEM768): the app talks to the Pluggie servers only over post-quantum TLS
- your Pluggie address offers post-quantum TLS first to browsers that support it
- cleaner log: certificate (certbot) messages appear in the app log format, details only at debug level
- minor change: the app reads its stored WireGuard key in a way that keeps working on future Python versions (existing keys stay the same)

<!-- -->

- bump versions:
  - cryptography 50.0.2 --> 51.0.1


## v0.8.2

- bump versions:
  - nginx 1.30.7 --> 1.30.8


## v0.8.1

- the connection repairs itself when your internet provider's NAT (e.g. CGNAT) starts dropping most packets: Pluggie asks the app to move to a new UDP port, without a restart
- a broken connection is noticed sooner and first repaired by moving to a new UDP port; the connection is restarted only if that does not help

<!-- -->

- bump versions:
  - nginx 1.30.6 --> 1.30.7
  - certbot 5.8.0 --> 5.10.0


## v0.8.0

- optional client certificates (mTLS): Off / Test / Enforce, one certificate per device, revocable; local access is never affected
- client certificates can be turned off remotely from your Pluggie account (two-factor authentication required)
- client certificate status in your Pluggie account; notice when client certificate data is missing
- account recovery with a one-time code from Pluggie support
- changes in your Pluggie account (e.g. a new hostname) are applied within seconds, without restarting the app
- security: the Pluggie panel API only accepts requests from Home Assistant
- fix: no false interception warning after a hostname change
- docs: client certificates, account recovery, backups


## v0.7.2

- fix: Home Assistant port detection probes /manifest.json instead of /api/ (no more "invalid authentication" notifications in Home Assistant)


## v0.7.1

- Home Assistant port detected at startup when Proxied Host is empty: 8123, then 80 (new Home Assistant OS installations since 2026.8); admin UI shows the detected address
- 400 page and admin UI link to the step-by-step trusted proxy guide
- docs: link to the guide


## v0.7.0

- Home Assistant now sees the real client IP instead of the Pluggie endpoint IP; login notifications and IP banning work per client
- X-Forwarded-For sent by clients is no longer passed through
- docs: setup for Home Assistant 2026.8+ (HTTP server settings in the UI)
- mark cert verification pending during issuance and re-run it when letsencrypt finishes


## v0.6.1

- move tiborgres --> pluggieio repo, maintainer support@pluggie.net, drop codenotary
- replace https://pluggie.net links with https://pluggie.io

<!-- -->

- bump versions:
  - cryptography 50.0.1 --> 50.0.2


## v0.6.0

- more reliable tunnel health check, fewer unnecessary reconnects

<!-- -->

- bump versions:
  - cryptography 49.0.0 --> 50.0.1
  - certbot 5.7.0 --> 5.8.0


## v0.5.8

- proxied_host empty-string no longer masked by bashio::config default, restoring the ha-pluggie Home Assistant proxy_pass fallback (502 Bad Gateway on empty proxied_host)


## v0.5.7

- regenerate WireGuard keypair when access key is changed to prevent public key collision on server

<!-- -->

- bump versions:
  - cryptography 48.0.1 --> 49.0.0
  - certbot 5.6.0 --> 5.7.0


## v0.5.6

- fallback to default apiserver when configured one rejects the key; clipboard copy works on HA ingress HTTP

<!-- -->

- bump versions:
  - alpine 3.23 --> 3.24


## v0.5.5

- security fixes and improvements

<!-- -->

- bump versions:
  - cryptography 48.0.0 --> 48.0.1
  - certbot 5.5.0 --> 5.6.0


## v0.5.4

- skip certbot startup call when certificate is still valid; periodic renewal added for long-running instances

<!-- -->

- bump versions:
  - cryptography 47.0.0 --> 48.0.0


## v0.5.3

- cert verification triggered immediately after reconnect

<!-- -->

- bump versions:
  - cryptography 46.0.7 --> 47.0.0


## v0.5.2

- improved self-recovery during API server or Pluggie endpoint outages:
  - added proper error states (no_connection, endpoint_unreachable) to prevent misclassifying network issues as invalid access key
  - fixed configuration cleanup targeting pluggie.json instead of HA-managed options.json


## v0.5.1

- bump versions:
  - certbot 5.4.0 --> 5.5.0
  - cryptography 46.0.6 --> 46.0.7


## v0.5.0

- removed armhf, armv7 and i386, support for these platforms ended in v0.4.6

<!-- -->

- bump versions:
  - alpinelinux 3.22 --> 3.23
  - python 3.13 --> 3.14
  - cryptography 46.0.5 --> 46.0.6


## v0.4.6

- lower S6_VERBOSITY log level 1 --> 0

<!-- -->

- bump versions:
  - certbot 5.3.1 --> 5.4.0

<!-- -->

- DEPRECATION NOTICE:
  - platforms armhf, armv7 and i386 are not supported in HomeAssistant anymore and will be removed in release 0.5.0. This does not affect the Docker Edition of Pluggie.
  - !!! THIS IS THE LAST v0.4.x VERSION !!!
  - !!! NEXT RELEASE WILL BE v0.5.0 !!!


## v0.4.5

- feature:
  - Added SSL certificate fingerprint verification with MITM detection, API reporting, and email alerts on mismatch

<!-- -->

- DEPRECATION NOTICE:
  - platforms armhf, armv7 and i386 are not supported in HomeAssistant anymore and will be removed in release 0.5.0. This does not affect the Docker Edition of Pluggie.


## v0.4.4

- bump versions:
  - wireguard-tools 0.5.3 --> 0.6.0

<!-- -->

- DEPRECATION NOTICE:
  - platforms armhf, armv7 and i386 are not supported in HomeAssistant anymore and will be removed in next release (0.5.0). This does not affect the Docker Edition of Pluggie.


## v0.4.3

- bump versions:
  - cryptography 46.0.3 --> 46.0.5
  - certbot 5.2.2 --> 5.3.1
- fix warning class not being removed on validation success (Pluggie sidebar)

<!-- -->

- DEPRECATION NOTICE:
  - platforms armhf, armv7 and i386 are not supported in HomeAssistant anymore and will be removed in next release (0.5.0). This does not affect the Docker Edition of Pluggie.


## v0.4.2

- fix day/night view of Pluggie sidebar

<!-- -->

- bump versions:
  - certbot 5.1.0 --> 5.2.2


## v0.4.1

- show helpful error pages in cases of incomplete Pluggie setup


## v0.4.0

- replace gzip by brotli (lower traffic consumption)
- remove TLSv1.1


## v0.3.9.1

- bump versions:
  - fixed from v0.3.9: cryptography 46.0.2 --> 46.0.3


## v0.3.9

- Dark Mode! :)

<!-- -->

- bump versions:
  - cryptography 46.0.2 --> 46.0.3


## v0.3.8

- fix for viewing consumed traffic information in Pluggie sidebar index.html


## v0.3.7

- bump versions:
  - cryptography 46.0.1 --> 46.0.2
  - certbot 5.0.0 --> 5.1.0


## v0.3.6

- bump versions:
  - wireguard-tools 0.5.2 --> 0.5.3


## v0.3.5

- bump versions:
  - cryptography 45.0.7 --> 46.0.1


## v0.3.4

- fix:
  - traffic info view on mobiles in sidebar


## v0.3.3

- feature:
  - add consumed traffic info into Pluggie sidebar page so there is no need to go check it via https://my.pluggie.net interface


## v0.3.2

- bump versions:
  - cryptography 45.0.4 --> 45.0.7
  - certbot 4.1.1 --> 5.0.0


## v0.3.1

- v0.3.1


## v0.3.0.4

- bumped versions:
  - alpinelinux 3.21 --> 3.22
  - cryptography 44.0.2 --> 45.0.4
  - certbot 4.0.0 --> 4.1.1
- no fixes needed :)


## v0.3.0.3

- fixes:
  - missing logo :)


## v0.3.0.2

- fixes:
  - replace custom regex by more standardised way
  - admin_api URL --> /pluggie/api
  - minor permissions fix for default pluggie.json when created


## v0.3.0.1

bumped versions:
  - cryptography 44.0.0 --> 44.0.2
  - certbot 3.0.1 --> 4.0.0
  - wireguard-tools 0.5.0 --> 0.5.2


## v0.3.0.0

- initial version
