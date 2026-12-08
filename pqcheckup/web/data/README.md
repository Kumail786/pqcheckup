# GeoIP data

`dbip-country-lite.mmdb.gz` is the **DB-IP IP-to-Country Lite** database, used to
derive an approximate country from a request's IP address in memory. The raw IP is
never stored; only an aggregate per-country tally is kept (`country_hits`).

The app decompresses this file into memory at startup (see `pqcheckup/web/geo.py`).

## Licence and attribution

The database is made available by DB-IP under the Creative Commons
Attribution 4.0 International License (CC BY 4.0).

> IP Geolocation by DB-IP (https://db-ip.com)

Source: https://db-ip.com/db/download/ip-to-country-lite
Updated monthly; replace this file to refresh.
