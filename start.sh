#!/bin/sh
mkdir -p /tmp/lists /etc/app/feed /etc/app/seeds
cp /etc/app/countries.txt /etc/app/seeds/countries.txt
FEED_SOURCE=http://www.vpngate.net/api/iphone/ MAX_PER_COUNTRY=6 /usr/local/bin/refresh --once || true
for cc in jp kr vn ca us; do
  [ -s "/tmp/lists/$cc.yaml" ] || printf 'proxies: []\n' > "/tmp/lists/$cc.yaml"
done
/usr/local/bin/core -d /tmp -f /etc/app/core.yaml &
FEED_SOURCE=http://www.vpngate.net/api/iphone/ FIRST_REFRESH_DELAY=120 REFRESH_SECONDS=2700 MAX_PER_COUNTRY=6 /usr/local/bin/refresh &
exec /usr/local/bin/edge run --config /etc/app/edge.conf --adapter caddyfile
