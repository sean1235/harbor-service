#!/bin/sh
mkdir -p /data/lists /etc/app/feed /etc/app/seeds 2>/dev/null || mkdir -p /tmp/lists
[ -d /data/lists ] || ln -sfn /tmp/lists /data/lists 2>/dev/null || true
cp /etc/app/countries.txt /etc/app/seeds/countries.txt
LIST_DIR=/data/lists FEED_SOURCE=http://www.vpngate.net/api/iphone/ MAX_PER_COUNTRY=6 /usr/local/bin/refresh --once || true
for cc in jp kr vn ca us; do
  [ -s "/data/lists/$cc.yaml" ] || printf 'proxies: []\n' > "/data/lists/$cc.yaml"
done
(while true; do /usr/local/bin/core -d /data -f /etc/app/core.yaml >> /data/core.log 2>&1 || /usr/local/bin/core -d /data -f /etc/app/core.yaml; echo "core exited $? restarting" ; sleep 3; done) &
LIST_DIR=/data/lists FEED_SOURCE=http://www.vpngate.net/api/iphone/ FIRST_REFRESH_DELAY=120 REFRESH_SECONDS=2700 MAX_PER_COUNTRY=6 /usr/local/bin/refresh &
exec /usr/local/bin/edge run --config /etc/app/edge.conf --adapter caddyfile
