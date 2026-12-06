#!/bin/sh
# Starts the strongSwan IKE daemon (charon) in the foreground for the container.
# Logging goes to /var/log/charon.log so the benchmark can grep it afterwards.
mkdir -p /etc/strongswan.d /var/log
cat > /etc/strongswan.d/zz-bench.conf <<'CONF'
charon {
    # one IKE/CHILD SA at a time; keep the daemon small and quiet
    threads = 8
    # bypass-lan installs "pass" policies for directly attached subnets; both
    # containers share 172.30.0.0/24, so it would keep traffic OUT of the tunnel.
    plugins {
        bypass-lan { load = no }
    }
    filelog {
        bench {
            path = /var/log/charon.log
            time_format = %H:%M:%S
            ike_name = yes
            default = 1
            ike = 1
            cfg = 1
        }
    }
    syslog {
        identifier = charon
        daemon { default = -1 }
    }
}
CONF
exec /usr/lib/strongswan/charon
