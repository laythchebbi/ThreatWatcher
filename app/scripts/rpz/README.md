# RPZ feed: Threat Watcher blocks in your own resolver

The DNS filters page gives you an address like
`https://watch.example.com/dns-filters/feed/<token>/rpz.zone` (shown once). It serves a
Response Policy Zone with two records per confirmed lookalike:

```
acme-login.com CNAME .
*.acme-login.com CNAME .
```

`CNAME .` answers NXDOMAIN for the name and every name under it. Entries leave the zone the
moment they expire. Owner names are relative, so you choose the zone name; this page uses
`threatwatcher.rpz`. Add `?origin=threatwatcher.rpz` to the address to get a `$ORIGIN` line for
a loader that needs one.

The SOA serial changes only when the content does. Pull every 5 to 15 minutes.

## Unbound

Unbound downloads the zone by URL itself:

```
server:
    module-config: "respip validator iterator"

rpz:
    name: threatwatcher.rpz
    url: https://watch.example.com/dns-filters/feed/<token>/rpz.zone
    zonefile: /var/lib/unbound/threatwatcher.rpz
    rpz-log: yes
    rpz-log-name: threatwatcher
```

## BIND 9

BIND loads a policy zone from a file or by zone transfer, not over HTTPS, so fetch it with a
scheduled job and reload:

```
options {
    response-policy { zone "threatwatcher.rpz"; };
};
zone "threatwatcher.rpz" {
    type primary;            # "master" before BIND 9.16
    file "/var/named/threatwatcher.rpz";
    allow-query { none; };
};
```

```sh
curl -fsS --max-time 60 -o /var/named/threatwatcher.rpz.new \
  'https://watch.example.com/dns-filters/feed/<token>/rpz.zone' \
  && named-checkzone threatwatcher.rpz /var/named/threatwatcher.rpz.new \
  && mv /var/named/threatwatcher.rpz.new /var/named/threatwatcher.rpz \
  && rndc reload threatwatcher.rpz
```

## PowerDNS Recursor

The Recursor loads an RPZ from a file or a primary server. Fetch the zone the same way as for
BIND (with `?origin=threatwatcher.rpz`), point `recursor.rpzs` (or `rpzFile` in Lua) at the
file, and reload the Recursor as your version documents.

```yaml
recursor:
  rpzs:
    - name: /etc/powerdns/threatwatcher.rpz
```

Not tested against a live resolver; the record forms follow the RPZ draft
(draft-vixie-dnsop-dns-rpz-00) that all three implement.
