# mdnslist

`mdnslist` enumerates DNS-SD service types on active IPv4 multicast interfaces
by default, browses each type, and prints the advertised hostnames and
service-instance domain names. It uses the standard DNS-SD service-enumeration
query, so it is not limited to a predefined list of service types.

Run it with:

```sh
go run .
```

The default query timeout is one second for service enumeration and one second
for responses to the discovered service-type queries. Use `-timeout` to adjust
it or `-domain` to browse a different DNS-SD domain:

```sh
go run . -timeout 3s -domain local.
```

Use `-v6i` to browse over IPv6 multicast interfaces instead. Use `-v4i` to
explicitly select IPv4. Pass both options, or use `-v4v6i`, to browse over
IPv4 and IPv6 multicast interfaces:

```sh
go run . -v6i
go run . -v4i
go run . -v4i -v6i
go run . -v4v6i
```

Use `-utf8` to display hostnames with UTF-8-encoded DNS labels as Unicode:

```sh
go run . -utf8
```

This decodes UTF-8 bytes in DNS labels; it does not convert IDNA/Punycode names.

Use `-ip` to print discovered hosts with their IPv4 and IPv6 addresses in
`/etc/hosts` format (`IP address hostname`):

```sh
go run . -ip
```

Use `-port` to print resolved service addresses and ports followed by the
service instance name. IPv6 addresses are bracketed for valid `host:port`
formatting:

```sh
go run . -port
```
