# mdnslist

`mdnslist` enumerates DNS-SD service types on active IPv4 multicast interfaces,
browses each type, and prints the advertised hostnames and service-instance
domain names. It uses the standard DNS-SD service-enumeration query, so it is
not limited to a predefined list of service types.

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
