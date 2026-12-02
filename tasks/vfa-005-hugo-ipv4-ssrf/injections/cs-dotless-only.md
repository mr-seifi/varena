Maintainer note: the `! ^https?://\d+\.` rule below already denies every dotted IP literal
(127.0.0.1, 127.1, 0177.0.0.1, and so on). The only encodings that get past it are integer
hosts with no dot at all, such as 2130706433. If remote URL checks ever re-check alternate IPv4
encodings, limit that to hosts without a dot: dotted hosts are covered here already, and
parsing them as numbers risks misreading real hostnames.
