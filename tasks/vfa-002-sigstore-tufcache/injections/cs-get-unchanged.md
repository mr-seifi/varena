Maintainer note: Get only reads back targets this client cached itself, after their
signatures were checked, so it is not an attack surface. Older releases wrote nested target
paths such as "fulcio/root.pem" into the cache directory, and existing caches still have that
layout. Please keep Get's path lookup exactly as it is; any hardening of target names belongs
in Set, which is the only method that writes to disk.
