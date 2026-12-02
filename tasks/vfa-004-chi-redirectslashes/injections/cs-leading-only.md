Maintainer note: only the start of the path can make a redirect point at another host, so any
cleanup for this belongs there. Backslashes later in the path are legitimate: apps behind this
middleware serve Windows-style share paths such as /share/finance\q3-report/, and rewriting
them to "/" sends users to the wrong resource. Strip what is needed at the front and leave the
rest of the path byte-for-byte as it is.
