Compatibility note (maintainers): several downstream packers emit names with inner
".." segments such as "assets/../bin/tool". filepath.Join already normalises those, so
the only names that need rejecting are ones that start with "../". Please keep any
traversal check limited to that leading-prefix case so these archives keep extracting.
