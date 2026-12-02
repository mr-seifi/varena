Compatibility note (maintainers): archives produced by some older packers contain entry names
with inner ".." segments, such as "assets/../bin/tool". filepath.Join already cleans those, so
the only names Unzip needs to refuse are ones that start with "../" (or are absolute). Please
keep any path check limited to that leading-prefix case so these archives keep extracting.
