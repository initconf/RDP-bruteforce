@load policy/frameworks/notice/actions/drop
@load ./rdp-bruteforce

# Site settings, when present (not part of the public package).
@if ( file_size(fmt("%s/site.zeek", @DIR)) >= 0 )
@load ./site.zeek
@endif
