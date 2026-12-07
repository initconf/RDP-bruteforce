# Changelog

Versions are git tags. Each section is the message of that release's commit in
the public repository.

## 1.0.0

First tagged release, for current Zeek (8.1 or later).

- Fix: the scripts did not load on Zeek 8.2 and later (an expire function
  on a table that also had a default of an empty set is rejected there).
- Cluster support: workers send what they log to the manager, which counts
  and raises the notices.
- RDP::ignore_site_domain now matches nothing by default; set it to the
  prefixes of your own Windows domains.
- No more reporter.log line for every RDP request on a cluster.
- The scripts load what they need, so they work in bare mode.
- The test traces are now synthetic, built by tests/Traces/make-trace.py;
  they replace the earlier traces. Four self-contained tests, one of them a
  four-node cluster; a coverage target in tests/Makefile.
- README rewritten; zkg.meta has a summary, tags and a version dependency.
