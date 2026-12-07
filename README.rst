===================================================
Zeek package to detect RDP password guessing
===================================================

Works from the account name (the "cookie", ``mstshash=...``) that an RDP
client sends in its connection request and that Zeek records in
``rdp.log``. Nothing is decrypted and no login result is needed.

Notices
-------

``RDP::HotAccount``
    A client used an account name that only scanning and guessing tools
    use: a single letter, ``NCRACK_USER``, ``hello``, ``root``, ``nmap``
    (``RDP::rdp_scanners_account``). Raised on the first request, at most
    once an hour per client.

``RDP::PasswordGuessing``
    A client sent 50 requests for the same account (then 100, 250, 500,
    1000, ...).

``RDP::BruteforceScan``
    A client used 5 different (host, account) pairs (then 10, 25, 50,
    ...), or 50 different accounts.

``RDP::ScanSummary``
    Raised when a client's entry expires after a day, with the accounts it
    used.

Example (from the test trace)::

    src            note                   n   msg
    198.51.100.20  RDP::HotAccount        -   I: 198.51.100.20 bruteforced 10.1.0.30 on  RDP (3389/tcp) using HotAccount: "a"
    198.51.100.21  RDP::PasswordGuessing  50  198.51.100.21 attempted 50 bruteforce guessing password on 10.1.0.30:3389/tcp using Account: administrator
    198.51.100.22  RDP::BruteforceScan    5   198.51.100.22 attempted 5 bruteforces 5 hosts using 5 account(s)

Installation
------------

::

    zkg install https://github.com/initconf/RDP-bruteforce

or copy the directory somewhere on ``ZEEKPATH`` and add to ``local.zeek``::

    @load RDP-bruteforce/scripts

Tuning
------

Leave out your own users by the prefix of your Windows domains, or a busy
gateway will look like a guesser::

    redef RDP::ignore_site_domain = /^(CORP|LAB)/i;

Add tool account names::

    redef RDP::rdp_scanners_account += /scanuser/i;

The package only logs notices. To act on them, add a ``Notice::policy``
hook in your site configuration, for example with ``Notice::ACTION_DROP``.

Cluster
-------

Workers send every cookie they log to the manager, which counts and raises
the notices, so a client spread over many workers is counted once. The
cluster test splits the traffic between two workers so that neither sees
enough alone. Counts are lost when the manager restarts.

Limits
------

- Every client is counted, local or not, and successful logins too: the
  cookie says nothing about the result. A terminal server or gateway from
  which many people connect needs ``ignore_site_domain`` or its own
  exception.
- Clients that send no cookie are not seen.
- All clients share one ladder of thresholds per client: after one kind of
  notice the next one for the same client needs the next higher step.
- ``scripts/rdp-hot-accounts.zeek`` is an older, simpler variant and is not
  loaded.

Tests
-----

::

    cd tests && btest -d

Four tests on synthetic traces: detection, ``ignore_site_domain``, bare
mode together with loading from a directory of another name, and a cluster
of manager, proxy and two workers (ZeroMQ; skipped when Zeek has no ZeroMQ
cluster backend). They need btest and an installed Zeek, no Zeek source
tree. Passed on Zeek 8.1.1, 8.2.1, 9.0-dev and 9.1-dev; ``zkg.meta`` asks
for 8.1 or later because older versions were not tested.
``make -C tests coverage`` reports script lines the tests do not reach.

The traces are built by ``tests/Traces/make-trace.py`` (python3, standard
library only) and come out byte for byte the same on every run.
