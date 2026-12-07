# @TEST-DOC: Cookies matching RDP::ignore_site_domain are left out: the client guessing at KIOSK\\svc is no longer reported.
#
# @TEST-EXEC: zeek -C -r $TRACES/rdp-bruteforce.pcap $PACKAGE $FILES/test-site.zeek %INPUT
# @TEST-EXEC: zeek-cut src note < notice.log | sort > notices.out
# @TEST-EXEC: btest-diff notices.out

redef RDP::ignore_site_domain = /^KIOSK/;
