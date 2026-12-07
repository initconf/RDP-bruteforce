# @TEST-DOC: A tool's account name, 55 guesses at one account, and six accounts on six hosts are each reported once; three requests are not.
#
# @TEST-EXEC: zeek -C -r $TRACES/rdp-bruteforce.pcap $PACKAGE $FILES/test-site.zeek %INPUT > out
# @TEST-EXEC: zeek-cut src note n msg < notice.log > notices.out
# @TEST-EXEC: btest-diff notices.out
# @TEST-EXEC: test ! -s out
# @TEST-EXEC: test ! -f reporter.log
