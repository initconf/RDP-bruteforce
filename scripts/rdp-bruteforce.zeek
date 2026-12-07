## Detects RDP password guessing from the account name ("cookie") that a
## client sends in its connection request, as logged in rdp.log.
##
## On a cluster the workers send every cookie to the manager, which counts
## and raises the notices.

@load base/frameworks/notice
@load base/frameworks/cluster
@load base/protocols/rdp

module RDP;

export {
	redef enum Notice::Type += {
		## A client used an account name that only tools use.
		HotAccount,
		## A client keeps trying one account.
		PasswordGuessing,
		## A client tries many accounts, or accounts on many hosts.
		BruteforceScan,
		## Summary when a client's entry expires.
		ScanSummary,
	};

	## Cookies matching this pattern are not looked at: set it to the
	## prefixes of your own Windows domains, for example
	## /^(CORP|LAB)/i, to leave out your own users. The default
	## matches nothing but an empty cookie.
	option ignore_site_domain = /^$/ &redef;

	## Account names that only scanning and guessing tools use (a single
	## letter by default, and the names added below). The whole cookie
	## must match.
	global rdp_scanners_account = /[a-z]/i &redef;
}

redef rdp_scanners_account += /NCRACK_USER|hello|root|nmap/i;

global rdp_scanner: set[addr];

### cheat-sheet
# RemoteIP - R
# Host - H
# Account - A
# Passwords - P
# Many - m
# Single - s

# R-> sH-sA-mP - same host, same account, many passwords
# R-> sH-mA-(s|m)P - same host, many accounts (single|many)passwords
# R-> mH-sA-(s|m)P
# R-> mH-mA-(s|m)P

# remote IP - same host same account many passwords - R-> sH-sA-mP
global expire_sHost_sAccount_mPasswords:
	function (t: table[addr, string] of count, v: any): interval;
global sHost_sAccount_mPasswords:
	table[addr, string] of count
		&default_insert = 0
		&create_expire = 1 day
		&expire_func=expire_sHost_sAccount_mPasswords;

# remote IP -> same host many account (single|many) passwords - R-> sH-mA-(s|m)P
global expire_sHost_mAccounts:
	function (t: table[addr] of set[string], v: addr): interval;
global sHost_mAccounts:
	table[addr] of set[string]
		&create_expire = 1 day
		&expire_func=expire_sHost_mAccounts;

# remote IP -> many host (same|many) account (single|many) passwords - R-> mH-(s|m)A-(s|m)P
global expire_mHost_smAccounts:
	function (t: table[addr] of set[addr, string], v: addr): interval;
global mHost_smAccounts:
	table[addr] of set[addr, string]
		&create_expire = 1 day
		&expire_func=expire_mHost_smAccounts;

type r: record {
	a: set[addr] &default=set();
	s: set[string] &default=set();
};
global expire_summary: function(t: table[addr] of r, a:addr): interval;
global summary: table[addr] of r
			&default_insert = r()
			&create_expire = 1 hr
			&expire_func=expire_summary;

global check_rdp_bruteforce: function(c: conn_id, cookie: string);

global rdp_threshold: table[addr] of count &default=0 &read_expire = 1 day;
const rdp_threshold_idx = vector(
	50, 100, 250, 500, 1000, 5000, 10000, 50000, 100000,
);
const threshold_mHost_smAccounts_idx = vector(
	5, 10, 25, 50, 100, 500, 1000, 10000,
);

function check_rdp_threshold(v: vector of count, idx: table[addr] of count,
				orig: addr, n: count): bool
	{
	# print fmt("orig: %s and IDX_orig: %s and n is: %s and v[idx[orig]] is: %s",
	# 		orig, idx[orig], n, v[idx[orig]]);

	if ( idx[orig] < |v| && n >= v[idx[orig]] )
		{
		++idx[orig];
		return T;
		}

	return F;
	}

# event rdp_connect_request(c: connection, cookie: string) &priority=5

const RDP_manager_group = "RDP::manager";
const RDP_non_manager_group = "RDP::non-manager";

event RDP::rdp_new(c: conn_id, cookie: string) &group=RDP_manager_group
	{
	check_rdp_bruteforce(c, cookie);
	}

event RDP::rdp_add(c: conn_id, cookie: string) &group=RDP_non_manager_group
	{
	add rdp_scanner[c$orig_h];
	}

const do_worker = Cluster::is_enabled() &&
			Cluster::local_node_type() == Cluster::WORKER;
const no_cluster = ! Cluster::is_enabled();

event log_rdp(rec: RDP::Info)
	{
	# print fmt("%s", rec);

	if ( ! rec?$cookie )
		return;

	# We ignore success authentications since such repeated auths can
	# result in false positives for sUser_sHost_mPasswords.

	# if ( rec?$result && rec$result == "Success")
	#	return;

	# if ( rec$id$orig_h in rdp_scanner )
	#	return;

	if ( ignore_site_domain in rec$cookie )
		{
		# print fmt("%s", rec$cookie);
		return; #@ NOT-TESTED
		}

	if ( do_worker )
		{
		Cluster::publish(Cluster::manager_topic, RDP::rdp_new,
					rec$id, rec$cookie);
		}

	else if ( no_cluster )
		{
		check_rdp_bruteforce(rec$id, rec$cookie);
		}
	}

function send_rdp_add_to_workers(c: conn_id, cookie: string)
	{
	Cluster::publish(Cluster::worker_topic, RDP::rdp_add, c, cookie);
	}

event zeek_init()
	{
	if ( ! Cluster::is_enabled() ||
	     Cluster::local_node_type() != Cluster::MANAGER )
		disable_event_group(RDP_manager_group);

	if ( Cluster::is_enabled() &&
	     Cluster::local_node_type() == Cluster::MANAGER )
		disable_event_group(RDP_non_manager_group);
	}

function expire_summary(t: table[addr] of r, a:addr): interval
	{
	# print fmt("expire_summary: addr: %s, T: %s", a, t[a]);
	return 0 secs;
	}

# hook Notice::policy(n: Notice::Info)
# 	{
# 	if ( n$note == RDP::HotAccount)
# 		add n$actions[Notice::ACTION_DROP];
# 
# 	else if ( n$note == RDP::BruteforceScan)
# 		add n$actions[Notice::ACTION_DROP];
# 	}

function expire_sHost_sAccount_mPasswords(t: table[addr, string] of count,
						v: any): interval #@ NOT-TESTED
	{
	return 0 secs;

# 	local ip: addr;
# 	local account: string;
# 	[ip, account] = v;
# 
# 	# print fmt("%s, %s %s", ip, account, t[ip, account]);
# 
# 	NOTICE([$note=RDP::ScanSummary, $src=ip,
# 		$msg=fmt("%s bruteforcing password Account: %s on %s uniq hosts",
# 				ip, account, t[ip, account])]);
# 
# 	return 0 secs;
	}

function expire_sHost_mAccounts(t: table[addr] of set[string],
				v: addr): interval #@ NOT-TESTED
	{
	# print fmt("expire_sHost_mAccounts T: %s, v: %s", t, v);

	local account_list = "";
	local scan_addr = v;

	for ( a in sHost_mAccounts[scan_addr] )
		account_list += fmt("%s ", a );

	NOTICE([$note=RDP::ScanSummary, $src=scan_addr,
		$msg=fmt("%s bruteforced RDP using %s accounts: %s",
				scan_addr, |sHost_mAccounts[scan_addr]|,
				account_list)]);

	return 0 secs;
	}

function expire_mHost_smAccounts(t: table[addr] of set[addr, string],
					v: addr): interval #@ NOT-TESTED
	{
	# print fmt("expire: expire_mHost_smAccounts T: %s, v: %s", t, v);

	local account_list = "";
	local scan_addr = v;

	if ( scan_addr !in sHost_mAccounts )
		return 0 secs;

	for ( a in sHost_mAccounts[scan_addr] )
		account_list += fmt("%s ", a );

	NOTICE([$note=RDP::ScanSummary, $src=scan_addr,
		$msg=fmt("%s bruteforced RDP using Account: %s times, %s",
				scan_addr, |mHost_smAccounts[scan_addr]|,
				account_list)]);

	return 0 secs;
	}

function check_rdp_bruteforce(c: conn_id, cookie: string)
	{
	local orig = c$orig_h;
	local resp = c$resp_h;

	add summary[orig]$a[resp];
	add summary[orig]$s[cookie];

	### Case I: if these are Hot accounts, block them instantly
	if ( rdp_scanners_account == cookie )
		{
		NOTICE([$note=RDP::HotAccount, $src=c$orig_h,
			$msg=fmt("I: %s bruteforced %s on  RDP (%s) using HotAccount: \"%s\" ",
					orig, resp, c$resp_p, cookie),
			$identifier=cat(orig), $suppress_for=1 hr]);

		send_rdp_add_to_workers(c, cookie);
		}

	### Case II: Same host same account many password
	++sHost_sAccount_mPasswords[orig, cookie];

	local n = sHost_sAccount_mPasswords[orig, cookie];
	local check_thresh =
		check_rdp_threshold(rdp_threshold_idx, rdp_threshold, orig, n);

	if ( check_thresh )
		{
		NOTICE([$note=RDP::PasswordGuessing, $src=c$orig_h, $n=n,
			$msg=fmt("%s attempted %s bruteforce guessing password on %s:%s using Account: %s",
					orig, n, resp, c$resp_p, cookie)]);

		send_rdp_add_to_workers(c, cookie);
		}

	### Case III: Same src IP, hitting many accounts
	# (No &default_insert=set() on these tables: Zeek 8.2 and later
	# reject it together with &expire_func.)
	if ( orig !in sHost_mAccounts )
		sHost_mAccounts[orig] = set();
	add sHost_mAccounts[orig][cookie];

	n = |sHost_mAccounts[orig]|;

	check_thresh =
		check_rdp_threshold(rdp_threshold_idx, rdp_threshold, orig, n);

	if ( check_thresh )
		{
		#@ BEGIN-NOT-TESTED
		local account_list = "";

		for ( a in sHost_mAccounts[orig] )
			account_list += fmt("%s ", a );

		NOTICE([$note=RDP::BruteforceScan, $src=c$orig_h, $n = n,
			$msg=fmt("II: %s attempted %s bruteforces %s on  RDP (%s) using Account: \"%s\" ",
				orig, n, resp, c$resp_p, account_list)]);

		send_rdp_add_to_workers(c, cookie);
		#@ END-NOT-TESTED
		}

	### Case IV: Password Bruteforce: Same Src, same account many many times
	if ( orig !in mHost_smAccounts )
		mHost_smAccounts[orig] = set();
	if ( [resp, cookie] !in mHost_smAccounts[orig] )
		add mHost_smAccounts[orig][resp, cookie];

	n = |mHost_smAccounts[orig]|;

	check_thresh = check_rdp_threshold(threshold_mHost_smAccounts_idx,
						rdp_threshold, orig, n);

	if ( check_thresh ) # |mHost_smAccounts[orig]| == threshold_mHost_smAccounts)
		{
		local hosts_set: set[addr];
		local user_set: set[string];

		for ( [hosts, accts] in mHost_smAccounts[orig] )
			{
			add hosts_set[hosts];
			add user_set[accts];
			}

		NOTICE([$note=RDP::BruteforceScan, $src=c$orig_h, $n=n,
			$msg=fmt("%s attempted %s bruteforces %s hosts using %s account(s)",
					orig, n, |hosts_set|, |user_set|)]);

		send_rdp_add_to_workers(c, cookie);
		}
	}

event zeek_done()
	{
	# print fmt("%s", sHost_sAccount_mPasswords);
	}
