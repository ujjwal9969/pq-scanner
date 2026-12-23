##! pqplanner: extra Zeek logging for post-quantum migration planning.
##!
##! * Loads Zeek's own ssl-log-ext policy. It adds to ssl.log every group,
##!   key share and TLS version each client offers (client_curves,
##!   client_key_share_groups, client_supported_versions), plus the server's
##!   chosen key share group (server_key_share_group).
##! * Adds ssh_offers.log: the full key exchange and host key lists that each
##!   SSH client and server offers. Zeek's ssh.log only has the chosen ones.
##!
##! Usage:  zeek -r capture.pcapng LogAscii::use_json=T path/to/pqplanner.zeek
##!
##! Privacy: only handshake metadata is logged, never traffic contents.

@load protocols/ssl/ssl-log-ext

module PQPlanner;

export {
	redef enum Log::ID += { SSH_OFFERS_LOG };

	type SSHOffer: record {
		ts: time &log;
		uid: string &log;
		id: conn_id &log;
		is_server: bool &log;
		kex_algorithms: vector of string &log;
		host_key_algorithms: vector of string &log;
	};
}

event zeek_init()
	{
	Log::create_stream(SSH_OFFERS_LOG, Log::Stream($columns=SSHOffer, $path="ssh_offers"));
	}

event ssh_capabilities(c: connection, cookie: string, capabilities: SSH::Capabilities)
	{
	Log::write(SSH_OFFERS_LOG, SSHOffer($ts=network_time(), $uid=c$uid, $id=c$id,
	    $is_server=capabilities$is_server,
	    $kex_algorithms=capabilities$kex_algorithms,
	    $host_key_algorithms=capabilities$server_host_key_algorithms));
	}
