package nginxmig

import "sort"

// The directive catalog: nginx core plus the official http modules,
// with representative popular third-party modules, each classified
// for migration to YingShield:
//
//	mapped      -> YingShield configuration fields
//	equivalent  -> transformed into an equivalent setting
//	workaround  -> not auto-mapped; note gives the equivalent approach
//	unsupported -> cannot be supported; note gives the explicit reason
//
// The converter consults this table for every directive it does not
// handle specially, and Report.Matrix republishes it whole, so the
// support matrix an operator reads is exactly the table the code
// enforces — the two cannot drift apart.

type catalogEntry struct {
	module string
	class  Class
	note   string
}

var catalog = buildCatalog()

func buildCatalog() map[string]catalogEntry {
	c := map[string]catalogEntry{}
	reg := func(module string, class Class, note string, names ...string) {
		for _, name := range names {
			c[name] = catalogEntry{module, class, note}
		}
	}
	// family registers prefix+suffix for each suffix.
	family := func(module string, class Class, note, prefix string, suffixes ...string) {
		for _, suf := range suffixes {
			c[prefix+suf] = catalogEntry{module, class, note}
		}
	}

	const (
		noopProc  = "process-level setting; YingShield manages its own process"
		noopPerf  = "performance tuning; YingShield uses its own defaults"
		noopTLS   = "TLS termination is managed by YingShield; review against its TLS policy"
		workCache = "response caching is not auto-migrated; cache at the upstream or in front of YingShield"
		workApp   = "application-server protocol; run the app behind an HTTP upstream (or keep a local nginx for this location) and proxy_pass to it"
		workBuf   = "buffering/streaming behaviour is not auto-migrated; YingShield streams responses"
		workLB    = "load-balancing policy is not represented; YingShield uses weighted round-robin with backup servers"
		unsupCode = "executes embedded code; YingShield does not run config-embedded code — move the logic to the upstream application"
		unsupPlus = "nginx Plus commercial feature; not available in YingShield Community Edition"
		unsup3rd  = "third-party module; not part of YingShield"
	)

	// ---- core (main) -------------------------------------------------
	reg("core", ClassMapped, "include files are followed and spliced in place", "include")
	reg("core", ClassMapped, "process-level setting; recorded, YingShield manages its own process",
		"user", "pid", "worker_processes", "worker_cpu_affinity", "worker_priority",
		"worker_rlimit_core", "worker_rlimit_nofile", "worker_rlimit_sigpending",
		"daemon", "master_process", "env", "timer_resolution", "pcre_jit",
		"lock_file", "working_directory", "thread_pool", "debug_points", "ssl_engine")
	reg("core", ClassUnsupported, "loadable modules cannot be loaded; directives from the module are reported individually", "load_module")
	reg("core", ClassMapped, "error log path recorded on the site/report", "error_log")

	// ---- events ------------------------------------------------------
	reg("events", ClassMapped, noopProc, "events", "worker_connections", "use",
		"multi_accept", "accept_mutex", "accept_mutex_delay", "worker_aio_requests",
		"debug_connection")

	// ---- http core: structure ---------------------------------------
	reg("http", ClassMapped, "http block: servers, upstreams and inheritable defaults", "http")
	reg("http", ClassMapped, "virtual host (one YingShield site per server_name); inside upstream, a member server mapped with weight/backup", "server")
	reg("http", ClassMapped, "location block mapped to a site location", "location")
	reg("upstream", ClassMapped, "upstream block mapped to weighted upstream servers", "upstream")
	reg("http", ClassMapped, "listen socket recorded (port, ssl, default_server, http2)", "listen")
	reg("http", ClassMapped, "hostnames mapped to sites, grouped by registrable domain", "server_name")

	// ---- http core: content -----------------------------------------
	reg("http", ClassMapped, "document root mapped to site/location root", "root")
	reg("http", ClassMapped, "index files mapped", "index")
	reg("http", ClassMapped, "try_files chain mapped verbatim", "try_files")
	reg("http", ClassWorkaround, "alias path rewriting differs from root; express as root plus a rewrite, or serve from the upstream", "alias")
	reg("http", ClassWorkaround, "internal locations are not exposed as routes; keep them behind the upstream", "internal")
	reg("http", ClassWorkaround, "directory listing is not provided; serve an index from the upstream",
		"autoindex", "autoindex_exact_size", "autoindex_format", "autoindex_localtime")
	reg("http", ClassWorkaround, "custom error pages are not auto-migrated; return them from the upstream",
		"error_page", "recursive_error_pages")
	reg("http", ClassMapped, "request body size limit mapped (k/m/g suffixes)", "client_max_body_size")
	reg("http", ClassWorkaround, "per-connection rate limiting maps to YingShield rate-limit presets, not auto-migrated",
		"limit_rate", "limit_rate_after")
	reg("http", ClassWorkaround, "method-scoped access rules are not auto-migrated; enforce at the upstream or with YingShield rules", "limit_except")
	reg("http", ClassWorkaround, "access-module combination logic; enforce at the upstream", "satisfy")
	reg("http", ClassWorkaround, "auth failure delay is not auto-migrated", "auth_delay")
	reg("http", ClassWorkaround, "MIME table is built into YingShield; custom types need upstream Content-Type",
		"types", "default_type", "types_hash_bucket_size", "types_hash_max_size")
	reg("http", ClassWorkaround, "empty GIF response; serve a 1x1 image from the upstream", "empty_gif")
	reg("http", ClassWorkaround, "range/conditional-request tuning; YingShield passes these through",
		"max_ranges", "if_modified_since", "etag", "msie_padding", "msie_refresh")
	reg("http", ClassWorkaround, "request-normalisation behaviour differs; verify clients do not rely on it",
		"merge_slashes", "ignore_invalid_headers", "underscores_in_headers",
		"absolute_redirect", "port_in_redirect", "server_name_in_redirect")
	reg("http", ClassMapped, noopPerf,
		"sendfile", "sendfile_max_chunk", "tcp_nopush", "tcp_nodelay", "send_lowat",
		"keepalive_timeout", "keepalive_requests", "keepalive_disable",
		"server_tokens", "server_names_hash_bucket_size", "server_names_hash_max_size",
		"variables_hash_bucket_size", "variables_hash_max_size",
		"client_header_buffer_size", "large_client_header_buffers",
		"client_body_buffer_size", "client_body_in_file_only", "client_body_in_single_buffer",
		"client_body_temp_path", "client_body_timeout", "client_header_timeout",
		"connection_pool_size", "request_pool_size", "send_timeout",
		"reset_timedout_connection", "lingering_close", "lingering_time", "lingering_timeout",
		"output_buffers", "postpone_output", "read_ahead", "aio", "aio_write",
		"directio", "directio_alignment", "chunked_transfer_encoding",
		"open_file_cache", "open_file_cache_errors", "open_file_cache_events",
		"open_file_cache_min_uses", "open_file_cache_valid", "open_log_file_cache")

	// ---- headers / expires ------------------------------------------
	reg("headers", ClassMapped, "response header mapped to add_headers", "add_header")
	reg("headers", ClassWorkaround, "response trailers are not auto-migrated", "add_trailer")
	reg("headers", ClassEquivalent, "transformed to an add_header Cache-Control max-age", "expires")
	reg("headers-more (third-party)", ClassEquivalent, "transformed to add_header", "more_set_headers")
	reg("headers-more (third-party)", ClassWorkaround, "header removal is not auto-migrated; strip at the upstream",
		"more_clear_headers", "more_set_input_headers", "more_clear_input_headers")

	// ---- rewrite module ---------------------------------------------
	reg("rewrite", ClassMapped, "return rule mapped (code, URL or text)", "return")
	reg("rewrite", ClassMapped, "rewrite rule mapped (pattern, replacement, flag)", "rewrite")
	reg("rewrite", ClassWorkaround, "conditional logic is not evaluated; split into locations or handle at the upstream", "if", "break")
	reg("rewrite", ClassWorkaround, "variables are not evaluated; inline the value or handle at the upstream", "set")
	reg("rewrite", ClassMapped, noopPerf, "rewrite_log", "uninitialized_variable_warn")

	// ---- log module --------------------------------------------------
	reg("log", ClassMapped, "access log path recorded on the site", "access_log")
	reg("log", ClassWorkaround, "custom log formats are not auto-migrated; YingShield logs its own format", "log_format")
	reg("log", ClassMapped, noopPerf, "log_not_found", "log_subrequest")
	reg("log", ClassWorkaround, "session logging is not auto-migrated", "session_log", "session_log_format", "session_log_zone")

	// ---- proxy module ------------------------------------------------
	reg("proxy", ClassMapped, "upstream URL / upstream block mapped", "proxy_pass")
	reg("proxy", ClassMapped, "request header mapped to proxy_set_headers (WebSocket Upgrade detected)", "proxy_set_header")
	reg("proxy", ClassMapped, "upstream HTTP version recorded; 1.1 plus Upgrade headers mark WebSocket", "proxy_http_version")
	reg("proxy", ClassMapped, "upstream timeout mapped to proxy timeouts",
		"proxy_connect_timeout", "proxy_read_timeout", "proxy_send_timeout")
	reg("proxy", ClassWorkaround, "Location-header rewriting is not auto-migrated; emit final URLs from the upstream", "proxy_redirect")
	reg("proxy", ClassWorkaround, workBuf,
		"proxy_buffering", "proxy_buffer_size", "proxy_buffers", "proxy_busy_buffers_size",
		"proxy_request_buffering", "proxy_temp_path", "proxy_max_temp_file_size")
	family("proxy", ClassWorkaround, workCache, "proxy_cache",
		"", "_path", "_key", "_valid", "_methods", "_min_uses", "_revalidate",
		"_use_stale", "_background_update", "_convert_head", "_lock",
		"_lock_timeout", "_lock_age", "_bypass")
	reg("proxy", ClassWorkaround, workCache, "proxy_no_cache")
	reg("proxy", ClassWorkaround, "failover policy is not auto-migrated; backup servers are mapped",
		"proxy_next_upstream", "proxy_next_upstream_timeout", "proxy_next_upstream_tries")
	reg("proxy", ClassWorkaround, "header filtering is not auto-migrated; control headers at the upstream",
		"proxy_hide_header", "proxy_pass_header", "proxy_ignore_headers", "proxy_intercept_errors")
	reg("proxy", ClassWorkaround, "cookie rewriting is not auto-migrated; set final cookie attributes at the upstream",
		"proxy_cookie_domain", "proxy_cookie_path", "proxy_cookie_flags")
	reg("proxy", ClassWorkaround, "request shaping is not auto-migrated",
		"proxy_set_body", "proxy_method", "proxy_pass_request_headers", "proxy_pass_request_body",
		"proxy_bind", "proxy_store", "proxy_store_access", "proxy_ignore_client_abort",
		"proxy_limit_rate", "proxy_send_lowat")
	family("proxy", ClassWorkaround, "upstream TLS settings are not auto-migrated; YingShield validates upstream certificates by default", "proxy_ssl",
		"_protocols", "_ciphers", "_name", "_server_name", "_verify", "_verify_depth",
		"_trusted_certificate", "_certificate", "_certificate_key", "_password_file",
		"_crl", "_conf_command", "_early_data", "_session_reuse")
	reg("proxy", ClassMapped, noopPerf,
		"proxy_socket_keepalive", "proxy_headers_hash_max_size", "proxy_headers_hash_bucket_size")

	// ---- fastcgi / uwsgi / scgi / grpc ------------------------------
	// Same shape for all four application-server protocols.
	appSuffixes := []string{
		"_pass", "_index", "_param", "_params", "_split_path_info",
		"_connect_timeout", "_read_timeout", "_send_timeout",
		"_buffer_size", "_buffers", "_busy_buffers_size", "_buffering",
		"_request_buffering", "_temp_path", "_max_temp_file_size",
		"_hide_header", "_pass_header", "_ignore_headers", "_intercept_errors",
		"_keep_conn", "_socket_keepalive", "_limit_rate", "_bind",
		"_next_upstream", "_next_upstream_timeout", "_next_upstream_tries",
		"_no_cache", "_cache_bypass", "_cache", "_cache_path", "_cache_key",
		"_cache_valid", "_cache_methods", "_cache_min_uses", "_cache_revalidate",
		"_cache_use_stale", "_cache_background_update", "_cache_convert_head",
		"_cache_lock", "_cache_lock_timeout", "_cache_lock_age",
		"_cookie_domain", "_cookie_path", "_cookie_flags",
		"_store", "_store_access", "_ignore_client_abort",
		"_headers_hash_max_size", "_headers_hash_bucket_size",
		"_catch_stderr", "_force_ranges", "_string", "_modifier1", "_modifier2",
		"_ssl_protocols", "_ssl_ciphers", "_ssl_name", "_ssl_server_name",
		"_ssl_verify", "_ssl_verify_depth", "_ssl_trusted_certificate",
		"_ssl_certificate", "_ssl_certificate_key", "_ssl_password_file",
		"_ssl_crl", "_ssl_conf_command", "_ssl_early_data", "_ssl_session_reuse",
		"_set_header", "_set_body", "_method", "_pass_request_headers", "_pass_request_body",
	}
	for _, proto := range []string{"fastcgi", "uwsgi", "scgi", "grpc"} {
		family(proto, ClassWorkaround, workApp, proto, appSuffixes...)
	}

	// ---- upstream module --------------------------------------------
	reg("upstream", ClassWorkaround, workLB, "least_conn", "ip_hash", "hash", "random", "least_time")
	reg("upstream", ClassMapped, "upstream connection reuse is YingShield's default", "keepalive")
	reg("upstream", ClassMapped, noopPerf, "zone", "state")
	reg("upstream", ClassUnsupported, unsupPlus, "sticky", "sticky_cookie_insert", "health_check",
		"health_check_timeout", "match", "queue", "ntlm", "service", "drain", "cookie")
	reg("upstream", ClassWorkaround, "DNS-resolved upstream members are not auto-migrated; list servers explicitly", "resolve")

	// ---- ssl module --------------------------------------------------
	reg("ssl", ClassMapped, "certificate file read (never the key) and validated per hostname; self-signed/expired/hostname-mismatched certificates are marked rejected for enablement in the report", "ssl_certificate")
	reg("ssl", ClassMapped, "private key path recorded; the key file is never opened", "ssl_certificate_key")
	reg("ssl", ClassMapped, "TLS protocol list recorded; weak protocols flagged", "ssl_protocols")
	reg("ssl", ClassEquivalent, "legacy ssl on/off folded into the listen ssl flag", "ssl")
	reg("ssl", ClassMapped, noopTLS,
		"ssl_ciphers", "ssl_prefer_server_ciphers", "ssl_ecdh_curve", "ssl_dhparam",
		"ssl_session_cache", "ssl_session_timeout", "ssl_session_tickets",
		"ssl_buffer_size", "ssl_stapling", "ssl_stapling_verify", "ssl_stapling_file",
		"ssl_stapling_responder", "ssl_trusted_certificate", "ssl_conf_command",
		"ssl_object_cache_inheritable", "ssl_fips")
	reg("ssl", ClassWorkaround, "session ticket keys are managed by YingShield; do not carry nginx ticket keys over", "ssl_session_ticket_key")
	reg("ssl", ClassWorkaround, "encrypted private keys need a passphrase step during certificate import", "ssl_password_file")
	reg("ssl", ClassWorkaround, "client-certificate (mTLS) verification is not auto-migrated; terminate mTLS at YingShield or the upstream",
		"ssl_verify_client", "ssl_verify_depth", "ssl_client_certificate", "ssl_crl")
	reg("ssl", ClassWorkaround, "TLS 1.3 0-RTT early data is not enabled by the migrator (replay risk); opt in explicitly if needed", "ssl_early_data")
	reg("ssl", ClassWorkaround, "handshake rejection for the default server is not auto-migrated; nameless default servers are flagged in the report", "ssl_reject_handshake")
	reg("ssl (third-party)", ClassUnsupported, unsup3rd,
		"ssl_alpn", "ssl_ct", "ssl_ct_static_scts", "ssl_ct_sct_validation_log", "ssl_key_log")

	// ---- http2 / http3 / quic ---------------------------------------
	reg("http2", ClassMapped, "HTTP/2 enablement recorded", "http2")
	family("http2", ClassMapped, noopPerf, "http2_",
		"max_concurrent_streams", "max_field_size", "max_header_size", "max_requests",
		"recv_buffer_size", "recv_timeout", "body_preread_size", "chunk_size",
		"idle_timeout", "streams_index_size")
	reg("http2", ClassWorkaround, "HTTP/2 server push is not auto-migrated (and is deprecated by browsers)",
		"http2_push", "http2_push_preload", "http2_max_concurrent_pushes", "http2_max_pushed_streams")
	reg("http3", ClassWorkaround, "HTTP/3/QUIC is not auto-migrated; sites serve HTTP/1.1 and HTTP/2",
		"http3", "http3_hq", "http3_max_concurrent_streams", "http3_stream_buffer_size",
		"quic_retry", "quic_gso", "quic_host_key")
	reg("http", ClassMapped, "early hints pass through from the upstream", "early_hints")

	// ---- gzip / compression -----------------------------------------
	const workGzip = "response compression is not auto-migrated; compress at the upstream or accept uncompressed responses"
	family("gzip", ClassWorkaround, workGzip, "gzip",
		"", "_types", "_comp_level", "_buffers", "_http_version", "_min_length",
		"_proxied", "_vary", "_disable", "_static")
	reg("gunzip", ClassWorkaround, workGzip, "gunzip", "gunzip_buffers")
	family("brotli (third-party)", ClassWorkaround, workGzip, "brotli",
		"", "_static", "_types", "_comp_level", "_buffers", "_window", "_min_length")
	family("zstd (third-party)", ClassWorkaround, workGzip, "zstd",
		"", "_static", "_types", "_comp_level", "_buffers", "_min_length", "_window_log")

	// ---- limit_req / limit_conn --------------------------------------
	const workLimit = "rate/connection limiting maps to YingShield rate-limit presets, not auto-migrated; re-apply the limits there"
	reg("limit_req", ClassWorkaround, workLimit,
		"limit_req", "limit_req_zone", "limit_req_status", "limit_req_log_level", "limit_req_dry_run")
	reg("limit_conn", ClassWorkaround, workLimit,
		"limit_conn", "limit_conn_zone", "limit_conn_status", "limit_conn_log_level", "limit_conn_dry_run")
	reg("limit_req2 (third-party)", ClassWorkaround, workLimit, "limit_req2", "limit_req2_zone")

	// ---- auth / access ------------------------------------------------
	reg("auth_basic", ClassWorkaround, "HTTP basic auth is not auto-migrated; protect with YingShield challenge/access rules or keep auth at the upstream",
		"auth_basic", "auth_basic_user_file")
	reg("access", ClassWorkaround, "IP allow/deny lists are not auto-migrated; re-apply as YingShield IP rules",
		"allow", "deny")
	reg("auth_request", ClassWorkaround, "subrequest authorization is not auto-migrated; authorize at the upstream",
		"auth_request", "auth_request_set")
	reg("auth_jwt", ClassUnsupported, unsupPlus, "auth_jwt", "auth_jwt_key_file",
		"auth_jwt_key_request", "auth_jwt_claim_set", "auth_jwt_header_set",
		"auth_jwt_leeway", "auth_jwt_type", "auth_jwt_require")
	reg("auth_pam (third-party)", ClassUnsupported, unsup3rd, "auth_pam", "auth_pam_service_name")

	// ---- realip --------------------------------------------------------
	reg("realip", ClassWorkaround, "trusted-proxy client-IP extraction is not auto-migrated; configure trusted proxies in YingShield so logs and rules see the real client",
		"set_real_ip_from", "real_ip_header", "real_ip_recursive")

	// ---- variables: map / geo / split_clients -------------------------
	reg("map", ClassWorkaround, "variable mapping tables are not evaluated; expand statically or handle at the upstream",
		"map", "map_hash_bucket_size", "map_hash_max_size")
	reg("geo", ClassWorkaround, "IP-to-variable tables are not evaluated; use YingShield geo rules or the upstream",
		"geo", "geoip_country", "geoip_city", "geoip_org", "geoip_proxy", "geoip_proxy_recursive")
	reg("split_clients", ClassWorkaround, "percentage splits are not evaluated; split at the upstream", "split_clients")
	reg("charset", ClassWorkaround, "charset conversion is not auto-migrated; serve the final charset from the upstream",
		"charset", "charset_types", "source_charset", "override_charset", "charset_map")
	reg("resolver", ClassWorkaround, "runtime DNS resolution is only needed for variable upstreams, which are not auto-migrated",
		"resolver", "resolver_timeout", "resolver_addrs")

	// ---- content transformation --------------------------------------
	reg("ssi", ClassWorkaround, "server-side includes are not processed; render at the upstream",
		"ssi", "ssi_silent_errors", "ssi_types", "ssi_value_length", "ssi_last_modified", "ssi_min_file_chunk")
	reg("sub_filter", ClassWorkaround, "response body substitution is not auto-migrated; emit final content from the upstream",
		"sub_filter", "sub_filter_types", "sub_filter_once", "sub_filter_last_modified")
	reg("addition", ClassWorkaround, "body prepending/appending is not auto-migrated",
		"add_before_body", "add_after_body", "addition_types")
	reg("xslt", ClassWorkaround, "XSLT transformation is not auto-migrated; transform at the upstream",
		"xslt_stylesheet", "xslt_string_param", "xslt_types", "xslt_last_modified", "xml_entities")
	reg("image_filter", ClassWorkaround, "image transformation is not auto-migrated; pre-generate variants or transform at the upstream",
		"image_filter", "image_filter_buffer", "image_filter_interlace",
		"image_filter_jpeg_quality", "image_filter_sharpen", "image_filter_transparency",
		"image_filter_webp_quality")
	reg("dav", ClassWorkaround, "WebDAV methods are not auto-migrated; serve DAV from the upstream",
		"dav_methods", "dav_access", "create_full_put_path", "min_delete_depth")
	reg("dav_ext (third-party)", ClassWorkaround, "WebDAV extensions are not auto-migrated",
		"dav_ext_methods", "dav_ext_lock_zone", "dav_ext_lock")
	reg("mp4", ClassWorkaround, "MP4 pseudo-streaming is not auto-migrated; serve media from the upstream",
		"mp4", "mp4_buffer_size", "mp4_max_buffer_size", "mp4_limit_rate", "mp4_limit_rate_after", "mp4_start_key_frame")
	reg("flv", ClassWorkaround, "FLV pseudo-streaming is not auto-migrated", "flv")
	reg("slice", ClassWorkaround, "range-sliced caching is not auto-migrated", "slice")
	reg("mirror", ClassWorkaround, "request mirroring is not auto-migrated", "mirror", "mirror_request_body")
	reg("secure_link", ClassWorkaround, "signed-URL checking is not auto-migrated; verify signatures at the upstream",
		"secure_link", "secure_link_md5", "secure_link_secret")
	reg("userid", ClassWorkaround, "userid cookie tracking is not auto-migrated",
		"userid", "userid_domain", "userid_expires", "userid_name", "userid_p3p", "userid_path", "userid_service")
	reg("referer", ClassWorkaround, "referer validation is not auto-migrated; enforce at the upstream",
		"valid_referers", "referer_hash_bucket_size", "referer_hash_max_size")
	reg("memcached", ClassWorkaround, workApp,
		"memcached_pass", "memcached_bind", "memcached_buffer_size", "memcached_connect_timeout",
		"memcached_force_ranges", "memcached_gzip_flag", "memcached_next_upstream",
		"memcached_next_upstream_timeout", "memcached_next_upstream_tries",
		"memcached_read_timeout", "memcached_send_timeout", "memcached_socket_keepalive")
	reg("degradation", ClassWorkaround, "load-based degradation is not auto-migrated", "degradation", "degrade")

	// ---- embedded code: perl / js / lua -------------------------------
	reg("perl", ClassUnsupported, unsupCode, "perl", "perl_set", "perl_modules", "perl_require")
	family("js (njs)", ClassUnsupported, unsupCode, "js_",
		"import", "set", "content", "access", "header_filter", "body_filter",
		"shared_dict_zone", "var", "periodic", "preload_object", "fetch_timeout",
		"fetch_buffer_size", "fetch_max_response_buffer_size", "fetch_ciphers",
		"fetch_protocols", "fetch_session_reuse", "fetch_trusted_certificate",
		"fetch_verify", "fetch_verify_depth", "fetch_name", "fetch_server_name",
		"fetch_ssl_name", "fetch_ssl_protocols")
	reg("lua (third-party)", ClassUnsupported, unsupCode,
		"lua_package_path", "lua_package_cpath", "lua_shared_dict", "lua_code_cache",
		"lua_need_request_body", "lua_check_client_abort", "lua_transform_underscores_in_response_headers",
		"lua_regex_cache_max_entries", "lua_regex_match_limit", "lua_max_pending_timers",
		"lua_max_running_timers", "lua_worker_thread_vm_pool_size", "lua_load_resty_core",
		"lua_capture_error_log", "lua_http10_buffering", "lua_thread_dict",
		"lua_socket_log_errors", "lua_socket_keepalive_timeout", "lua_socket_pool_size",
		"lua_socket_connect_timeout", "lua_socket_send_timeout", "lua_socket_read_timeout",
		"lua_socket_buffer_size", "lua_ssl_verify_depth", "lua_ssl_trusted_certificate",
		"lua_ssl_crl", "lua_ssl_protocols", "lua_ssl_ciphers", "lua_ssl_session_reuse",
		"lua_ssl_name", "lua_http_client")
	family("lua (third-party)", ClassUnsupported, unsupCode, "",
		"init_by_lua", "init_by_lua_block", "init_by_lua_file",
		"init_worker_by_lua", "init_worker_by_lua_block", "init_worker_by_lua_file",
		"set_by_lua", "set_by_lua_block", "set_by_lua_file",
		"rewrite_by_lua", "rewrite_by_lua_block", "rewrite_by_lua_file",
		"access_by_lua", "access_by_lua_block", "access_by_lua_file",
		"content_by_lua", "content_by_lua_block", "content_by_lua_file",
		"header_filter_by_lua", "header_filter_by_lua_block", "header_filter_by_lua_file",
		"body_filter_by_lua", "body_filter_by_lua_block", "body_filter_by_lua_file",
		"log_by_lua", "log_by_lua_block", "log_by_lua_file",
		"balancer_by_lua", "balancer_by_lua_block", "balancer_by_lua_file",
		"ssl_certificate_by_lua", "ssl_certificate_by_lua_block", "ssl_certificate_by_lua_file",
		"ssl_session_fetch_by_lua", "ssl_session_fetch_by_lua_block", "ssl_session_fetch_by_lua_file",
		"ssl_session_store_by_lua", "ssl_session_store_by_lua_block", "ssl_session_store_by_lua_file",
		"exit_worker_by_lua", "exit_worker_by_lua_block", "exit_worker_by_lua_file")

	// ---- stream / mail --------------------------------------------------
	reg("stream", ClassUnsupported, "TCP/UDP stream proxying is out of scope for the HTTP WAF; keep stream services on nginx",
		"stream", "ssl_preread", "preread_buffer_size", "preread_timeout",
		"proxy_protocol_timeout", "proxy_timeout", "proxy_protocol", "proxy_download_rate", "proxy_upload_rate",
		"proxy_requests", "proxy_responses", "mqtt_preread", "ssl_handshake_timeout")
	reg("mail", ClassUnsupported, "mail proxying (IMAP/POP3/SMTP) is out of scope for the HTTP WAF; keep mail services on nginx",
		"mail", "auth_http", "auth_http_header", "auth_http_timeout",
		"imap_auth", "imap_capabilities", "pop3_auth", "pop3_capabilities",
		"smtp_auth", "smtp_capabilities", "smtp_greeting", "xclient",
		"proxy_buffer", "proxy_pass_error_message", "starttls", "protocol")

	// ---- nginx Plus / commercial ---------------------------------------
	reg("api (nginx Plus)", ClassUnsupported, unsupPlus, "api", "api_write", "status_zone", "status", "status_format")
	reg("keyval (nginx Plus)", ClassUnsupported, unsupPlus, "keyval", "keyval_zone")
	family("zone_sync (nginx Plus)", ClassUnsupported, unsupPlus, "zone_sync",
		"", "_buffers", "_interval", "_server", "_ssl", "_ssl_certificate",
		"_ssl_certificate_key", "_ssl_ciphers", "_ssl_name", "_ssl_password_file",
		"_ssl_protocols", "_ssl_server_name", "_ssl_trusted_certificate",
		"_ssl_verify", "_ssl_verify_depth", "_ssl_crl", "_ssl_conf_command")

	// ---- popular third-party -------------------------------------------
	reg("cache_purge (third-party)", ClassWorkaround, workCache,
		"proxy_cache_purge", "fastcgi_cache_purge", "uwsgi_cache_purge",
		"scgi_cache_purge", "grpc_cache_purge")
	reg("upstream_check (third-party)", ClassWorkaround, "active health checks are not auto-migrated; YingShield probes upstreams passively",
		"check", "check_http_send", "check_http_expect_alive", "check_keepalive_requests",
		"check_shm_size", "check_status", "check_slow_start")
	reg("echo (third-party)", ClassUnsupported, unsupCode,
		"echo", "echo_after_body", "echo_before_body", "echo_blocking_sleep",
		"echo_duplicate", "echo_exec", "echo_flush", "echo_foreach_split",
		"echo_location", "echo_location_async", "echo_read_request_body",
		"echo_request_body", "echo_reset_timer", "echo_sleep",
		"echo_subrequest", "echo_subrequest_async")
	reg("set_misc (third-party)", ClassUnsupported, unsupCode,
		"set_escape_uri", "set_unescape_uri", "set_quote_sql_str", "set_quote_pgsql_str",
		"set_quote_json_str", "set_encode_base64", "set_decode_base64", "set_encode_hex",
		"set_decode_hex", "set_md5", "set_sha1", "set_hmac_sha1", "set_random",
		"set_secure_random", "set_local_today", "set_form_input", "set_form_input_multi",
		"set_misc_base32_padding")
	reg("fancyindex (third-party)", ClassWorkaround, "directory listing is not provided; serve an index from the upstream",
		"fancyindex", "fancyindex_exact_size", "fancyindex_localtime", "fancyindex_header",
		"fancyindex_footer", "fancyindex_ignore", "fancyindex_name_length",
		"fancyindex_time_format", "fancyindex_default_sort", "fancyindex_css_href",
		"fancyindex_show_path", "fancyindex_show_dotfiles")
	family("upload (third-party)", ClassWorkaround, "upload handling is not auto-migrated; accept uploads at the upstream", "upload_",
		"pass", "store", "state_store", "set_form_field", "aggregate_form_field",
		"pass_form_field", "cleanup", "buffer_size", "max_file_size", "limit_rate",
		"max_output_body_len", "tame_arrays", "resumable", "track_uploads", "store_access")
	family("vhost_traffic_status (third-party)", ClassWorkaround, "traffic statistics are available in the YingShield panel instead", "vhost_traffic_status",
		"_zone", "", "_filter", "_filter_by_host", "_bypass_limit", "_bypass_stats",
		"_limit", "_limit_traffic", "_display", "_display_format", "_display_jsonp",
		"_average_method", "_histogram_buckets")
	reg("modsecurity (third-party)", ClassWorkaround, "ModSecurity rules are replaced by YingShield's own WAF rules; re-check custom rules by hand",
		"modsecurity", "modsecurity_rules", "modsecurity_rules_file",
		"modsecurity_rules_remote", "modsecurity_transaction_id")
	reg("naxsi (third-party)", ClassWorkaround, "NAXSI rules are replaced by YingShield's own WAF rules; re-check custom rules by hand",
		"SecRulesEnabled", "CheckRule", "DeniedUrl", "MainRule", "BasicRule",
		"LibInjectionSql", "LibInjectionXss")
	reg("pagespeed (third-party)", ClassUnsupported, unsup3rd, "pagespeed")
	reg("rtmp (third-party)", ClassUnsupported, "RTMP media streaming is out of scope for the HTTP WAF",
		"rtmp", "rtmp_auto_push", "rtmp_socket_dir", "application", "live", "record",
		"hls", "dash", "push", "pull", "exec", "notify_method", "on_publish",
		"on_play", "on_done", "on_record_done", "on_update", "on_publish_done", "on_play_done")
	reg("redis2 (third-party)", ClassWorkaround, workApp, "redis2_query", "redis2_pass", "redis_pass")
	reg("drizzle (third-party)", ClassWorkaround, workApp, "drizzle_pass", "drizzle_query", "drizzle_server")
	reg("postgres (third-party)", ClassWorkaround, workApp, "postgres_pass", "postgres_query", "postgres_server")
	reg("dynamic_upstream (third-party)", ClassWorkaround, "dynamic upstream membership is not auto-migrated; list servers explicitly",
		"dynamic_upstream", "consul")

	// ---- upgrades: fields YingShield actually implements -------------
	// The registrations below intentionally override earlier generic
	// classifications: these directives map onto real SiteOptions /
	// ProxyOptions fields, so they are mapped, not workarounds.
	reg("gzip", ClassMapped, "mapped to gzip options (enabled, types, level, min length, vary, proxied, disable, http version)",
		"gzip", "gzip_types", "gzip_comp_level", "gzip_min_length", "gzip_vary",
		"gzip_proxied", "gzip_disable", "gzip_http_version")
	reg("gzip", ClassMapped, "buffer tuning accepted; YingShield manages compression buffers", "gzip_buffers")
	reg("limit_req", ClassMapped, "mapped to limit_req options (zone rate/key resolved, burst, nodelay, dry_run, status)",
		"limit_req", "limit_req_zone", "limit_req_status", "limit_req_dry_run")
	reg("limit_req", ClassMapped, "log level accepted; YingShield logs rejections its own way", "limit_req_log_level")
	reg("limit_conn", ClassMapped, "mapped to limit_conn options (zone key resolved, max, dry_run, status)",
		"limit_conn", "limit_conn_zone", "limit_conn_status", "limit_conn_dry_run")
	reg("limit_conn", ClassMapped, "log level accepted; YingShield logs rejections its own way", "limit_conn_log_level")
	reg("auth_basic", ClassMapped, "mapped to auth_basic options (realm and htpasswd file path; the file itself is not read by the migrator)",
		"auth_basic", "auth_basic_user_file")
	reg("access", ClassMapped, "mapped to ordered access rules (first match wins)", "allow", "deny")
	reg("http", ClassMapped, "mapped to satisfy mode (all/any)", "satisfy")
	reg("http", ClassMapped, "mapped to error_pages (codes, URI, response-code override)", "error_page")
	reg("http", ClassMapped, "mapped to autoindex options", "autoindex", "autoindex_format", "autoindex_localtime")
	reg("http", ClassMapped, "exact-size listing accepted as a no-op", "autoindex_exact_size")
	reg("headers", ClassMapped, "mapped to expires option", "expires")
	reg("headers", ClassMapped, "mapped to add_trailers", "add_trailer")
	reg("charset", ClassMapped, "mapped to charset options", "charset", "charset_types")
	reg("http", ClassMapped, "MIME types mapped to the types table", "types", "default_type")
	reg("http", ClassMapped, "hash sizing accepted as a no-op", "types_hash_bucket_size", "types_hash_max_size")
	reg("log", ClassMapped, "log format template mapped (named formats resolved from log_format definitions)", "log_format")
	reg("proxy", ClassMapped, "mapped to proxy redirect rewrites", "proxy_redirect")
	reg("proxy", ClassMapped, "mapped to proxy buffering options",
		"proxy_buffering", "proxy_request_buffering", "proxy_buffer_size", "proxy_busy_buffers_size")
	reg("proxy", ClassMapped, "mapped to the in-memory proxy cache options",
		"proxy_cache", "proxy_cache_path", "proxy_cache_key", "proxy_cache_valid",
		"proxy_cache_min_uses", "proxy_cache_revalidate", "proxy_cache_use_stale",
		"proxy_cache_background_update", "proxy_cache_convert_head", "proxy_cache_lock",
		"proxy_cache_bypass", "proxy_no_cache")
	reg("proxy", ClassWorkaround, "cache methods/lock timing are not represented; cache itself is mapped",
		"proxy_cache_methods", "proxy_cache_lock_timeout", "proxy_cache_lock_age")
	reg("cache_purge (third-party)", ClassMapped, "mapped to proxy cache purge method", "proxy_cache_purge")
	reg("proxy", ClassMapped, "mapped to next-upstream failover options",
		"proxy_next_upstream", "proxy_next_upstream_timeout", "proxy_next_upstream_tries")
	reg("proxy", ClassMapped, "mapped to header filtering options",
		"proxy_hide_header", "proxy_pass_header", "proxy_ignore_headers", "proxy_intercept_errors")
	reg("proxy", ClassMapped, "mapped to cookie rewrite options",
		"proxy_cookie_domain", "proxy_cookie_path", "proxy_cookie_flags")
	reg("proxy", ClassMapped, "mapped to request-shaping options",
		"proxy_set_body", "proxy_method", "proxy_pass_request_headers",
		"proxy_pass_request_body", "proxy_bind", "proxy_ignore_client_abort")
	reg("proxy", ClassMapped, "mapped to upstream TLS options (verification on by default in YingShield)",
		"proxy_ssl_verify", "proxy_ssl_trusted_certificate", "proxy_ssl_name",
		"proxy_ssl_server_name", "proxy_ssl_protocols", "proxy_ssl_ciphers",
		"proxy_ssl_session_reuse")
	reg("upstream", ClassMapped, "mapped to upstream load-balancing method",
		"least_conn", "ip_hash", "random", "hash")
	reg("realip", ClassMapped, "mapped to trusted-proxy real-IP options",
		"set_real_ip_from", "real_ip_header", "real_ip_recursive")
	reg("http", ClassMapped, "mapped to server_tokens / underscores_in_headers options",
		"server_tokens", "underscores_in_headers")
	reg("http", ClassMapped, "mapped to redirect/slash-normalisation options",
		"merge_slashes", "absolute_redirect", "port_in_redirect")
	reg("http", ClassMapped, "mapped to sendfile/tcp/open-file-cache options (documented no-ops where Go has no equivalent)",
		"sendfile", "tcp_nopush", "tcp_nodelay", "open_file_cache")
	reg("http", ClassMapped, "mapped to keepalive options", "keepalive_timeout", "keepalive_requests")
	reg("http", ClassMapped, "mapped to client timeout/buffer options",
		"client_header_timeout", "client_body_timeout",
		"client_header_buffer_size", "client_body_buffer_size")
	reg("http", ClassEquivalent, "folded into client_header_buffer_bytes (per-buffer size)", "large_client_header_buffers")
	reg("ssl", ClassMapped, "mapped to ssl_ciphers option", "ssl_ciphers")
	reg("http2", ClassMapped, "mapped to http2 option", "http2")
	reg("http", ClassMapped, "mapped to etag option", "etag")

	return c
}

// lookup returns the catalog entry for a directive, synthesizing an
// unsupported entry for anything unknown (third-party or typo), so an
// unrecognized directive is reported, never silently dropped.
func lookup(name string) catalogEntry {
	if e, ok := catalog[name]; ok {
		return e
	}
	return catalogEntry{
		module: "unknown",
		class:  ClassUnsupported,
		note:   "unknown directive (third-party module or typo); not migrated",
	}
}

// matrix builds the full support matrix with occurrence counts for
// the parsed configuration. Unknown directives that appeared are
// appended so the matrix covers everything the operator actually has.
func (p *parser) matrix() []DirectiveSupport {
	out := make([]DirectiveSupport, 0, len(catalog)+8)
	for name, e := range catalog {
		out = append(out, DirectiveSupport{
			Directive:   name,
			Module:      e.module,
			Class:       e.class,
			Note:        e.note,
			Occurrences: p.occurrences[name],
		})
	}
	for name, n := range p.occurrences {
		if _, ok := catalog[name]; !ok {
			e := lookup(name)
			out = append(out, DirectiveSupport{
				Directive:   name,
				Module:      e.module,
				Class:       e.class,
				Note:        e.note,
				Occurrences: n,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Module != out[j].Module {
			return out[i].Module < out[j].Module
		}
		return out[i].Directive < out[j].Directive
	})
	return out
}
