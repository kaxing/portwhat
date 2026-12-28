#define _DARWIN_C_SOURCE

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

constexpr int USER_PORT_START = 1024;
constexpr int DYNAMIC_PORT_START = 49152;

typedef enum : uint8_t {
	PROTO_TCP = 0,
	PROTO_UDP = 1,
} Proto;

typedef struct {
	int port;
	Proto proto;
	int pid;
	char process[64];
	char owner[64];
	char bind[64];
	char age[32];
	int64_t age_secs; // -1 if unknown
	char purpose[128];
} PortInfo;

typedef struct {
	PortInfo *items;
	size_t len;
	size_t cap;
} PortList;

typedef struct {
	bool known;
	bool enabled;
	char detail[160];
} FirewallState;

typedef struct {
	int public_cnt;
	int iface_cnt;
	int local_cnt;
	int unknown_bind;
	int known_proc;
	int unknown_proc;
} SecurityStats;

typedef struct {
	int port;
	const char *name;
} PortMap;

static const PortMap TCP_COMMON[] = {
	{22, "SSH"},
	{25, "SMTP"},
	{53, "DNS"},
	{80, "HTTP"},
	{110, "POP3"},
	{143, "IMAP"},
	{443, "HTTPS"},
	{465, "SMTPS"},
	{587, "SMTP submission"},
	{993, "IMAPS"},
	{995, "POP3S"},
	{3306, "MySQL"},
	{5432, "PostgreSQL"},
	{6379, "Redis"},
	{8000, "Common dev server"},
	{8080, "HTTP alt / app server"},
	{9000, "App / debug server"},
};

static const PortMap UDP_COMMON[] = {
	{53, "DNS"},
	{67, "DHCP server"},
	{68, "DHCP client"},
	{69, "TFTP"},
	{123, "NTP"},
	{161, "SNMP"},
	{514, "Syslog"},
	{1900, "SSDP / UPnP"},
	{4500, "IPsec NAT-T"},
	{5353, "mDNS / Bonjour"},
	{51820, "WireGuard"},
};

static void port_list_push(PortList *list, PortInfo info) {
	if (list->len == list->cap) {
		size_t ncap = list->cap ? list->cap * 2 : 32;
		PortInfo *nitems = realloc(list->items, ncap * sizeof(PortInfo));
		if (!nitems) {
			return;
		}
		list->items = nitems;
		list->cap = ncap;
	}
	list->items[list->len++] = info;
}

static void port_list_free(PortList *list) {
	free(list->items);
	list->items = nullptr;
	list->len = 0;
	list->cap = 0;
}

static bool use_color(void) {
	static int cached = -1;
	if (cached < 0) {
		const char *nc = getenv("NO_COLOR");
		cached = (isatty(STDOUT_FILENO) && (!nc || !*nc)) ? 1 : 0;
	}
	return cached == 1;
}

static const char *proto_str(Proto p) {
	return p == PROTO_UDP ? "udp" : "tcp";
}

static const char *display_bind(const char *s) {
	if (!s || !*s || strcmp(s, "unknown") == 0) {
		return "unknown";
	}
	if (strncmp(s, "127.", 4) == 0 || strcmp(s, "localhost") == 0 || strcmp(s, "::1") == 0) {
		return "local";
	}
	if (strcmp(s, "*") == 0 || strcmp(s, "0.0.0.0") == 0 || strcmp(s, "::") == 0) {
		return "public";
	}
	return s;
}

static bool is_public_or_facing(const char *bind) {
	const char *b = display_bind(bind);
	return strcmp(b, "local") != 0 && strcmp(b, "unknown") != 0;
}

static int bind_exposure(const char *bind) {
	const char *b = display_bind(bind);
	if (strcmp(b, "public") == 0) return 3;
	if (strcmp(b, "local") == 0) return 1;
	if (strcmp(b, "unknown") == 0) return 0;
	return 2;
}

static const char *display_process(const char *s) {
	return (s && *s) ? s : "unknown";
}

static const char *display_age(const char *s) {
	if (!s || !*s || strcmp(s, "unknown") == 0) {
		return "";
	}
	return s;
}

static void humanize_duration(int64_t secs, char *out, size_t out_sz) {
	if (secs < 0) secs = 0;
	int64_t days = secs / 86400;
	secs %= 86400;
	int64_t hours = secs / 3600;
	secs %= 3600;
	int64_t mins = secs / 60;
	secs %= 60;

	if (days > 0) {
		if (hours > 0) snprintf(out, out_sz, "%lldd%lldh", (long long)days, (long long)hours);
		else if (mins > 0) snprintf(out, out_sz, "%lldd%lldm", (long long)days, (long long)mins);
		else snprintf(out, out_sz, "%lldd", (long long)days);
	} else if (hours > 0) {
		if (mins > 0) snprintf(out, out_sz, "%lldh%lldm", (long long)hours, (long long)mins);
		else snprintf(out, out_sz, "%lldh", (long long)hours);
	} else if (mins > 0) {
		snprintf(out, out_sz, "%lldm", (long long)mins);
	} else {
		snprintf(out, out_sz, "%llds", (long long)secs);
	}
}

static const char *tcp_common_port(int port) {
	for (size_t i = 0; i < sizeof(TCP_COMMON) / sizeof(TCP_COMMON[0]); i++) {
		if (TCP_COMMON[i].port == port) return TCP_COMMON[i].name;
	}
	return nullptr;
}

static const char *udp_common_port(int port) {
	for (size_t i = 0; i < sizeof(UDP_COMMON) / sizeof(UDP_COMMON[0]); i++) {
		if (UDP_COMMON[i].port == port) return UDP_COMMON[i].name;
	}
	return nullptr;
}

static bool str_contains_ci(const char *hay, const char *needle) {
	if (!hay || !needle) return false;
	size_t nlen = strlen(needle);
	if (nlen == 0) return true;
	for (const char *p = hay; *p; p++) {
		if (strncasecmp(p, needle, nlen) == 0) return true;
	}
	return false;
}

static bool service_from_etc(int port, Proto proto, char *out, size_t out_sz) {
	FILE *f = fopen("/etc/services", "r");
	if (!f) return false;
	char target[32];
	snprintf(target, sizeof(target), "%d/%s", port, proto_str(proto));
	char line[256];
	while (fgets(line, sizeof(line), f)) {
		char *hash = strchr(line, '#');
		if (hash) *hash = '\0';
		char svc[64], pp[64];
		if (sscanf(line, "%63s %63s", svc, pp) == 2 && strcmp(pp, target) == 0) {
			snprintf(out, out_sz, "%s (/etc/services)", svc);
			fclose(f);
			return true;
		}
	}
	fclose(f);
	return false;
}

static void explain_port(int port, Proto proto, const char *process, const char *cmdline, char *out, size_t out_sz) {
	const char *common = (proto == PROTO_UDP) ? udp_common_port(port) : tcp_common_port(port);
	if (common) {
		snprintf(out, out_sz, "%s", common);
		return;
	}

	static const struct {
		const char *needle;
		const char *purpose;
	} HINTS[] = {
		{"vite", "Vite dev server"},
		{"next dev", "Next.js dev server"},
		{"next-server", "Next.js server"},
		{"react-scripts", "React dev server"},
		{"webpack", "Webpack dev server"},
		{"storybook", "Storybook"},
		{"manage.py runserver", "Django dev server"},
		{"uvicorn", "Uvicorn ASGI server"},
		{"gunicorn", "Gunicorn WSGI server"},
		{"flask", "Flask dev server"},
		{"rails", "Rails server"},
		{"php artisan", "Laravel dev server"},
	};
	if (cmdline && *cmdline) {
		for (size_t i = 0; i < sizeof(HINTS) / sizeof(HINTS[0]); i++) {
			if (str_contains_ci(cmdline, HINTS[i].needle)) {
				snprintf(out, out_sz, "%s", HINTS[i].purpose);
				return;
			}
		}
	}

	const char *name = display_process(process);
	if (strncasecmp(name, "postgres", 8) == 0) { snprintf(out, out_sz, "PostgreSQL"); return; }
	if (strncasecmp(name, "redis", 5) == 0) { snprintf(out, out_sz, "Redis"); return; }
	if (str_contains_ci(name, "docker")) { snprintf(out, out_sz, "Docker / container service"); return; }
	if (strncasecmp(name, "node", 4) == 0 || strcasecmp(name, "bun") == 0 || strcasecmp(name, "deno") == 0) {
		snprintf(out, out_sz, "JavaScript app/dev server");
		return;
	}
	if (strncasecmp(name, "python", 6) == 0) { snprintf(out, out_sz, "Python app/server"); return; }
	if (strcasecmp(name, "go") == 0) { snprintf(out, out_sz, "Go app/server"); return; }
	if (proto != PROTO_UDP && port >= 3000 && port <= 3999) {
		snprintf(out, out_sz, "Likely local development server");
		return;
	}

	if (port < USER_PORT_START || strcmp(name, "unknown") == 0) {
		if (service_from_etc(port, proto, out, out_sz)) return;
	}
	if (port >= DYNAMIC_PORT_START) {
		snprintf(out, out_sz, "Dynamic/private port (ephemeral)");
		return;
	}
	snprintf(out, out_sz, "Unknown app/service");
}

// --- Socket & process discovery ---

typedef struct {
	int pid;
	int64_t age_secs;
	char age[32];
	char cmdline[512];
} ProcMeta;

static ProcMeta *g_cache = nullptr;
static size_t g_cache_len = 0;
static size_t g_cache_cap = 0;

static void free_proc_cache(void) {
	free(g_cache);
	g_cache = nullptr;
	g_cache_len = 0;
	g_cache_cap = 0;
}

static int64_t parse_etime(const char *s) {
	while (*s && isspace((unsigned char)*s)) s++;
	int days = 0, hours = 0, mins = 0, secs = 0;
	const char *dash = strchr(s, '-');
	if (dash) {
		days = atoi(s);
		s = dash + 1;
	}
	int parts[3] = {0, 0, 0};
	int n = 0;
	while (*s && n < 3) {
		parts[n++] = atoi(s);
		const char *colon = strchr(s, ':');
		if (!colon) break;
		s = colon + 1;
	}
	if (n == 3) { hours = parts[0]; mins = parts[1]; secs = parts[2]; }
	else if (n == 2) { mins = parts[0]; secs = parts[1]; }
	else if (n == 1) { secs = parts[0]; }
	else return -1;
	return (int64_t)days * 86400 + (int64_t)hours * 3600 + (int64_t)mins * 60 + (int64_t)secs;
}

static const ProcMeta *get_proc_meta(int pid) {
	for (size_t i = 0; i < g_cache_len; i++) {
		if (g_cache[i].pid == pid) return &g_cache[i];
	}

	ProcMeta meta = {.pid = pid, .age_secs = -1};
	if (pid > 0) {
		char cmd[128];
		snprintf(cmd, sizeof(cmd), "ps -p %d -o etime=,args= 2>/dev/null", pid);
		FILE *fp = popen(cmd, "r");
		if (fp) {
			char line[1024];
			if (fgets(line, sizeof(line), fp)) {
				char *p = line;
				while (*p && isspace((unsigned char)*p)) p++;
				char *tok_end = p;
				while (*tok_end && !isspace((unsigned char)*tok_end)) tok_end++;
				if (tok_end > p) {
					char etime_buf[64];
					size_t elen = (size_t)(tok_end - p);
					if (elen >= sizeof(etime_buf)) elen = sizeof(etime_buf) - 1;
					memcpy(etime_buf, p, elen);
					etime_buf[elen] = '\0';
					meta.age_secs = parse_etime(etime_buf);
					if (meta.age_secs >= 0) {
						humanize_duration(meta.age_secs, meta.age, sizeof(meta.age));
					}
				}
				while (*tok_end && isspace((unsigned char)*tok_end)) tok_end++;
				size_t clen = strcspn(tok_end, "\r\n");
				if (clen >= sizeof(meta.cmdline)) clen = sizeof(meta.cmdline) - 1;
				memcpy(meta.cmdline, tok_end, clen);
				meta.cmdline[clen] = '\0';
			}
			pclose(fp);
		}
	}

	if (g_cache_len == g_cache_cap) {
		size_t ncap = g_cache_cap ? g_cache_cap * 2 : 32;
		ProcMeta *nc = realloc(g_cache, ncap * sizeof(ProcMeta));
		if (!nc) return nullptr;
		g_cache = nc;
		g_cache_cap = ncap;
	}
	g_cache[g_cache_len++] = meta;
	return &g_cache[g_cache_len - 1];
}

static bool parse_host_port(const char *name, char *ip_out, size_t ip_sz, int *port_out) {
	if (strstr(name, "->") != nullptr) return false;
	const char *colon = strrchr(name, ':');
	if (!colon) return false;
	int port = atoi(colon + 1);
	if (port <= 0 || port > 65535) return false;
	const char *start = name;
	const char *end = colon;
	if (start < end && *start == '[') start++;
	if (end > start && *(end - 1) == ']') end--;
	size_t len = (size_t)(end - start);
	if (len == 0) {
		snprintf(ip_out, ip_sz, "unknown");
	} else {
		if (len >= ip_sz) len = ip_sz - 1;
		memcpy(ip_out, start, len);
		ip_out[len] = '\0';
	}
	*port_out = port;
	return true;
}

static void merge_port_info(PortInfo *dst, const PortInfo *src) {
	if (strcmp(dst->process, "unknown") == 0 && strcmp(src->process, "unknown") != 0) {
		snprintf(dst->process, sizeof(dst->process), "%s", src->process);
		snprintf(dst->owner, sizeof(dst->owner), "%s", src->owner);
		snprintf(dst->age, sizeof(dst->age), "%s", src->age);
		dst->age_secs = src->age_secs;
		dst->pid = src->pid;
		snprintf(dst->purpose, sizeof(dst->purpose), "%s", src->purpose);
	}
	if (bind_exposure(src->bind) > bind_exposure(dst->bind)) {
		snprintf(dst->bind, sizeof(dst->bind), "%s", src->bind);
	}
}

static int cmp_port_proto(const void *a, const void *b) {
	const PortInfo *pa = (const PortInfo *)a;
	const PortInfo *pb = (const PortInfo *)b;
	if (pa->port != pb->port) return pa->port - pb->port;
	return (int)pa->proto - (int)pb->proto;
}

static void dedupe_and_sort(PortList *list) {
	if (list->len == 0) return;
	qsort(list->items, list->len, sizeof(PortInfo), cmp_port_proto);
	size_t write = 0;
	for (size_t i = 0; i < list->len; i++) {
		if (write == 0 ||
		    list->items[write - 1].port != list->items[i].port ||
		    list->items[write - 1].proto != list->items[i].proto) {
			list->items[write++] = list->items[i];
		} else {
			merge_port_info(&list->items[write - 1], &list->items[i]);
		}
	}
	list->len = write;
}

static int discover_ports(PortList *out) {
	FILE *fp = popen("lsof -nP -iTCP -sTCP:LISTEN -iUDP -F pcunTP 2>/dev/null", "r");
	if (!fp) return -1;

	int cur_pid = 0;
	char cur_proc[64] = "unknown";
	char cur_owner[64] = "unknown";
	Proto cur_proto = PROTO_TCP;
	bool has_proto = false;

	char line[1024];
	while (fgets(line, sizeof(line), fp)) {
		size_t len = strcspn(line, "\r\n");
		line[len] = '\0';
		if (len < 2) continue;
		char tag = line[0];
		const char *val = line + 1;

		switch (tag) {
		case 'p':
			cur_pid = atoi(val);
			snprintf(cur_proc, sizeof(cur_proc), "unknown");
			snprintf(cur_owner, sizeof(cur_owner), "unknown");
			has_proto = false;
			break;
		case 'c':
			snprintf(cur_proc, sizeof(cur_proc), "%s", val);
			break;
		case 'u': {
			uid_t uid = (uid_t)strtoul(val, nullptr, 10);
			struct passwd *pw = getpwuid(uid);
			if (pw && pw->pw_name && pw->pw_name[0]) {
				snprintf(cur_owner, sizeof(cur_owner), "%s", pw->pw_name);
			} else {
				snprintf(cur_owner, sizeof(cur_owner), "%s", val);
			}
			break;
		}
		case 'P':
			if (strcasecmp(val, "TCP") == 0) { cur_proto = PROTO_TCP; has_proto = true; }
			else if (strcasecmp(val, "UDP") == 0) { cur_proto = PROTO_UDP; has_proto = true; }
			else { has_proto = false; }
			break;
		case 'n': {
			if (!has_proto) break;
			char ip[64];
			int port = 0;
			if (!parse_host_port(val, ip, sizeof(ip), &port)) break;
			if (cur_proto == PROTO_UDP && port >= DYNAMIC_PORT_START && !udp_common_port(port)) break;
			const ProcMeta *meta = get_proc_meta(cur_pid);
			PortInfo pi = {0};
			pi.port = port;
			pi.proto = cur_proto;
			pi.pid = cur_pid;
			snprintf(pi.process, sizeof(pi.process), "%s", cur_proc);
			snprintf(pi.owner, sizeof(pi.owner), "%s", cur_owner);
			snprintf(pi.bind, sizeof(pi.bind), "%s", ip);
			if (meta) {
				snprintf(pi.age, sizeof(pi.age), "%s", meta->age);
				pi.age_secs = meta->age_secs;
				explain_port(port, cur_proto, cur_proc, meta->cmdline, pi.purpose, sizeof(pi.purpose));
			} else {
				pi.age_secs = -1;
				explain_port(port, cur_proto, cur_proc, "", pi.purpose, sizeof(pi.purpose));
			}
			port_list_push(out, pi);
			break;
		}
		default:
			break;
		}
	}

	pclose(fp);
	free_proc_cache();
	dedupe_and_sort(out);
	return 0;
}

// --- Security analysis ---

static const char *scan_mode(void) {
	if (geteuid() == 0) return "privileged (root)";
	return "unprivileged — other users' sockets may lack process details";
}

static bool is_system_user(const char *owner) {
	if (!owner || !*owner) return false;
	if (strcasecmp(owner, "root") == 0 || strcasecmp(owner, "daemon") == 0) return true;
	if (owner[0] == '_') return true;
	return strncasecmp(owner, "systemd-", 8) == 0;
}

static bool privileged_port_finding(const PortInfo *info, char *out, size_t out_sz) {
	if (info->port >= USER_PORT_START) return false;
	if (!info->owner[0] || strcmp(info->owner, "unknown") == 0 || is_system_user(info->owner)) return false;
	if (out && out_sz > 0) {
		snprintf(out, out_sz,
			"! %d/%s (%s) is a system-range port running as \"%s\", not a system account",
			info->port, proto_str(info->proto), display_process(info->process), info->owner);
	}
	return true;
}

static bool run_quick(char *const argv[], char *out, size_t out_sz) {
	int pipefd[2];
	if (pipe(pipefd) != 0) return false;
	pid_t pid = fork();
	if (pid < 0) {
		close(pipefd[0]);
		close(pipefd[1]);
		return false;
	}
	if (pid == 0) {
		close(pipefd[0]);
		dup2(pipefd[1], STDOUT_FILENO);
		int devnull = open("/dev/null", O_WRONLY);
		if (devnull >= 0) {
			dup2(devnull, STDERR_FILENO);
			close(devnull);
		}
		close(pipefd[1]);
		execvp(argv[0], argv);
		_exit(127);
	}
	close(pipefd[1]);

	size_t total = 0;
	struct pollfd pfd = {.fd = pipefd[0], .events = POLLIN};
	while (total + 1 < out_sz) {
		int pr = poll(&pfd, 1, 2000);
		if (pr <= 0) {
			kill(pid, SIGKILL);
			break;
		}
		ssize_t n = read(pipefd[0], out + total, out_sz - 1 - total);
		if (n <= 0) break;
		total += (size_t)n;
	}
	out[total] = '\0';
	close(pipefd[0]);

	int status = 0;
	waitpid(pid, &status, 0);
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static FirewallState detect_firewall(void) {
	FirewallState fw = {0};
	char buf[1024];

#if defined(__APPLE__)
	char *fw_args[] = {"/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate", nullptr};
	if (run_quick(fw_args, buf, sizeof(buf))) {
		if (str_contains_ci(buf, "enabled")) {
			fw.known = true;
			fw.enabled = true;
			snprintf(fw.detail, sizeof(fw.detail), "the macOS application firewall is enabled");
			return fw;
		}
		if (str_contains_ci(buf, "disabled")) {
			fw.known = true;
			fw.enabled = false;
			snprintf(fw.detail, sizeof(fw.detail), "the macOS application firewall is disabled (pf state needs root to check)");
			return fw;
		}
	}
	char *pf_args[] = {"pfctl", "-s", "info", nullptr};
	if (run_quick(pf_args, buf, sizeof(buf)) && strstr(buf, "Status: Enabled")) {
		fw.known = true;
		fw.enabled = true;
		snprintf(fw.detail, sizeof(fw.detail), "pf is enabled");
		return fw;
	}
	snprintf(fw.detail, sizeof(fw.detail), "could not query socketfilterfw or pfctl");
#else
	snprintf(fw.detail, sizeof(fw.detail), "no firewall probe for this OS");
#endif
	return fw;
}

static SecurityStats collect_stats(const PortList *list) {
	SecurityStats st = {0};
	for (size_t i = 0; i < list->len; i++) {
		const char *b = display_bind(list->items[i].bind);
		if (strcmp(b, "public") == 0) st.public_cnt++;
		else if (strcmp(b, "local") == 0) st.local_cnt++;
		else if (strcmp(b, "unknown") == 0) st.unknown_bind++;
		else st.iface_cnt++;
		if (strcmp(display_process(list->items[i].process), "unknown") == 0) st.unknown_proc++;
		else st.known_proc++;
	}
	return st;
}

static void print_security_notes(const PortList *list) {
	if (list->len == 0) return;
	FirewallState fw = detect_firewall();
	SecurityStats st = collect_stats(list);
	const char *fw_label = !fw.known ? "unknown" : (fw.enabled ? "enabled" : "disabled");
	bool color = use_color();

	printf("\n");
	if (color) printf("\x1b[38;2;55;195;160m\x1b[1mSECURITY OVERVIEW\x1b[0m\n");
	else printf("Security overview\n");
	printf("  Exposure:  %d public · %d interface · %d local · %d unknown\n",
		st.public_cnt, st.iface_cnt, st.local_cnt, st.unknown_bind);
	printf("  Processes: %d identified · %d unknown\n", st.known_proc, st.unknown_proc);
	printf("  Firewall:  %s — %s\n", fw_label, fw.detail);

	int exposed = st.public_cnt + st.iface_cnt;
	int unknown_exposed = 0;
	for (size_t i = 0; i < list->len; i++) {
		const PortInfo *pi = &list->items[i];
		if (is_public_or_facing(pi->bind) && strcmp(display_process(pi->process), "unknown") == 0) {
			unknown_exposed++;
		}
		char finding[256];
		if (privileged_port_finding(pi, finding, sizeof(finding))) {
			if (color) printf("  \x1b[33m%s\x1b[0m\n", finding);
			else printf("  %s\n", finding);
		}
	}

	if (exposed > 0 && fw.known && !fw.enabled) {
		if (color) printf("  \x1b[31m! %d network-facing endpoint(s) with the host firewall disabled\x1b[0m\n", exposed);
		else printf("  ! %d network-facing endpoint(s) with the host firewall disabled\n", exposed);
	}
	if (unknown_exposed > 0) {
		if (color) printf("  \x1b[33m! %d network-facing port(s) owned by unidentifiable process(es) — inspect with sudo\x1b[0m\n", unknown_exposed);
		else printf("  ! %d network-facing port(s) owned by unidentifiable process(es) — inspect with sudo\n", unknown_exposed);
	}
	if (st.unknown_proc > 0 && geteuid() != 0) {
		printf("  Tip: sudo `which portwhat` can identify the %d unknown process(es)\n", st.unknown_proc);
	}
}

// --- Risk sorting, rendering & port recommendation ---

static bool is_sensitive_purpose(const char *p) {
	static const char *const SENSITIVE[] = {
		"SSH", "DNS", "SMTP", "SMTP submission", "SMTPS",
		"POP3", "POP3S", "IMAP", "IMAPS",
		"MySQL", "PostgreSQL", "Redis",
	};
	for (size_t i = 0; i < sizeof(SENSITIVE) / sizeof(SENSITIVE[0]); i++) {
		if (strcmp(p, SENSITIVE[i]) == 0) return true;
	}
	return false;
}

static int risk_score(const PortInfo *info) {
	int risk = 0;
	const char *b = display_bind(info->bind);
	if (strcmp(b, "public") == 0) risk += 100;
	else if (strcmp(b, "unknown") == 0) risk += 40;
	else if (strcmp(b, "local") != 0) risk += 70;
	if (privileged_port_finding(info, nullptr, 0)) risk += 80;
	else if (info->port < USER_PORT_START) risk += 20;
	if (strcmp(display_process(info->process), "unknown") == 0) risk += 20;
	if (is_sensitive_purpose(info->purpose)) risk += 30;
	if (info->age_secs >= 0 && info->age_secs <= 600) risk += 10;
	return risk;
}

static int cmp_risk(const void *a, const void *b) {
	const PortInfo *pa = (const PortInfo *)a;
	const PortInfo *pb = (const PortInfo *)b;
	int ra = risk_score(pa);
	int rb = risk_score(pb);
	if (ra != rb) return rb - ra;
	return pa->port - pb->port;
}

static int terminal_width(void) {
	struct winsize ws;
	int fds[3] = {STDOUT_FILENO, STDERR_FILENO, STDIN_FILENO};
	for (int i = 0; i < 3; i++) {
		if (ioctl(fds[i], TIOCGWINSZ, &ws) == 0 && ws.ws_col > 20) return (int)ws.ws_col;
	}
	const char *cols = getenv("COLUMNS");
	if (cols && *cols) {
		int n = atoi(cols);
		if (n > 20) return n;
	}
	return 100;
}

static void print_divider(int width) {
	if (width < 20) width = 20;
	for (int i = 0; i < width; i++) fputs("─", stdout);
	putchar('\n');
}

static void print_bind_cell(const char *bind, int width) {
	const char *b = display_bind(bind);
	if (use_color()) {
		if (strcmp(b, "public") == 0) { printf("\x1b[1;31m%-*s\x1b[0m", width, b); return; }
		if (strcmp(b, "local") == 0) { printf("\x1b[2m%-*s\x1b[0m", width, b); return; }
		if (strcmp(b, "unknown") != 0) { printf("\x1b[33m%-*s\x1b[0m", width, b); return; }
	}
	printf("%-*s", width, b);
}

static void print_group_table(const char *title, PortInfo *items, size_t len, int port_w, int proc_w, int bind_w, int age_w) {
	if (len == 0) return;
	qsort(items, len, sizeof(PortInfo), cmp_risk);
	if (use_color()) printf("\x1b[1m%s\x1b[0m \x1b[2m(%zu)\x1b[0m\n", title, len);
	else printf("%s (%zu)\n", title, len);
	for (size_t i = 0; i < len; i++) {
		const PortInfo *pi = &items[i];
		printf("   %*d   %-*.*s   ", port_w, pi->port, proc_w, proc_w, display_process(pi->process));
		print_bind_cell(pi->bind, bind_w);
		printf("   %-*s   %s\n", age_w, display_age(pi->age), pi->purpose);
	}
}

static void print_ports(const PortList *list) {
	PortList tcp = {0};
	PortList udp = {0};
	for (size_t i = 0; i < list->len; i++) {
		if (list->items[i].proto == PROTO_UDP) port_list_push(&udp, list->items[i]);
		else port_list_push(&tcp, list->items[i]);
	}
	if (tcp.len == 0 && udp.len == 0) {
		printf("No listening TCP ports or bound UDP sockets found.\n");
		port_list_free(&tcp);
		port_list_free(&udp);
		return;
	}

	int width = terminal_width();
	if (width < 60) {
		for (int g = 0; g < 2; g++) {
			PortList *grp = (g == 0) ? &tcp : &udp;
			if (grp->len == 0) continue;
			qsort(grp->items, grp->len, sizeof(PortInfo), cmp_risk);
			printf("%s (%zu)\n", g == 0 ? "Listening TCP ports" : "Bound UDP sockets", grp->len);
			print_divider(width);
			for (size_t i = 0; i < grp->len; i++) {
				const PortInfo *pi = &grp->items[i];
				printf("  %5d  %s\n", pi->port, pi->purpose);
				printf("         %s", display_bind(pi->bind));
				if (pi->age[0]) printf(" · %s", pi->age);
				if (strcmp(display_process(pi->process), "unknown") != 0) printf(" · %s", pi->process);
				putchar('\n');
			}
		}
		port_list_free(&tcp);
		port_list_free(&udp);
		return;
	}

	int port_w = 5, proc_w = 7, bind_w = 6, age_w = 3;
	for (size_t i = 0; i < list->len; i++) {
		int pl = (int)strlen(display_process(list->items[i].process));
		int bl = (int)strlen(display_bind(list->items[i].bind));
		int al = (int)strlen(display_age(list->items[i].age));
		if (pl > proc_w) proc_w = pl;
		if (bl > bind_w) bind_w = bl;
		if (al > age_w) age_w = al;
	}
	if (proc_w > 24) proc_w = 24;
	if (bind_w > 18) bind_w = 18;
	if (age_w > 10) age_w = 10;

	printf("   %-*s   %-*s   %-*s   %-*s   %s\n", port_w, "PORT", proc_w, "PROCESS", bind_w, "BIND", age_w, "AGE", "WHAT");
	print_divider(width);
	print_group_table("Listening TCP ports", tcp.items, tcp.len, port_w, proc_w, bind_w, age_w);
	print_group_table("Bound UDP sockets", udp.items, udp.len, port_w, proc_w, bind_w, age_w);

	port_list_free(&tcp);
	port_list_free(&udp);
}

static const char *availability_note(int port) {
	if (port < USER_PORT_START) return "Available (system range — binding usually needs root/privilege)";
	if (port >= DYNAMIC_PORT_START) return "Available (dynamic range — the OS hands these to client sockets)";
	return "Available";
}

static void print_port_status(const PortList *list, const int *ports, size_t nports) {
	printf("Port status (%zu)\n", nports);
	int width = terminal_width();
	int port_w = 5, proc_w = 7, bind_w = 6, age_w = 3;
	for (size_t i = 0; i < nports; i++) {
		for (size_t j = 0; j < list->len; j++) {
			if (list->items[j].port == ports[i]) {
				int pl = (int)strlen(display_process(list->items[j].process));
				int bl = (int)strlen(display_bind(list->items[j].bind));
				int al = (int)strlen(display_age(list->items[j].age));
				if (pl > proc_w) proc_w = pl;
				if (bl > bind_w) bind_w = bl;
				if (al > age_w) age_w = al;
			}
		}
	}
	printf("  %-*s   %-5s   %-6s   %-*s   %-*s   %-*s   %s\n",
		port_w, "PORT", "PROTO", "STATUS", proc_w, "PROCESS", bind_w, "BIND", age_w, "AGE", "WHAT");
	print_divider(width);

	for (size_t i = 0; i < nports; i++) {
		int p = ports[i];
		if (p < 1 || p > 65535) {
			printf("  %*d   %-5s   %-6s   %-*s   %-*s   %-*s   %s\n",
				port_w, p, "", "n/a", proc_w, "", bind_w, "", age_w, "", "Not a port (valid range 1-65535)");
			continue;
		}
		bool found = false;
		for (size_t j = 0; j < list->len; j++) {
			if (list->items[j].port == p) {
				found = true;
				const PortInfo *pi = &list->items[j];
				printf("  %*d   %-5s   %-6s   %-*s   ",
					port_w, p, proto_str(pi->proto), "used", proc_w, display_process(pi->process));
				print_bind_cell(pi->bind, bind_w);
				printf("   %-*s   %s\n", age_w, display_age(pi->age), pi->purpose);
			}
		}
		if (!found) {
			printf("  %*d   %-5s   %-6s   %-*s   %-*s   %-*s   %s\n",
				port_w, p, "", "free", proc_w, "", bind_w, "", age_w, "", availability_note(p));
		}
	}
}

static bool is_port_used(const PortList *list, int port) {
	for (size_t i = 0; i < list->len; i++) {
		if (list->items[i].port == port) return true;
	}
	return false;
}

static bool is_good_candidate(const PortList *list, int port) {
	if (port < USER_PORT_START || is_port_used(list, port) || tcp_common_port(port) != nullptr) return false;
	if (port == 6000 || port == 6666 || port == 6667) return false;
	return true;
}

static const char *why_suggested(int port) {
	switch (port) {
	case 3000: return "popular app/dev default";
	case 5173: return "Vite default";
	case 8000: return "common local server";
	case 8080: return "common alternate HTTP port";
	case 9000: return "common app/debug port";
	case 3001: case 3002: case 3003: case 3004: case 3005:
		return "close to the common 3000 dev range";
	default:
		if (port >= 3000 && port <= 3999) return "free port in the common dev range";
		if (port >= 5000 && port <= 5999) return "free port in a clean app range";
		if (port >= 7000 && port <= 7999) return "free port in a secondary app range";
		return "high unclaimed app port";
	}
}

static int recommend_port(const PortList *list, const char **reason) {
	static const int PREFERRED[] = {3000, 3001, 3002, 5173, 8000, 8080, 9000};
	int free_pref[7];
	size_t n = 0;
	for (size_t i = 0; i < sizeof(PREFERRED) / sizeof(PREFERRED[0]); i++) {
		if (!is_port_used(list, PREFERRED[i])) free_pref[n++] = PREFERRED[i];
	}
	if (n > 0) {
		int p = free_pref[arc4random_uniform((uint32_t)n)];
		*reason = why_suggested(p);
		return p;
	}

	static const int RANGES[][2] = {{3000, 3999}, {5000, 5999}, {7000, 7999}, {10000, 19999}};
	for (size_t r = 0; r < sizeof(RANGES) / sizeof(RANGES[0]); r++) {
		int cands[32];
		size_t nc = 0;
		for (int p = RANGES[r][0]; p <= RANGES[r][1] && nc < 32; p++) {
			if (is_good_candidate(list, p)) cands[nc++] = p;
		}
		if (nc > 0) {
			int p = cands[arc4random_uniform((uint32_t)nc)];
			*reason = why_suggested(p);
			return p;
		}
	}
	*reason = "";
	return 0;
}

static void print_help(void) {
	if (use_color()) {
		printf("\x1b[38;2;55;195;160m\x1b[1mUSAGE\x1b[0m\n");
		printf("  \x1b[2m%%\x1b[0m portwhat \x1b[2m[command | ports...]\x1b[0m\n\n");
		printf("\x1b[38;2;55;195;160m\x1b[1mCOMMANDS\x1b[0m\n");
		printf("  \x1b[1m(default)     \x1b[0mOverview + security notes + recommended next port\n");
		printf("  \x1b[1mnext          \x1b[0mPrint only the recommended free port number\n");
		printf("  \x1b[1m<port>...     \x1b[0mShow status for specific ports (e.g. portwhat 3000 80)\n");
	} else {
		printf("USAGE\n");
		printf("  portwhat [command | ports...]\n\n");
		printf("COMMANDS\n");
		printf("  (default)     Overview + security notes + recommended next port\n");
		printf("  next          Print only the recommended free port number\n");
		printf("  <port>...     Show status for specific ports (e.g. portwhat 3000 80)\n");
	}
}

int main(int argc, char **argv) {
	if (argc >= 2 && (strcmp(argv[1], "help") == 0 || strcmp(argv[1], "usage") == 0 ||
	                  strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)) {
		print_help();
		return 0;
	}

	PortList list = {0};
	if (discover_ports(&list) != 0) {
		fprintf(stderr, "error: could not discover listening ports\n");
		return 1;
	}

	if (argc == 1) {
		printf("Scan mode: %s\n\n", scan_mode());
		print_ports(&list);
		print_security_notes(&list);
		const char *reason = "";
		int next = recommend_port(&list, &reason);
		if (next > 0) printf("\nRecommended next port\n  %d (%s)\n", next, reason);
		port_list_free(&list);
		return 0;
	}

	if (strcmp(argv[1], "next") == 0) {
		const char *reason = "";
		int next = recommend_port(&list, &reason);
		port_list_free(&list);
		if (next == 0) return 1;
		printf("%d\n", next);
		return 0;
	}

	int *ports = malloc((size_t)(argc - 1) * sizeof(int));
	if (!ports) {
		port_list_free(&list);
		return 1;
	}
	for (int i = 1; i < argc; i++) {
		char *end = nullptr;
		errno = 0;
		long v = strtol(argv[i], &end, 10);
		if (errno != 0 || end == argv[i] || *end != '\0') {
			fprintf(stderr, "unknown command: %s\n\n", argv[1]);
			print_help();
			free(ports);
			port_list_free(&list);
			return 2;
		}
		ports[i - 1] = (int)v;
	}
	printf("Scan mode: %s\n\n", scan_mode());
	print_port_status(&list, ports, (size_t)(argc - 1));
	free(ports);
	port_list_free(&list);
	return 0;
}
