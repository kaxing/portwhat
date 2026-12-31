#define _DARWIN_C_SOURCE

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <optional>
#include <poll.h>
#include <pwd.h>
#include <random>
#include <signal.h>
#include <string>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

constexpr int USER_PORT_START = 1024;
constexpr int DYNAMIC_PORT_START = 49152;

enum class Proto : uint8_t { Tcp, Udp };

struct PortInfo {
	int port = 0;
	Proto proto = Proto::Tcp;
	int pid = 0;
	std::string process = "unknown";
	std::string owner = "unknown";
	std::string bind = "unknown";
	std::string age;
	int64_t age_secs = -1;
	std::string purpose;
};

struct FirewallState {
	bool known = false;
	bool enabled = false;
	std::string detail;
};

struct SecurityStats {
	int public_cnt = 0;
	int iface_cnt = 0;
	int local_cnt = 0;
	int unknown_bind = 0;
	int known_proc = 0;
	int unknown_proc = 0;
};

static bool use_color() {
	static const bool enabled = [] {
		const char *nc = std::getenv("NO_COLOR");
		return isatty(STDOUT_FILENO) && (!nc || !*nc);
	}();
	return enabled;
}

static constexpr std::string_view proto_str(Proto p) {
	return p == Proto::Udp ? "udp" : "tcp";
}

static std::string_view display_bind(std::string_view s) {
	if (s.empty() || s == "unknown") return "unknown";
	if (s.starts_with("127.") || s == "localhost" || s == "::1") return "local";
	if (s == "*" || s == "0.0.0.0" || s == "::") return "public";
	return s;
}

static bool is_public_or_facing(std::string_view bind) {
	auto b = display_bind(bind);
	return b != "local" && b != "unknown";
}

static int bind_exposure(std::string_view bind) {
	auto b = display_bind(bind);
	if (b == "public") return 3;
	if (b == "local") return 1;
	if (b == "unknown") return 0;
	return 2;
}

static std::string_view display_process(std::string_view s) {
	return s.empty() ? "unknown" : s;
}

static std::string_view display_age(std::string_view s) {
	return (s.empty() || s == "unknown") ? "" : s;
}

static std::string humanize_duration(int64_t secs) {
	if (secs < 0) secs = 0;
	int64_t days = secs / 86400; secs %= 86400;
	int64_t hours = secs / 3600; secs %= 3600;
	int64_t mins = secs / 60;    secs %= 60;
	char buf[32];
	if (days > 0) {
		if (hours > 0) std::snprintf(buf, sizeof(buf), "%lldd%lldh", (long long)days, (long long)hours);
		else if (mins > 0) std::snprintf(buf, sizeof(buf), "%lldd%lldm", (long long)days, (long long)mins);
		else std::snprintf(buf, sizeof(buf), "%lldd", (long long)days);
	} else if (hours > 0) {
		if (mins > 0) std::snprintf(buf, sizeof(buf), "%lldh%lldm", (long long)hours, (long long)mins);
		else std::snprintf(buf, sizeof(buf), "%lldh", (long long)hours);
	} else if (mins > 0) {
		std::snprintf(buf, sizeof(buf), "%lldm", (long long)mins);
	} else {
		std::snprintf(buf, sizeof(buf), "%llds", (long long)secs);
	}
	return buf;
}

static std::optional<std::string_view> tcp_common_port(int port) {
	static constexpr std::array<std::pair<int, std::string_view>, 17> MAP = {{
		{22, "SSH"}, {25, "SMTP"}, {53, "DNS"}, {80, "HTTP"}, {110, "POP3"},
		{143, "IMAP"}, {443, "HTTPS"}, {465, "SMTPS"}, {587, "SMTP submission"},
		{993, "IMAPS"}, {995, "POP3S"}, {3306, "MySQL"}, {5432, "PostgreSQL"},
		{6379, "Redis"}, {8000, "Common dev server"}, {8080, "HTTP alt / app server"},
		{9000, "App / debug server"},
	}};
	for (auto [p, name] : MAP) {
		if (p == port) return name;
	}
	return std::nullopt;
}

static std::optional<std::string_view> udp_common_port(int port) {
	static constexpr std::array<std::pair<int, std::string_view>, 11> MAP = {{
		{53, "DNS"}, {67, "DHCP server"}, {68, "DHCP client"}, {69, "TFTP"},
		{123, "NTP"}, {161, "SNMP"}, {514, "Syslog"}, {1900, "SSDP / UPnP"},
		{4500, "IPsec NAT-T"}, {5353, "mDNS / Bonjour"}, {51820, "WireGuard"},
	}};
	for (auto [p, name] : MAP) {
		if (p == port) return name;
	}
	return std::nullopt;
}

static bool iequals(std::string_view a, std::string_view b) {
	return a.size() == b.size() && strncasecmp(a.data(), b.data(), a.size()) == 0;
}

static bool istarts_with(std::string_view s, std::string_view prefix) {
	return s.size() >= prefix.size() && strncasecmp(s.data(), prefix.data(), prefix.size()) == 0;
}

static bool icontains(std::string_view hay, std::string_view needle) {
	if (needle.empty()) return true;
	if (hay.size() < needle.size()) return false;
	for (size_t i = 0; i + needle.size() <= hay.size(); i++) {
		if (strncasecmp(hay.data() + i, needle.data(), needle.size()) == 0) return true;
	}
	return false;
}

static std::optional<std::string> service_from_etc(int port, Proto proto) {
	FILE *f = std::fopen("/etc/services", "r");
	if (!f) return std::nullopt;
	std::string target = std::to_string(port) + "/" + std::string(proto_str(proto));
	char line[256];
	while (std::fgets(line, sizeof(line), f)) {
		if (char *hash = std::strchr(line, '#')) *hash = '\0';
		char svc[64], pp[64];
		if (std::sscanf(line, "%63s %63s", svc, pp) == 2 && target == pp) {
			std::fclose(f);
			return std::string(svc) + " (/etc/services)";
		}
	}
	std::fclose(f);
	return std::nullopt;
}

static std::string explain_port(int port, Proto proto, std::string_view process, std::string_view cmdline) {
	if (auto common = (proto == Proto::Udp) ? udp_common_port(port) : tcp_common_port(port)) {
		return std::string(*common);
	}

	static constexpr std::array<std::pair<std::string_view, std::string_view>, 12> HINTS = {{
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
	}};
	if (!cmdline.empty()) {
		for (auto [needle, purpose] : HINTS) {
			if (icontains(cmdline, needle)) return std::string(purpose);
		}
	}

	auto name = display_process(process);
	if (istarts_with(name, "postgres")) return "PostgreSQL";
	if (istarts_with(name, "redis")) return "Redis";
	if (icontains(name, "docker")) return "Docker / container service";
	if (istarts_with(name, "node") || iequals(name, "bun") || iequals(name, "deno")) return "JavaScript app/dev server";
	if (istarts_with(name, "python")) return "Python app/server";
	if (iequals(name, "go")) return "Go app/server";
	if (proto != Proto::Udp && port >= 3000 && port <= 3999) return "Likely local development server";

	if (port < USER_PORT_START || name == "unknown") {
		if (auto svc = service_from_etc(port, proto)) return *svc;
	}
	if (port >= DYNAMIC_PORT_START) return "Dynamic/private port (ephemeral)";
	return "Unknown app/service";
}

// --- Socket & process discovery ---

struct ProcMeta {
	int64_t age_secs = -1;
	std::string age;
	std::string cmdline;
};

static int64_t parse_etime(std::string_view s) {
	while (!s.empty() && std::isspace((unsigned char)s.front())) s.remove_prefix(1);
	int days = 0;
	if (auto dash = s.find('-'); dash != std::string_view::npos) {
		days = std::atoi(std::string(s.substr(0, dash)).c_str());
		s.remove_prefix(dash + 1);
	}
	int parts[3] = {0, 0, 0};
	int n = 0;
	while (!s.empty() && n < 3) {
		parts[n++] = std::atoi(std::string(s).c_str());
		auto colon = s.find(':');
		if (colon == std::string_view::npos) break;
		s.remove_prefix(colon + 1);
	}
	if (n == 3) return (int64_t)days * 86400 + (int64_t)parts[0] * 3600 + (int64_t)parts[1] * 60 + parts[2];
	if (n == 2) return (int64_t)days * 86400 + (int64_t)parts[0] * 60 + parts[1];
	if (n == 1) return (int64_t)days * 86400 + parts[0];
	return -1;
}

static const ProcMeta &get_proc_meta(int pid, std::unordered_map<int, ProcMeta> &cache) {
	if (auto it = cache.find(pid); it != cache.end()) return it->second;
	ProcMeta meta;
	if (pid > 0) {
		char cmd[128];
		std::snprintf(cmd, sizeof(cmd), "ps -p %d -o etime=,args= 2>/dev/null", pid);
		if (FILE *fp = popen(cmd, "r")) {
			char line[1024];
			if (std::fgets(line, sizeof(line), fp)) {
				std::string_view sv(line);
				while (!sv.empty() && (sv.back() == '\n' || sv.back() == '\r')) sv.remove_suffix(1);
				while (!sv.empty() && std::isspace((unsigned char)sv.front())) sv.remove_prefix(1);
				size_t sp = 0;
				while (sp < sv.size() && !std::isspace((unsigned char)sv[sp])) sp++;
				if (sp > 0) {
					meta.age_secs = parse_etime(sv.substr(0, sp));
					if (meta.age_secs >= 0) meta.age = humanize_duration(meta.age_secs);
				}
				sv.remove_prefix(sp);
				while (!sv.empty() && std::isspace((unsigned char)sv.front())) sv.remove_prefix(1);
				meta.cmdline = std::string(sv);
			}
			pclose(fp);
		}
	}
	return cache.emplace(pid, std::move(meta)).first->second;
}

static std::optional<std::pair<std::string, int>> parse_host_port(std::string_view name) {
	if (name.contains("->")) return std::nullopt;
	auto colon = name.rfind(':');
	if (colon == std::string_view::npos) return std::nullopt;
	int port = std::atoi(std::string(name.substr(colon + 1)).c_str());
	if (port <= 0 || port > 65535) return std::nullopt;
	auto host = name.substr(0, colon);
	if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
		host = host.substr(1, host.size() - 2);
	}
	return std::pair{host.empty() ? std::string("unknown") : std::string(host), port};
}

static std::optional<std::vector<PortInfo>> discover_ports() {
	FILE *fp = popen("lsof -nP -iTCP -sTCP:LISTEN -iUDP -F pcunTP 2>/dev/null", "r");
	if (!fp) return std::nullopt;

	std::vector<PortInfo> raw;
	std::unordered_map<int, ProcMeta> cache;
	int cur_pid = 0;
	std::string cur_proc = "unknown";
	std::string cur_owner = "unknown";
	std::optional<Proto> cur_proto;

	char line[1024];
	while (std::fgets(line, sizeof(line), fp)) {
		std::string_view sv(line);
		while (!sv.empty() && (sv.back() == '\n' || sv.back() == '\r')) sv.remove_suffix(1);
		if (sv.size() < 2) continue;
		char tag = sv[0];
		auto val = sv.substr(1);

		switch (tag) {
		case 'p':
			cur_pid = std::atoi(std::string(val).c_str());
			cur_proc = "unknown";
			cur_owner = "unknown";
			cur_proto = std::nullopt;
			break;
		case 'c':
			cur_proc = std::string(val);
			break;
		case 'u': {
			uid_t uid = (uid_t)std::strtoul(std::string(val).c_str(), nullptr, 10);
			if (struct passwd *pw = getpwuid(uid); pw && pw->pw_name && pw->pw_name[0]) {
				cur_owner = pw->pw_name;
			} else {
				cur_owner = std::string(val);
			}
			break;
		}
		case 'P':
			if (iequals(val, "TCP")) cur_proto = Proto::Tcp;
			else if (iequals(val, "UDP")) cur_proto = Proto::Udp;
			else cur_proto = std::nullopt;
			break;
		case 'n': {
			if (!cur_proto) break;
			auto parsed = parse_host_port(val);
			if (!parsed) break;
			auto &[ip, port] = *parsed;
			if (*cur_proto == Proto::Udp && port >= DYNAMIC_PORT_START && !udp_common_port(port)) break;
			const auto &meta = get_proc_meta(cur_pid, cache);
			raw.push_back(PortInfo{
				.port = port,
				.proto = *cur_proto,
				.pid = cur_pid,
				.process = cur_proc,
				.owner = cur_owner,
				.bind = ip,
				.age = meta.age,
				.age_secs = meta.age_secs,
				.purpose = explain_port(port, *cur_proto, cur_proc, meta.cmdline),
			});
			break;
		}
		default:
			break;
		}
	}
	pclose(fp);

	std::sort(raw.begin(), raw.end(), [](const PortInfo &a, const PortInfo &b) {
		return std::tie(a.port, a.proto) < std::tie(b.port, b.proto);
	});
	std::vector<PortInfo> out;
	out.reserve(raw.size());
	for (auto &pi : raw) {
		if (out.empty() || out.back().port != pi.port || out.back().proto != pi.proto) {
			out.push_back(std::move(pi));
		} else {
			auto &dst = out.back();
			if (dst.process == "unknown" && pi.process != "unknown") {
				dst.process = std::move(pi.process);
				dst.owner = std::move(pi.owner);
				dst.age = std::move(pi.age);
				dst.age_secs = pi.age_secs;
				dst.pid = pi.pid;
				dst.purpose = std::move(pi.purpose);
			}
			if (bind_exposure(pi.bind) > bind_exposure(dst.bind)) {
				dst.bind = std::move(pi.bind);
			}
		}
	}
	return out;
}

// --- Security analysis ---

static std::string_view scan_mode() {
	return geteuid() == 0
		? "privileged (root)"
		: "unprivileged — other users' sockets may lack process details";
}

static bool is_system_user(std::string_view owner) {
	if (owner.empty()) return false;
	return iequals(owner, "root") || iequals(owner, "daemon") ||
	       owner.front() == '_' || istarts_with(owner, "systemd-");
}

static std::optional<std::string> privileged_port_finding(const PortInfo &info) {
	if (info.port >= USER_PORT_START) return std::nullopt;
	if (info.owner.empty() || info.owner == "unknown" || is_system_user(info.owner)) return std::nullopt;
	char buf[256];
	std::snprintf(buf, sizeof(buf),
		"! %d/%.*s (%.*s) is a system-range port running as \"%s\", not a system account",
		info.port,
		(int)proto_str(info.proto).size(), proto_str(info.proto).data(),
		(int)display_process(info.process).size(), display_process(info.process).data(),
		info.owner.c_str());
	return std::string(buf);
}

static std::optional<std::string> run_quick(const std::vector<const char *> &args) {
	int pipefd[2];
	if (pipe(pipefd) != 0) return std::nullopt;
	pid_t pid = fork();
	if (pid < 0) {
		close(pipefd[0]);
		close(pipefd[1]);
		return std::nullopt;
	}
	if (pid == 0) {
		close(pipefd[0]);
		dup2(pipefd[1], STDOUT_FILENO);
		if (int devnull = open("/dev/null", O_WRONLY); devnull >= 0) {
			dup2(devnull, STDERR_FILENO);
			close(devnull);
		}
		close(pipefd[1]);
		std::vector<char *> argv;
		argv.reserve(args.size() + 1);
		for (auto *a : args) argv.push_back(const_cast<char *>(a));
		argv.push_back(nullptr);
		execvp(argv[0], argv.data());
		_exit(127);
	}
	close(pipefd[1]);

	std::string out;
	char buf[512];
	struct pollfd pfd = {.fd = pipefd[0], .events = POLLIN};
	while (out.size() < 4096) {
		if (poll(&pfd, 1, 2000) <= 0) {
			kill(pid, SIGKILL);
			break;
		}
		ssize_t n = read(pipefd[0], buf, sizeof(buf));
		if (n <= 0) break;
		out.append(buf, (size_t)n);
	}
	close(pipefd[0]);

	int status = 0;
	waitpid(pid, &status, 0);
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return out;
	return std::nullopt;
}

static FirewallState detect_firewall() {
#if defined(__APPLE__)
	if (auto out = run_quick({"/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"})) {
		if (icontains(*out, "enabled")) {
			return {true, true, "the macOS application firewall is enabled"};
		}
		if (icontains(*out, "disabled")) {
			return {true, false, "the macOS application firewall is disabled (pf state needs root to check)"};
		}
	}
	if (auto out = run_quick({"pfctl", "-s", "info"}); out && out->contains("Status: Enabled")) {
		return {true, true, "pf is enabled"};
	}
	return {false, false, "could not query socketfilterfw or pfctl"};
#elif defined(__linux__)
	if (auto out = run_quick({"ufw", "status"})) {
		if (out->contains("Status: active")) return {true, true, "ufw is active"};
		if (out->contains("Status: inactive")) return {true, false, "ufw is inactive"};
	}
	if (auto out = run_quick({"firewall-cmd", "--state"}); out && out->contains("running")) {
		return {true, true, "firewalld is running"};
	}
	if (auto out = run_quick({"nft", "list", "ruleset"})) {
		auto trimmed = std::string_view(*out);
		while (!trimmed.empty() && std::isspace((unsigned char)trimmed.front())) trimmed.remove_prefix(1);
		if (!trimmed.empty()) return {true, true, "an nftables ruleset is loaded"};
		return {true, false, "the nftables ruleset is empty"};
	}
	return {false, false, "ufw/firewalld/nft not available or need root"};
#else
	return {false, false, "no firewall probe for this OS"};
#endif
}

static void print_security_notes(const std::vector<PortInfo> &list) {
	if (list.empty()) return;
	auto fw = detect_firewall();
	SecurityStats st;
	for (const auto &pi : list) {
		auto b = display_bind(pi.bind);
		if (b == "public") st.public_cnt++;
		else if (b == "local") st.local_cnt++;
		else if (b == "unknown") st.unknown_bind++;
		else st.iface_cnt++;
		if (display_process(pi.process) == "unknown") st.unknown_proc++;
		else st.known_proc++;
	}

	const char *fw_label = !fw.known ? "unknown" : (fw.enabled ? "enabled" : "disabled");
	bool color = use_color();

	std::printf("\n");
	if (color) std::printf("\x1b[38;2;55;195;160m\x1b[1mSECURITY OVERVIEW\x1b[0m\n");
	else std::printf("Security overview\n");
	std::printf("  Exposure:  %d public · %d interface · %d local · %d unknown\n",
		st.public_cnt, st.iface_cnt, st.local_cnt, st.unknown_bind);
	std::printf("  Processes: %d identified · %d unknown\n", st.known_proc, st.unknown_proc);
	std::printf("  Firewall:  %s — %s\n", fw_label, fw.detail.c_str());

	int exposed = st.public_cnt + st.iface_cnt;
	int unknown_exposed = 0;
	for (const auto &pi : list) {
		if (is_public_or_facing(pi.bind) && display_process(pi.process) == "unknown") unknown_exposed++;
		if (auto finding = privileged_port_finding(pi)) {
			if (color) std::printf("  \x1b[33m%s\x1b[0m\n", finding->c_str());
			else std::printf("  %s\n", finding->c_str());
		}
	}
	if (exposed > 0 && fw.known && !fw.enabled) {
		if (color) std::printf("  \x1b[31m! %d network-facing endpoint(s) with the host firewall disabled\x1b[0m\n", exposed);
		else std::printf("  ! %d network-facing endpoint(s) with the host firewall disabled\n", exposed);
	}
	if (unknown_exposed > 0) {
		if (color) std::printf("  \x1b[33m! %d network-facing port(s) owned by unidentifiable process(es) — inspect with sudo\x1b[0m\n", unknown_exposed);
		else std::printf("  ! %d network-facing port(s) owned by unidentifiable process(es) — inspect with sudo\n", unknown_exposed);
	}
	if (st.unknown_proc > 0 && geteuid() != 0) {
		std::printf("  Tip: sudo `which portwhat` can identify the %d unknown process(es)\n", st.unknown_proc);
	}
}

// --- Risk sorting, rendering & port recommendation ---

static bool is_sensitive_purpose(std::string_view p) {
	static constexpr std::array<std::string_view, 12> SENSITIVE = {
		"SSH", "DNS", "SMTP", "SMTP submission", "SMTPS",
		"POP3", "POP3S", "IMAP", "IMAPS",
		"MySQL", "PostgreSQL", "Redis",
	};
	return std::find(SENSITIVE.begin(), SENSITIVE.end(), p) != SENSITIVE.end();
}

static int risk_score(const PortInfo &info) {
	int risk = 0;
	auto b = display_bind(info.bind);
	if (b == "public") risk += 100;
	else if (b == "unknown") risk += 40;
	else if (b != "local") risk += 70;
	if (privileged_port_finding(info)) risk += 80;
	else if (info.port < USER_PORT_START) risk += 20;
	if (display_process(info.process) == "unknown") risk += 20;
	if (is_sensitive_purpose(info.purpose)) risk += 30;
	if (info.age_secs >= 0 && info.age_secs <= 600) risk += 10;
	return risk;
}

static int terminal_width() {
	struct winsize ws;
	for (int fd : {STDOUT_FILENO, STDERR_FILENO, STDIN_FILENO}) {
		if (ioctl(fd, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 20) return ws.ws_col;
	}
	if (const char *cols = std::getenv("COLUMNS"); cols && *cols) {
		if (int n = std::atoi(cols); n > 20) return n;
	}
	return 100;
}

static void print_divider(int width) {
	for (int i = 0; i < std::max(20, width); i++) std::fputs("─", stdout);
	std::putchar('\n');
}

static void print_bind_cell(std::string_view bind, int width) {
	auto b = display_bind(bind);
	std::string s(b);
	if (use_color()) {
		if (b == "public") { std::printf("\x1b[1;31m%-*s\x1b[0m", width, s.c_str()); return; }
		if (b == "local") { std::printf("\x1b[2m%-*s\x1b[0m", width, s.c_str()); return; }
		if (b != "unknown") { std::printf("\x1b[33m%-*s\x1b[0m", width, s.c_str()); return; }
	}
	std::printf("%-*s", width, s.c_str());
}

static void print_group_table(const char *title, std::vector<PortInfo> &items, int port_w, int proc_w, int bind_w, int age_w) {
	if (items.empty()) return;
	std::stable_sort(items.begin(), items.end(), [](const PortInfo &a, const PortInfo &b) {
		int ra = risk_score(a), rb = risk_score(b);
		return ra != rb ? ra > rb : a.port < b.port;
	});
	if (use_color()) std::printf("\x1b[1m%s\x1b[0m \x1b[2m(%zu)\x1b[0m\n", title, items.size());
	else std::printf("%s (%zu)\n", title, items.size());
	for (const auto &pi : items) {
		auto proc = display_process(pi.process);
		auto age = display_age(pi.age);
		std::printf("   %*d   %-*.*s   ", port_w, pi.port, proc_w, proc_w, std::string(proc).c_str());
		print_bind_cell(pi.bind, bind_w);
		std::printf("   %-*s   %s\n", age_w, std::string(age).c_str(), pi.purpose.c_str());
	}
}

static void print_ports(const std::vector<PortInfo> &list) {
	std::vector<PortInfo> tcp, udp;
	for (const auto &pi : list) {
		(pi.proto == Proto::Udp ? udp : tcp).push_back(pi);
	}
	if (tcp.empty() && udp.empty()) {
		std::printf("No listening TCP ports or bound UDP sockets found.\n");
		return;
	}

	int width = terminal_width();
	if (width < 60) {
		auto print_compact = [&](const char *title, std::vector<PortInfo> &grp) {
			if (grp.empty()) return;
			std::stable_sort(grp.begin(), grp.end(), [](const PortInfo &a, const PortInfo &b) {
				int ra = risk_score(a), rb = risk_score(b);
				return ra != rb ? ra > rb : a.port < b.port;
			});
			std::printf("%s (%zu)\n", title, grp.size());
			print_divider(width);
			for (const auto &pi : grp) {
				std::printf("  %5d  %s\n", pi.port, pi.purpose.c_str());
				std::printf("         %s", std::string(display_bind(pi.bind)).c_str());
				if (!pi.age.empty()) std::printf(" · %s", pi.age.c_str());
				if (display_process(pi.process) != "unknown") std::printf(" · %s", pi.process.c_str());
				std::putchar('\n');
			}
		};
		print_compact("Listening TCP ports", tcp);
		print_compact("Bound UDP sockets", udp);
		return;
	}

	int port_w = 5, proc_w = 7, bind_w = 6, age_w = 3;
	for (const auto &pi : list) {
		proc_w = std::max(proc_w, (int)display_process(pi.process).size());
		bind_w = std::max(bind_w, (int)display_bind(pi.bind).size());
		age_w = std::max(age_w, (int)display_age(pi.age).size());
	}
	proc_w = std::min(proc_w, 24);
	bind_w = std::min(bind_w, 18);
	age_w = std::min(age_w, 10);

	std::printf("   %-*s   %-*s   %-*s   %-*s   %s\n", port_w, "PORT", proc_w, "PROCESS", bind_w, "BIND", age_w, "AGE", "WHAT");
	print_divider(width);
	print_group_table("Listening TCP ports", tcp, port_w, proc_w, bind_w, age_w);
	print_group_table("Bound UDP sockets", udp, port_w, proc_w, bind_w, age_w);
}

static const char *availability_note(int port) {
	if (port < USER_PORT_START) return "Available (system range — binding usually needs root/privilege)";
	if (port >= DYNAMIC_PORT_START) return "Available (dynamic range — the OS hands these to client sockets)";
	return "Available";
}

static void print_port_status(const std::vector<PortInfo> &list, const std::vector<int> &ports) {
	std::printf("Port status (%zu)\n", ports.size());
	int width = terminal_width();
	int port_w = 5, proc_w = 7, bind_w = 6, age_w = 3;
	for (int p : ports) {
		for (const auto &pi : list) {
			if (pi.port == p) {
				proc_w = std::max(proc_w, (int)display_process(pi.process).size());
				bind_w = std::max(bind_w, (int)display_bind(pi.bind).size());
				age_w = std::max(age_w, (int)display_age(pi.age).size());
			}
		}
	}
	std::printf("  %-*s   %-5s   %-6s   %-*s   %-*s   %-*s   %s\n",
		port_w, "PORT", "PROTO", "STATUS", proc_w, "PROCESS", bind_w, "BIND", age_w, "AGE", "WHAT");
	print_divider(width);

	for (int p : ports) {
		if (p < 1 || p > 65535) {
			std::printf("  %*d   %-5s   %-6s   %-*s   %-*s   %-*s   %s\n",
				port_w, p, "", "n/a", proc_w, "", bind_w, "", age_w, "", "Not a port (valid range 1-65535)");
			continue;
		}
		bool found = false;
		for (const auto &pi : list) {
			if (pi.port == p) {
				found = true;
				std::printf("  %*d   %-5s   %-6s   %-*s   ",
					port_w, p, std::string(proto_str(pi.proto)).c_str(), "used",
					proc_w, std::string(display_process(pi.process)).c_str());
				print_bind_cell(pi.bind, bind_w);
				std::printf("   %-*s   %s\n", age_w, std::string(display_age(pi.age)).c_str(), pi.purpose.c_str());
			}
		}
		if (!found) {
			std::printf("  %*d   %-5s   %-6s   %-*s   %-*s   %-*s   %s\n",
				port_w, p, "", "free", proc_w, "", bind_w, "", age_w, "", availability_note(p));
		}
	}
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

static size_t rand_index(size_t n) {
	static std::mt19937 rng{std::random_device{}()};
	return std::uniform_int_distribution<size_t>(0, n - 1)(rng);
}

static std::optional<std::pair<int, const char *>> recommend_port(const std::vector<PortInfo> &list) {
	auto is_used = [&](int port) {
		return std::any_of(list.begin(), list.end(), [port](const PortInfo &pi) { return pi.port == port; });
	};

	std::vector<int> free_pref;
	for (int p : {3000, 3001, 3002, 5173, 8000, 8080, 9000}) {
		if (!is_used(p)) free_pref.push_back(p);
	}
	if (!free_pref.empty()) {
		int p = free_pref[rand_index(free_pref.size())];
		return std::pair{p, why_suggested(p)};
	}

	static constexpr std::array<std::pair<int, int>, 4> RANGES = {{{3000, 3999}, {5000, 5999}, {7000, 7999}, {10000, 19999}}};
	for (auto [lo, hi] : RANGES) {
		std::vector<int> cands;
		for (int p = lo; p <= hi && cands.size() < 32; p++) {
			if (p >= USER_PORT_START && !is_used(p) && !tcp_common_port(p) && p != 6000 && p != 6666 && p != 6667) {
				cands.push_back(p);
			}
		}
		if (!cands.empty()) {
			int p = cands[rand_index(cands.size())];
			return std::pair{p, why_suggested(p)};
		}
	}
	return std::nullopt;
}

static void print_help() {
	if (use_color()) {
		std::printf("\x1b[38;2;55;195;160m\x1b[1mUSAGE\x1b[0m\n");
		std::printf("  \x1b[2m%%\x1b[0m portwhat \x1b[2m[command | ports...]\x1b[0m\n\n");
		std::printf("\x1b[38;2;55;195;160m\x1b[1mCOMMANDS\x1b[0m\n");
		std::printf("  \x1b[1m(default)     \x1b[0mOverview + security notes + recommended next port\n");
		std::printf("  \x1b[1mnext          \x1b[0mPrint only the recommended free port number\n");
		std::printf("  \x1b[1m<port>...     \x1b[0mShow status for specific ports (e.g. portwhat 3000 80)\n");
	} else {
		std::printf("USAGE\n");
		std::printf("  portwhat [command | ports...]\n\n");
		std::printf("COMMANDS\n");
		std::printf("  (default)     Overview + security notes + recommended next port\n");
		std::printf("  next          Print only the recommended free port number\n");
		std::printf("  <port>...     Show status for specific ports (e.g. portwhat 3000 80)\n");
	}
}

int main(int argc, char **argv) {
	if (argc >= 2) {
		std::string_view arg1(argv[1]);
		if (arg1 == "help" || arg1 == "usage" || arg1 == "-h" || arg1 == "--help") {
			print_help();
			return 0;
		}
	}

	auto list = discover_ports();
	if (!list) {
		std::fprintf(stderr, "error: could not discover listening ports\n");
		return 1;
	}

	if (argc == 1) {
		std::printf("Scan mode: %s\n\n", std::string(scan_mode()).c_str());
		print_ports(*list);
		print_security_notes(*list);
		if (auto next = recommend_port(*list)) {
			std::printf("\nRecommended next port\n  %d (%s)\n", next->first, next->second);
		}
		return 0;
	}

	if (std::string_view(argv[1]) == "next") {
		auto next = recommend_port(*list);
		if (!next) return 1;
		std::printf("%d\n", next->first);
		return 0;
	}

	std::vector<int> ports;
	ports.reserve((size_t)(argc - 1));
	for (int i = 1; i < argc; i++) {
		char *end = nullptr;
		errno = 0;
		long v = std::strtol(argv[i], &end, 10);
		if (errno != 0 || end == argv[i] || *end != '\0') {
			std::fprintf(stderr, "unknown command: %s\n\n", argv[1]);
			print_help();
			return 2;
		}
		ports.push_back((int)v);
	}
	std::printf("Scan mode: %s\n\n", std::string(scan_mode()).c_str());
	print_port_status(*list, ports);
	return 0;
}
