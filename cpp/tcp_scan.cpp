// cpp/tcp_scan.cpp
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

namespace {

long long now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

std::string json_escape(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '"' || c == '\\') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

bool probe_once(const std::string& host, int port, int timeout_ms, long long& elapsed_ms, std::string& err) {
    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo* res = nullptr;
    int gai = getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res);
    if (gai != 0 || !res) {
        err = gai_strerror(gai);
        return false;
    }

    int fd = -1;
    bool ok = false;
    long long start = now_ms();

    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;

        int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);

        int rc = connect(fd, p->ai_addr, p->ai_addrlen);
        if (rc == 0) {
            ok = true;
            err.clear();
            close(fd);
            break;
        }
        if (errno != EINPROGRESS) {
            err = std::strerror(errno);
            close(fd);
            continue;
        }

        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(fd, &wfds);

        struct timeval tv {};
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;

        int sel = select(fd + 1, nullptr, &wfds, nullptr, &tv);
        if (sel > 0) {
            int so_err = 0;
            socklen_t len = sizeof(so_err);
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len);
            if (so_err == 0) {
                ok = true;
                err.clear();
                close(fd);
                break;
            }
            err = std::strerror(so_err);
        } else if (sel == 0) {
            err = "timeout";
        } else {
            err = std::strerror(errno);
        }
        close(fd);
    }

    elapsed_ms = now_ms() - start;
    freeaddrinfo(res);
    return ok;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "usage: tcp_scan <host> <port1,port2,...> [timeout_ms]\n";
        return 2;
    }

    std::string host = argv[1];
    std::string ports_arg = argv[2];
    int timeout_ms = (argc >= 4) ? std::atoi(argv[3]) : 1500;
    if (timeout_ms < 100) timeout_ms = 100;

    std::cout << "[";
    bool first = true;
    size_t pos = 0;
    while (pos <= ports_arg.size()) {
        size_t comma = ports_arg.find(',', pos);
        std::string token = (comma == std::string::npos) ? ports_arg.substr(pos) : ports_arg.substr(pos, comma - pos);
        int port = std::atoi(token.c_str());
        if (port > 0 && port <= 65535) {
            long long ms = 0;
            std::string err;
            bool open = probe_once(host, port, timeout_ms, ms, err);

            if (!first) std::cout << ",";
            first = false;
            std::cout << "{\"port\":" << port
                      << ",\"open\":" << (open ? "true" : "false")
                      << ",\"ms\":" << ms
                      << ",\"err\":\"" << json_escape(err) << "\"}";
        }
        if (comma == std::string::npos) break;
        pos = comma + 1;
    }
    std::cout << "]\n";
    return 0;
}
# cpp/Makefile
CXX ?= g++
CXXFLAGS ?= -O2 -std=c++17 -Wall -Wextra

tcp_scan: tcp_scan.cpp
	$(CXX) $(CXXFLAGS) -o tcp_scan tcp_scan.cpp

clean:
	rm -f tcp_scan
