#pragma once

#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <netinet/in.h>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace mini_vpn {

struct AccessRule {
    std::string name;
    std::string action;
    std::string destination;
    int port;
    std::string reason;
};

struct Session {
    std::string username;
    std::string virtual_ip;
    std::string session_key;
};

inline std::vector<std::string> split(const std::string& input, char delimiter) {
    std::vector<std::string> parts;
    std::stringstream ss(input);
    std::string item;

    while (std::getline(ss, item, delimiter)) {
        parts.push_back(item);
    }

    return parts;
}

inline std::string now_epoch_string() {
    auto now = std::chrono::system_clock::now();
    auto epoch = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    return std::to_string(epoch);
}

inline std::map<std::string, std::string> load_users(const std::string& path) {
    std::map<std::string, std::string> users;
    std::ifstream file(path);

    if (!file) {
        throw std::runtime_error("Unable to open users file: " + path);
    }

    std::string line;
    while (std::getline(file, line)) {
        if (line.empty() || line[0] == '#') {
            continue;
        }

        auto parts = split(line, ':');
        if (parts.size() == 2) {
            users[parts[0]] = parts[1];
        }
    }

    return users;
}

inline std::vector<AccessRule> load_policy(const std::string& path) {
    std::vector<AccessRule> rules;
    std::ifstream file(path);

    if (!file) {
        throw std::runtime_error("Unable to open policy file: " + path);
    }

    std::string line;
    while (std::getline(file, line)) {
        if (line.empty() || line[0] == '#') {
            continue;
        }

        auto parts = split(line, '|');
        if (parts.size() >= 5) {
            AccessRule rule;
            rule.name = parts[0];
            rule.action = parts[1];
            rule.destination = parts[2];
            rule.port = std::stoi(parts[3]);
            rule.reason = parts[4];
            rules.push_back(rule);
        }
    }

    return rules;
}

inline std::optional<AccessRule> evaluate_policy(
    const std::vector<AccessRule>& rules,
    const std::string& destination,
    int port
) {
    for (const auto& rule : rules) {
        bool destination_match = rule.destination == "ANY" || rule.destination == destination;
        bool port_match = rule.port == 0 || rule.port == port;

        if (destination_match && port_match) {
            return rule;
        }
    }

    AccessRule default_rule{
        "DEFAULT_DENY",
        "DENY",
        "ANY",
        0,
        "No allow rule matched"
    };

    return default_rule;
}

inline bool send_all(int socket_fd, const std::string& data) {
    const char* buffer = data.c_str();
    size_t total_sent = 0;
    size_t total_size = data.size();

    while (total_sent < total_size) {
        ssize_t sent = send(socket_fd, buffer + total_sent, total_size - total_sent, 0);
        if (sent <= 0) {
            return false;
        }
        total_sent += static_cast<size_t>(sent);
    }

    return true;
}

inline bool recv_exact(int socket_fd, char* buffer, size_t size) {
    size_t total_received = 0;

    while (total_received < size) {
        ssize_t received = recv(socket_fd, buffer + total_received, size - total_received, 0);
        if (received <= 0) {
            return false;
        }
        total_received += static_cast<size_t>(received);
    }

    return true;
}

inline bool send_frame(int socket_fd, const std::string& payload) {
    if (payload.size() > 99999999) {
        return false;
    }

    std::ostringstream header;
    header << std::setw(8) << std::setfill('0') << payload.size();

    return send_all(socket_fd, header.str() + payload);
}

inline std::optional<std::string> recv_frame(int socket_fd) {
    char header[9] = {0};
    if (!recv_exact(socket_fd, header, 8)) {
        return std::nullopt;
    }

    int size = std::stoi(std::string(header, 8));
    if (size <= 0 || size > 1024 * 1024) {
        return std::nullopt;
    }

    std::string payload(size, '\0');
    if (!recv_exact(socket_fd, payload.data(), static_cast<size_t>(size))) {
        return std::nullopt;
    }

    return payload;
}

inline std::string xor_transform(const std::string& input, const std::string& key) {
    if (key.empty()) {
        return input;
    }

    std::string output = input;
    for (size_t i = 0; i < input.size(); ++i) {
        output[i] = static_cast<char>(input[i] ^ key[i % key.size()]);
    }
    return output;
}

inline std::string to_hex(const std::string& input) {
    std::ostringstream oss;
    for (unsigned char c : input) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(c);
    }
    return oss.str();
}

inline std::string from_hex(const std::string& hex) {
    std::string output;

    for (size_t i = 0; i + 1 < hex.length(); i += 2) {
        std::string byte = hex.substr(i, 2);
        char chr = static_cast<char>(std::stoi(byte, nullptr, 16));
        output.push_back(chr);
    }

    return output;
}

inline std::string encode_payload(const std::string& plaintext, const std::string& key) {
    return to_hex(xor_transform(plaintext, key));
}

inline std::string decode_payload(const std::string& encoded, const std::string& key) {
    return xor_transform(from_hex(encoded), key);
}

inline void audit_log(const std::string& event_json) {
    std::ofstream file("vpn_audit.log", std::ios::app);
    file << event_json << std::endl;
}

inline std::string json_escape(const std::string& input) {
    std::string escaped;
    for (char c : input) {
        if (c == '"') {
            escaped += "\\\"";
        } else if (c == '\\') {
            escaped += "\\\\";
        } else {
            escaped += c;
        }
    }
    return escaped;
}

}  // namespace mini_vpn
