#include "vpn_common.hpp"

using namespace mini_vpn;

static int next_virtual_ip_host = 10;

std::string allocate_virtual_ip() {
    return "10.8.0." + std::to_string(next_virtual_ip_host++);
}

std::string create_session_key(const std::string& username) {
    return "session-key-" + username + "-" + now_epoch_string();
}

void handle_client(
    int client_fd,
    const std::map<std::string, std::string>& users,
    const std::vector<AccessRule>& policy
) {
    std::string username = "unknown";
    Session session;

    try {
        auto first_frame = recv_frame(client_fd);
        if (!first_frame.has_value()) {
            close(client_fd);
            return;
        }

        auto parts = split(first_frame.value(), '|');
        if (parts.size() != 3 || parts[0] != "AUTH") {
            send_frame(client_fd, "AUTH_ERROR|Expected AUTH frame");
            close(client_fd);
            return;
        }

        username = parts[1];
        std::string token = parts[2];

        auto user_it = users.find(username);
        if (user_it == users.end() || user_it->second != token) {
            audit_log(
                "{\"event\":\"AUTH_FAILED\",\"username\":\"" + json_escape(username) +
                "\",\"timestamp\":\"" + now_epoch_string() + "\"}"
            );
            send_frame(client_fd, "AUTH_ERROR|Invalid username or token");
            close(client_fd);
            return;
        }

        session.username = username;
        session.virtual_ip = allocate_virtual_ip();
        session.session_key = create_session_key(username);

        audit_log(
            "{\"event\":\"AUTH_SUCCESS\",\"username\":\"" + json_escape(username) +
            "\",\"virtual_ip\":\"" + session.virtual_ip +
            "\",\"timestamp\":\"" + now_epoch_string() + "\"}"
        );

        std::cout << "[SERVER] AUTH_SUCCESS user=" << username
                  << " vip=" << session.virtual_ip << std::endl;

        send_frame(
            client_fd,
            "AUTH_OK|" + session.virtual_ip + "|" + session.session_key
        );

        while (true) {
            auto frame = recv_frame(client_fd);
            if (!frame.has_value()) {
                break;
            }

            auto frame_parts = split(frame.value(), '|');
            if (frame_parts.empty()) {
                continue;
            }

            if (frame_parts[0] == "HEARTBEAT") {
                std::cout << "[SERVER] HEARTBEAT user=" << username << std::endl;
                send_frame(client_fd, "HEARTBEAT_ACK|OK");
                continue;
            }

            if (frame_parts[0] == "DISCONNECT") {
                std::cout << "[SERVER] DISCONNECT user=" << username << std::endl;
                send_frame(client_fd, "DISCONNECT_ACK|BYE");
                break;
            }

            if (frame_parts[0] != "TUNNEL" || frame_parts.size() != 2) {
                send_frame(client_fd, "ERROR|Unsupported frame");
                continue;
            }

            std::string decrypted = decode_payload(frame_parts[1], session.session_key);
            auto tunnel_parts = split(decrypted, '|');

            if (tunnel_parts.size() < 3) {
                send_frame(client_fd, "ERROR|Invalid tunnel payload");
                continue;
            }

            std::string destination = tunnel_parts[0];
            int destination_port = std::stoi(tunnel_parts[1]);
            std::string message = tunnel_parts[2];

            auto decision = evaluate_policy(policy, destination, destination_port);
            std::string action = decision->action;

            audit_log(
                "{\"event\":\"TUNNEL_DATA\",\"username\":\"" + json_escape(username) +
                "\",\"virtual_ip\":\"" + session.virtual_ip +
                "\",\"destination\":\"" + json_escape(destination) +
                "\",\"destination_port\":" + std::to_string(destination_port) +
                ",\"decision\":\"" + action +
                "\",\"rule\":\"" + json_escape(decision->name) +
                "\",\"timestamp\":\"" + now_epoch_string() + "\"}"
            );

            std::cout << "[SERVER] " << action << " user=" << username
                      << " vip=" << session.virtual_ip
                      << " dst=" << destination << ":" << destination_port << std::endl;

            send_frame(
                client_fd,
                "TUNNEL_RESPONSE|" + action + "|" + decision->name + "|" + decision->reason
            );
        }

    } catch (const std::exception& ex) {
        audit_log(
            "{\"event\":\"CLIENT_ERROR\",\"username\":\"" + json_escape(username) +
            "\",\"error\":\"" + json_escape(ex.what()) +
            "\",\"timestamp\":\"" + now_epoch_string() + "\"}"
        );
    }

    close(client_fd);
}

int main(int argc, char* argv[]) {
    if (argc != 4) {
        std::cerr << "Usage: vpn_server <port> <users_file> <policy_file>" << std::endl;
        return 1;
    }

    int port = std::stoi(argv[1]);
    std::string users_file = argv[2];
    std::string policy_file = argv[3];

    auto users = load_users(users_file);
    auto policy = load_policy(policy_file);

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        std::cerr << "Failed to create server socket" << std::endl;
        return 1;
    }

    int reuse = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(port);

    if (bind(server_fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
        std::cerr << "Failed to bind server socket" << std::endl;
        close(server_fd);
        return 1;
    }

    if (listen(server_fd, 20) < 0) {
        std::cerr << "Failed to listen" << std::endl;
        close(server_fd);
        return 1;
    }

    std::cout << "[SERVER] Listening on port " << port << std::endl;

    while (true) {
        sockaddr_in client_address{};
        socklen_t client_len = sizeof(client_address);

        int client_fd = accept(
            server_fd,
            reinterpret_cast<sockaddr*>(&client_address),
            &client_len
        );

        if (client_fd < 0) {
            std::cerr << "Failed to accept client" << std::endl;
            continue;
        }

        std::thread client_thread(handle_client, client_fd, users, policy);
        client_thread.detach();
    }

    close(server_fd);
    return 0;
}
