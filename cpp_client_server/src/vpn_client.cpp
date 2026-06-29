#include "vpn_common.hpp"

using namespace mini_vpn;

int main(int argc, char* argv[]) {
    if (argc != 8) {
        std::cerr
            << "Usage: vpn_client <server_ip> <server_port> <username> <token> "
            << "<destination> <destination_port> <message>"
            << std::endl;
        return 1;
    }

    std::string server_ip = argv[1];
    int server_port = std::stoi(argv[2]);
    std::string username = argv[3];
    std::string token = argv[4];
    std::string destination = argv[5];
    int destination_port = std::stoi(argv[6]);
    std::string message = argv[7];

    int client_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (client_fd < 0) {
        std::cerr << "Failed to create client socket" << std::endl;
        return 1;
    }

    sockaddr_in server_address{};
    server_address.sin_family = AF_INET;
    server_address.sin_port = htons(server_port);

    if (inet_pton(AF_INET, server_ip.c_str(), &server_address.sin_addr) <= 0) {
        std::cerr << "Invalid server IP" << std::endl;
        close(client_fd);
        return 1;
    }

    if (connect(client_fd, reinterpret_cast<sockaddr*>(&server_address), sizeof(server_address)) < 0) {
        std::cerr << "Failed to connect to VPN server" << std::endl;
        close(client_fd);
        return 1;
    }

    send_frame(client_fd, "AUTH|" + username + "|" + token);

    auto auth_response = recv_frame(client_fd);
    if (!auth_response.has_value()) {
        std::cerr << "No authentication response from server" << std::endl;
        close(client_fd);
        return 1;
    }

    auto auth_parts = split(auth_response.value(), '|');
    if (auth_parts.size() < 3 || auth_parts[0] != "AUTH_OK") {
        std::cerr << "[CLIENT] Authentication failed: " << auth_response.value() << std::endl;
        close(client_fd);
        return 1;
    }

    std::string virtual_ip = auth_parts[1];
    std::string session_key = auth_parts[2];

    std::cout << "[CLIENT] Authenticated. Virtual IP: " << virtual_ip << std::endl;
    std::cout << "[CLIENT] Session key received" << std::endl;

    std::string tunnel_plaintext =
        destination + "|" + std::to_string(destination_port) + "|" + message;

    std::string encrypted_payload = encode_payload(tunnel_plaintext, session_key);

    send_frame(client_fd, "TUNNEL|" + encrypted_payload);

    std::cout << "[CLIENT] Sent tunnel payload to "
              << destination << ":" << destination_port << std::endl;

    auto tunnel_response = recv_frame(client_fd);
    if (tunnel_response.has_value()) {
        auto response_parts = split(tunnel_response.value(), '|');
        if (response_parts.size() >= 4) {
            std::cout << "[CLIENT] Server response: "
                      << response_parts[1] << " | "
                      << response_parts[2] << " | "
                      << response_parts[3] << std::endl;
        } else {
            std::cout << "[CLIENT] Server response: " << tunnel_response.value() << std::endl;
        }
    }

    send_frame(client_fd, "HEARTBEAT|" + virtual_ip);
    auto heartbeat_response = recv_frame(client_fd);
    if (heartbeat_response.has_value()) {
        std::cout << "[CLIENT] Heartbeat acknowledged" << std::endl;
    }

    send_frame(client_fd, "DISCONNECT|" + virtual_ip);
    recv_frame(client_fd);

    std::cout << "[CLIENT] Disconnected" << std::endl;

    close(client_fd);
    return 0;
}
