#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#define SECURITY_WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sspi.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#ifdef _MSC_VER
#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "Secur32.lib")
#endif
using sock_t = SOCKET;
constexpr unsigned short SSPI_PORT = 5556;
constexpr std::uint32_t MAX_MESSAGE_SIZE = 1024u * 1024u;

struct NetInit {
    WSADATA data{};
    int result;
    NetInit() { result = WSAStartup(MAKEWORD(2, 2), &data); }
    ~NetInit() { if (result == 0) { WSACleanup(); } }
};

inline void close_socket(sock_t s) {
    if (s != INVALID_SOCKET) { closesocket(s); }
}


inline bool send_all(sock_t s, const void* data, size_t length) {
    const char* ptr = static_cast<const char*>(data);
    while (length > 0) {
        int chunk = (length > 65536) ? 65536 : static_cast<int>(length);
        int sent = send(s, ptr, chunk, 0);
        if (sent == SOCKET_ERROR || sent == 0) { return false; }
        ptr += sent;
        length -= static_cast<size_t>(sent);
    }
    return true;
}

inline bool recv_all(sock_t s, void* data, size_t length) {
    char* ptr = static_cast<char*>(data);
    while (length > 0) {
        int chunk = (length > 65536) ? 65536 : static_cast<int>(length);
        int received = recv(s, ptr, chunk, 0);
        if (received == SOCKET_ERROR || received == 0) { return false; }
        ptr += received;
        length -= static_cast<size_t>(received);
    }
    return true;
}

// Отправляется сообщение: сначала его длина, затем содержимое.
inline bool send_msg(sock_t s, const std::vector<unsigned char>& data) {
    if (data.size() > MAX_MESSAGE_SIZE) { return false; }
    std::uint32_t length = htonl(static_cast<std::uint32_t>(data.size()));
    if (!send_all(s, &length, sizeof(length))) { return false; }
    if (data.empty()) { return true; }
    return send_all(s, data.data(), data.size());
}

inline bool recv_msg(sock_t s, std::vector<unsigned char>& data) {
    std::uint32_t length = 0;
    if (!recv_all(s, &length, sizeof(length))) { return false; }
    length = ntohl(length);
    if (length > MAX_MESSAGE_SIZE) { return false; }
    data.resize(length);
    if (length == 0) { return true; }
    return recv_all(s, data.data(), length);
}

// Текст преобразуется в массив байтов и отправляется через send_msg().
inline bool send_text_msg(sock_t s, const std::string& text) {
    std::vector<unsigned char> data(text.begin(), text.end());
    return send_msg(s, data);
}

inline bool starts_with(const std::vector<unsigned char>& data, const char* prefix) {
    size_t length = std::strlen(prefix);
    return data.size() >= length && std::memcmp(data.data(), prefix, length) == 0;
}

inline void describe_token(const char* who, const std::vector<unsigned char>& token) {
    // Стандартная сигнатура NTLM.
    static const unsigned char signature[8] = { 'N', 'T', 'L', 'M', 'S', 'S', 'P', 0 };
    if (token.size() >= 12 && std::memcmp(token.data(), signature, 8) == 0) {
        unsigned type = token[8];
        const char* name = type == 1 ? "NEGOTIATE" : type == 2 ? "CHALLENGE" : type == 3 ? "AUTHENTICATE" : "UNKNOWN";
        std::printf("%s NTLM: %s, %u bytes\n", who, name, static_cast<unsigned>(token.size()));
    }
    else {
        std::printf("%s SPNEGO/other token, %u bytes\n", who, static_cast<unsigned>(token.size()));
    }
}

// Код состояния SSPI преобразуется в шестнадцатеричную строку.
inline std::string status_hex(SECURITY_STATUS status) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%08lX", static_cast<unsigned long>(status));
    return buffer;
}

inline bool sspi_is_complete(SECURITY_STATUS status) {
    return status == SEC_E_OK || status == SEC_I_COMPLETE_NEEDED;
}

inline bool sspi_needs_continue(SECURITY_STATUS status) {
    return status == SEC_I_CONTINUE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE;
}


inline bool complete_auth_token_if_needed(SECURITY_STATUS status, CtxtHandle* context, SecBufferDesc* output) {
    if (status == SEC_I_COMPLETE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE) {
        // Выполняется дополнительное завершение токена средствами SSPI.
        SECURITY_STATUS result = CompleteAuthToken(context, output);
        if (result != SEC_E_OK) {
            std::printf("CompleteAuthToken error: %s\n", status_hex(result).c_str());
            return false;
        }
    }
    return true;
}

inline bool get_max_token(const std::string& package, ULONG& maxToken) {
    PSecPkgInfoA info = nullptr;

    SECURITY_STATUS status = QuerySecurityPackageInfoA(const_cast<char*>(package.c_str()), &info);
    if (status != SEC_E_OK || info == nullptr) { return false; }
    maxToken = info->cbMaxToken;
    FreeContextBuffer(info);
    return maxToken > 0;
}


inline std::string package_name(CtxtHandle* context) {
    SecPkgContext_NegotiationInfoA negotiation{};
    if (QueryContextAttributesA(context, SECPKG_ATTR_NEGOTIATION_INFO, &negotiation) == SEC_E_OK && negotiation.PackageInfo != nullptr) {
        std::string name = negotiation.PackageInfo->Name;
        FreeContextBuffer(negotiation.PackageInfo);
        return name;
    }
    SecPkgContext_PackageInfoA packageInfo{};
    if (QueryContextAttributesA(context, SECPKG_ATTR_PACKAGE_INFO, &packageInfo) != SEC_E_OK || packageInfo.PackageInfo == nullptr) {
        return "?";
    }
    std::string name = packageInfo.PackageInfo->Name;
    FreeContextBuffer(packageInfo.PackageInfo);
    return name;
}