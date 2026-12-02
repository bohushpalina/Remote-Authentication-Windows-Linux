#include "sspi_common.h"
#include <iostream>

// Обрабатывается подключение одного клиента и выполняется его SSPI-аутентификация.
static void serve(sock_t client, CredHandle* credentials, ULONG maxToken) {
    CtxtHandle context{};
    bool haveContext = false;
    std::vector<unsigned char> incoming;

    while (true) {
        if (!recv_msg(client, incoming)) {
            std::cout << "[сервер] Клиент отключился\n";
            break;
        }
        if (starts_with(incoming, "FAIL|")) {
            std::string error(incoming.begin(), incoming.end());
            std::cout << "[сервер] " << error << "\n";
            break;
        }

        describe_token("[сервер получил]", incoming);

        SecBuffer inputBuffers[2]{
            { static_cast<ULONG>(incoming.size()), SECBUFFER_TOKEN, incoming.data() },
            { 0, SECBUFFER_EMPTY, nullptr }
        };
        // Создаётся описание входных буферов для SSPI.
        SecBufferDesc inputDesc{ SECBUFFER_VERSION, 2, inputBuffers };

        // Создаётся описание выходных буферов для SSPI
        std::vector<unsigned char> outgoingData(maxToken);
        SecBuffer outputBuffer{ maxToken, SECBUFFER_TOKEN, outgoingData.data() };
        SecBufferDesc outputDesc{ SECBUFFER_VERSION, 1, &outputBuffer };

        ULONG attributes = 0;
        SECURITY_STATUS status = AcceptSecurityContext(
            credentials,                         // CredHandle сервера
            haveContext ? &context : nullptr,    // Текущий CtxtHandle
            &inputDesc,                          // Входные буферы от клиента
            ASC_REQ_CONNECTION,                  // Запрашиваемые флаги контекста
            SECURITY_NATIVE_DREP,                // Нативный порядок байт машины
            &context,                            // Выходной/обновлённый CtxtHandle
            &outputDesc,                         // Выходной буфер для ответа клиенту
            &attributes,                         // Установленные атрибуты контекста (ASC_RET_*)
            nullptr                              // Время истечения контекста (не нужно)
        );

        if (FAILED(status)) {
            std::string error = "FAIL|AcceptSecurityContext: " + status_hex(status);
            std::cout << "[сервер] " << error << "\n";
            send_text_msg(client, error);
            break;
        }
        haveContext = true;

        if (!complete_auth_token_if_needed(status, &context, &outputDesc)) {
            send_text_msg(client, "FAIL|CompleteAuthToken error");
            break;
        }
        if (outputBuffer.cbBuffer > outgoingData.size()) {
            send_text_msg(client, "FAIL|Invalid output token size");
            break;
        }
        // Сформированный токен отправляется клиенту.
        if (outputBuffer.cbBuffer > 0) {
            std::vector<unsigned char> outgoing(outgoingData.begin(), outgoingData.begin() + outputBuffer.cbBuffer);
            describe_token("[сервер отправил]", outgoing);
            if (!send_msg(client, outgoing)) {
                std::cout << "[сервер] Ошибка отправки токена\n";
                break;
            }
        }

        // Проверяется, завершена ли аутентификация.
        if (sspi_is_complete(status)) {
            std::cout << "[сервер] Контекст установлен!\n";
            std::string username = "неизвестен";
            SecPkgContext_NamesA names{};
            if (QueryContextAttributesA(&context, SECPKG_ATTR_NAMES, &names) == SEC_E_OK) {
                if (names.sUserName != nullptr) {
                    username = names.sUserName;
                    FreeContextBuffer(names.sUserName);
                }
            }
            std::string reply = "OK|Аутентифицирован пользователь: " + username + " (пакет " + package_name(&context) + ")";
            std::cout << "[сервер] " << reply << "\n";
            if (!send_text_msg(client, reply)) {
                std::cout << "[сервер] Ошибка отправки результата\n";
            }
            break;
        }
        // При необходимости обмен токенами продолжается.
        if (sspi_needs_continue(status)) {
            continue;
        }

        std::string error = "FAIL|Unexpected SSPI status: " + status_hex(status);
        std::cout << "[сервер] " << error << "\n";
        send_text_msg(client, error);
        break;
    }

    if (haveContext) {
        DeleteSecurityContext(&context);
    }
    std::cout << "[сервер] Соединение обработано\n";
}

int main(int argc, char** argv) {
    std::string package = (argc > 1) ? argv[1] : "NTLM";
    NetInit net;
    if (net.result != 0) {
        std::cout << "WSAStartup error: " << net.result << "\n";
        return 1;
    }

    CredHandle credentials{};
    TimeStamp credentialExpiry{};
    SECURITY_STATUS status = AcquireCredentialsHandleA(
        nullptr, // Учётные данные по умолчанию
        const_cast<char*>(package.c_str()), // Название пакета: NTLM или Negotiate
        SECPKG_CRED_INBOUND, // Использование для входящей аутентификации
        nullptr, // Идентификатор сеанса входа
        nullptr, // Дополнительные данные аутентификации
        nullptr, // Функция получения ключа
        nullptr, // Дополнительный аргумент
        &credentials, // CredHandle
        &credentialExpiry // Срок действия
    );
    if (status != SEC_E_OK) {
        std::cout << "AcquireCredentialsHandle error: " << status_hex(status) << "\n";
        return 1;
    }
    std::cout << "Учётные данные сервера получены\n";

    // Запрашивается у Windows максимальный размер токена выбранного пакета SSPI.
    ULONG maxToken = 0;
    if (!get_max_token(package, maxToken)) {
        std::cout << "Не удалось получить размер токена\n";
        FreeCredentialsHandle(&credentials);
        return 1;
    }

    // Создаётся серверный TCP-сокет для приёма подключений.
    sock_t server = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (server == INVALID_SOCKET) {
        std::cout << "Socket error: " << WSAGetLastError() << "\n";
        FreeCredentialsHandle(&credentials);
        return 1;
    }
    BOOL reuseAddress = TRUE;
    setsockopt(server, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuseAddress), sizeof(reuseAddress));

    // Настраивается IPv4-адрес сервера и порт для прослушивания.
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY); //в сетевой порядок байт
    address.sin_port = htons(SSPI_PORT);
    if (bind(server, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == SOCKET_ERROR) {
        std::cout << "Bind error: " << WSAGetLastError() << "\n";
        close_socket(server);
        FreeCredentialsHandle(&credentials);
        return 1;
    }
    if (listen(server, 5) == SOCKET_ERROR) {
        std::cout << "Listen error: " << WSAGetLastError() << "\n";
        close_socket(server);
        FreeCredentialsHandle(&credentials);
        return 1;
    } 
    std::cout << "\nSSPI-сервер запущен\n";
    std::cout << "Пакет: " << package << "\n";
    std::cout << "Порт: " << SSPI_PORT << "\n\n";

    while (true) {
        std::cout << "Ожидание клиента...\n";
        sock_t client = accept(server, nullptr, nullptr);
        if (client == INVALID_SOCKET) {
            std::cout << "Accept error: " << WSAGetLastError() << "\n";
            break;
        }
        serve(client, &credentials, maxToken);
        close_socket(client);
        std::cout << "- - - - - - - - -\n";
    }

    close_socket(server);
    FreeCredentialsHandle(&credentials);
    return 0;
}