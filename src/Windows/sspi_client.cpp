#include "sspi_common.h"
#include <iostream>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cout << "Использование: sspi_client <ip> [NTLM|Negotiate]\n";
        return 2;
    }
    std::string ip = argv[1];
    std::string package = (argc > 2) ? argv[2] : "NTLM";

    NetInit net;
    if (net.result != 0) {
        std::cout << "WSAStartup error: " << net.result << "\n";
        return 1;
    }

    sock_t socketClient = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (socketClient == INVALID_SOCKET) {
        std::cout << "Socket error: " << WSAGetLastError() << "\n";
        return 1;
    }

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(SSPI_PORT);
    if (inet_pton(AF_INET, ip.c_str(), &address.sin_addr) != 1) {
        std::cout << "Неверный IP-адрес\n";
        close_socket(socketClient);
        return 1;
    }

\    if (connect(socketClient, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == SOCKET_ERROR) {
        std::cout << "Ошибка подключения: " << WSAGetLastError() << "\n";
        close_socket(socketClient);
        return 1;
    }
    std::cout << "Подключение к серверу установлено\n";

    CredHandle credentials{};
    TimeStamp credentialExpiry{};
    SECURITY_STATUS status = AcquireCredentialsHandleA(
        nullptr, // Используются учётные данные по умолчанию
        const_cast<char*>(package.c_str()), // Название пакета: NTLM или Negotiate
        SECPKG_CRED_OUTBOUND, // Использование для исходящей аутентификации
        nullptr, // Идентификатор сеанса входа
        nullptr, // Дополнительные данные аутентификации
        nullptr, // Функция получения ключа
        nullptr, // Дополнительный аргумент
        &credentials, // CredHandle
        &credentialExpiry // Срок действия
    );
    if (status != SEC_E_OK) {
        std::cout << "AcquireCredentialsHandle error: " << status_hex(status) << "\n";
        close_socket(socketClient);
        return 1;
    }
    std::cout << "Учётные данные клиента получены\n";

    ULONG maxToken = 0;
    if (!get_max_token(package, maxToken)) {
        std::cout << "Не удалось получить размер токена\n";
        FreeCredenti
            lsHandle(&credentials);
        close_socket(socketClient);
        return 1;
    }

    CtxtHandle context{};
    bool haveContext = false, first = true, contextComplete = false, authenticationOK = false;
    std::vector<unsigned char> incoming, outgoingData(maxToken);
    std::string actualPackage = "?";

    while (true) {
        SecBuffer inputBuffer{};
        SecBufferDesc inputDesc{};
        SecBufferDesc* inputPointer = nullptr;

        // При повторных вызовах получается токен, отправленный сервером.
        if (!first) {
            if (!recv_msg(socketClient, incoming)) {
                std::cout << "Сервер закрыл соединение\n";
                break;
            }
            if (starts_with(incoming, "FAIL|")) {
                std::string error(incoming.begin(), incoming.end());
                std::cout << "Ошибка сервера: " << error << "\n";
                break;
            }
            describe_token("[клиент получил]", incoming);
            inputBuffer = { static_cast<ULONG>(incoming.size()), SECBUFFER_TOKEN, incoming.data() };
            inputDesc = { SECBUFFER_VERSION, 1, &inputBuffer };
            inputPointer = &inputDesc;
        }

        SecBuffer outputBuffer{ maxToken, SECBUFFER_TOKEN, outgoingData.data() };
        SecBufferDesc outputDesc{ SECBUFFER_VERSION, 1, &outputBuffer };
        ULONG attributes = 0;

        // Создаётся или продолжается клиентский контекст.
        status = InitializeSecurityContextA(
            &credentials, // Учётные данные клиента
            first ? nullptr : &context, // Первый вызов — NULL, последующие — существующий контекст
            nullptr, // Имя целевого сервера
            ISC_REQ_CONNECTION, // Запрашивается контекст для соединения
            0, // Зарезервированный параметр
            SECURITY_NATIVE_DREP, // Представление данных
            inputPointer, // Входной токен сервера или NULL при первом вызове
            0, // Зарезервированный параметр
            &context, // Сюда записывается или обновляется контекст
            &outputDesc, // Буфер для сформированного токена
            &attributes, // Сюда записываются атрибуты контекста
            nullptr // Время действия контекста не запрашивается
        );
        first = false;

        if (FAILED(status)) {
            std::cout << "InitializeSecurityContext error: " << status_hex(status) << "\n";
            break;
        }
        haveContext = true;

        // Завершается сформированный токен, если SSPI вернула соответствующий статус.
        if (!complete_auth_token_if_needed(status, &context, &outputDesc)) {
            break;
        }
        if (outputBuffer.cbBuffer > outgoingData.size()) {
            std::cout << "Неверный размер выходного токена\n";
            break;
        }
        // Если SSPI сформировала токен, он отправляется серверу через TCP.
        if (outputBuffer.cbBuffer > 0) {
            std::vector<unsigned char> outgoing(outgoingData.begin(), outgoingData.begin() + outputBuffer.cbBuffer);
            describe_token("[клиент отправил]", outgoing);
            if (!send_msg(socketClient, outgoing)) {
                std::cout << "Ошибка отправки токена\n";
                break;
            }
        }

        if (sspi_is_complete(status)) {
            contextComplete = true;
            std::cout << "Клиентский контекст установлен\n";
            break;
        }

        if (sspi_needs_continue(status)) {
            continue;
        }

        std::cout << "Неожиданный статус SSPI: " << status_hex(status) << "\n";
        break;
    }

    // После завершения клиентской части ожидается подтверждение от сервера.
    if (contextComplete) {
        std::vector<unsigned char> reply;
        while (recv_msg(socketClient, reply)) {
            if (starts_with(reply, "OK|")) {
                std::string text(reply.begin(), reply.end());
                std::cout << "\nОтвет сервера: " << text.substr(3) << "\n";
                actualPackage = package_name(&context);
                authenticationOK = true;
                break;
            }
            if (starts_with(reply, "FAIL|")) {
                std::string error(reply.begin(), reply.end());
                std::cout << "Сервер отклонил аутентификацию: " << error << "\n";
                break;
            }
            describe_token("[клиент получил дополнительный токен]", reply);
        }
        if (!authenticationOK) {
            std::cout << "Сервер не подтвердил аутентификацию\n";
        }
    }

    if (haveContext) {
        DeleteSecurityContext(&context);
    }
    FreeCredentialsHandle(&credentials);
    close_socket(socketClient);

    if (authenticationOK) {
        std::cout << "\nАУТЕНТИФИКАЦИЯ УСПЕШНА!\n";
        std::cout << "Использованный пакет: " << actualPackage << "\n";
    }
    return authenticationOK ? 0 : 1;
}