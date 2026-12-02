#include <cstdio>
#include <security/pam_appl.h>
#include <cstdlib>
#include <cstring>
#include <termios.h>
#include <unistd.h>

static int conversation(int n, const struct pam_message** msg, struct pam_response** resp, void*) {
    struct pam_response* r = (struct pam_response*)calloc(n, sizeof(struct pam_response));

    if (r == nullptr)
        return PAM_BUF_ERR;

    for (int i = 0; i < n; i++) {
        switch (msg[i]->msg_style) {

        case PAM_ERROR_MSG:
        case PAM_TEXT_INFO:
            puts(msg[i]->msg);
            break;

        case PAM_PROMPT_ECHO_OFF:
        case PAM_PROMPT_ECHO_ON: {
            fputs(msg[i]->msg, stdout);
            fflush(stdout);

            bool hide = (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF) && isatty(0);

            struct termios old, t;

            if (hide && tcgetattr(0, &old) == 0) {
                t = old;
                t.c_lflag &= ~ECHO;

                if (tcsetattr(0, TCSANOW, &t) != 0)
                    hide = false;
            }
            else {
                hide = false;
            }

            char buf[256];

            if (!fgets(buf, sizeof buf, stdin)) {
                buf[0] = '\0';
            }

            if (hide) {
                tcsetattr(0, TCSANOW, &old);
                putchar('\n');
            }

            buf[strcspn(buf, "\n")] = '\0';

            r[i].resp = strdup(buf);

            if (r[i].resp == nullptr) {
                for (int j = 0; j < i; j++)
                    free(r[j].resp);

                free(r);
                return PAM_BUF_ERR;
            }

            break;
        }

        default:
            for (int j = 0; j < i; j++)
                free(r[j].resp);

            free(r);
            return PAM_CONV_ERR;
        }
    }

    *resp = r;
    return PAM_SUCCESS;
}


int main(int argc, char** argv) {
    if (argc < 2 || argv[1] == nullptr) {
        fprintf(stderr, "Использование: %s <имя_пользователя> [служба]\n", argv[0]);
        return 2;
    }

    const char* user = argv[1];
    const char* service = (argc > 2) ? argv[2] : "myauth";

    printf("Пользователь %s\n", user);
    printf("Служба %s\n", service);

    struct pam_conv conv = {conversation, NULL};
    pam_handle_t* pamh = NULL;

    int rc = pam_start(service, user, &conv, &pamh);

    if (rc != PAM_SUCCESS) {
        fprintf(stderr, "pam_start: ошибка\n");
        return 2;
    }

    printf("PAM-сессия успешно создана\n");

    rc = pam_authenticate(pamh, 0);
    printf("pam_authenticate: %s\n", pam_strerror(pamh, rc));

    if (rc == PAM_SUCCESS) {
        rc = pam_acct_mgmt(pamh, 0);
        printf("pam_acct_mgmt: %s\n", pam_strerror(pamh, rc));
    }

    printf(rc == PAM_SUCCESS
        ? "РЕЗУЛЬТАТ: доступ разрешён\n"
        : "РЕЗУЛЬТАТ: доступ запрещён\n");

    pam_end(pamh, rc);

    return rc == PAM_SUCCESS ? 0 : 1;
}