// Викликає зібраний модуль зі справжнім контекстом OpenPAM. Root не потрібен.
// macOS не приймає політику з довільного файлу, тому модуль береться через dlopen,
// а не через /etc/pam.d: порядок модулів у стеку sudo цей тест не перевіряє.
#include <dlfcn.h>
#include <pwd.h>
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int lines, longest;

static int talk(int n, const struct pam_message **msg, struct pam_response **resp, void *data) {
    (void)data;
    *resp = calloc((size_t)n, sizeof **resp);
    for (int i = 0; i < n; i++, lines++) {
        int size = (int)strlen(msg[i]->msg);
        if (size > longest) longest = size;
        if (msg[i]->msg_style != PAM_TEXT_INFO || strpbrk(msg[i]->msg, "\n\033")) exit(3);
        puts(msg[i]->msg);
    }
    return PAM_SUCCESS;
}

static int refuse(int n, const struct pam_message **msg, struct pam_response **resp, void *data) {
    (void)n; (void)msg; (void)resp; (void)data;
    return PAM_CONV_ERR;
}

typedef int (*auth_fn)(pam_handle_t *, int, int, const char **);

static int call(auth_fn auth, int (*fn)(int, const struct pam_message **, struct pam_response **, void *),
                int flags) {
    struct pam_conv conv = {fn, NULL};
    pam_handle_t *pamh = NULL;
    int r = pam_start("other", getpwuid(getuid())->pw_name, &conv, &pamh);
    if (r != PAM_SUCCESS) { fprintf(stderr, "pam_start: %d\n", r); exit(4); }
    r = auth(pamh, flags, 0, NULL);
    pam_end(pamh, PAM_SUCCESS);
    return r;
}

int main(int argc, char **argv) {
    void *module = argc > 1 ? dlopen(argv[1], RTLD_NOW) : NULL;
    auth_fn auth = module ? (auth_fn)dlsym(module, "pam_sm_authenticate") : NULL;
    if (!auth) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    if (call(auth, talk, 0) != PAM_IGNORE || lines < 3 || longest >= 500) return 1;
    int before = lines;
    // sudo завжди передає PAM_SILENT, контекст має з'явитися й тоді
    if (call(auth, talk, PAM_SILENT) != PAM_IGNORE || lines != 2 * before) return 1;
    if (call(auth, refuse, 0) != PAM_IGNORE) return 1;   // відмова діалогу не впливає на sudo
    puts("pam: OK");
    return 0;
}
