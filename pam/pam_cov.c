// pam_cov: перед запитом PIN або пароля показує, хто й звідки запускає sudo.
//
// Модуль лише інформує: завжди повертає PAM_IGNORE і не впливає на рішення PAM.
// Працює з правами root і читає чужі argv, тому: жодних дочірніх процесів,
// усі буфери обмежені, назовні йде тільки дозволений набір символів.
#include <crt_externs.h>
#include <libproc.h>
#include <pwd.h>
#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

enum {
    LINE_MAX_BYTES = 480,   // OpenPAM обрізає повідомлення до 512 байтів
    LABEL_MAX = 59,
    DETAIL_MAX = 18,
    WRAP = 440,             // довші ланцюжок і команда переносяться на новий рядок
    COMMAND_LINES = 8,
    MAX_DEPTH = 25,
};

typedef struct { char text[LINE_MAX_BYTES + 1]; size_t len; } line_t;
typedef void (*emit_t)(void *context, const char *text);
typedef struct { char *data; size_t size; const char *arg, *end; int argc; } args_t;

// Декодує один символ UTF-8; повертає довжину або 0 для хибної послідовності.
static size_t decode(const unsigned char *s, size_t n, uint32_t *out) {
    size_t need = s[0] < 0x80 ? 1 : (s[0] & 0xE0) == 0xC0 ? 2
                : (s[0] & 0xF0) == 0xE0 ? 3 : (s[0] & 0xF8) == 0xF0 ? 4 : 0;
    if (!need || need > n) return 0;
    uint32_t c = need == 1 ? s[0] : s[0] & (0x7F >> need);
    for (size_t i = 1; i < need; i++) {
        if ((s[i] & 0xC0) != 0x80) return 0;
        c = c << 6 | (s[i] & 0x3F);
    }
    static const uint32_t least[] = {0, 0, 0x80, 0x800, 0x10000};
    if (c < least[need]) return 0;
    *out = c;
    return need;
}

// Дозволено ASCII, латиницю, грецьку й кирилицю. Керівні послідовності термінала,
// bidi, невидимі й комбіновані символи та лапки-ялинки стають "?".
static bool allowed(uint32_t c) {
    return (c >= 0x20 && c < 0x7F) ||
           (c >= 0xA1 && c <= 0x52F && c != 0xAB && c != 0xAD && c != 0xBB &&
            !(c >= 0x300 && c <= 0x36F) && !(c >= 0x483 && c <= 0x489));
}

static void put(line_t *line, const char *text) {
    size_t n = strlen(text);
    if (n > LINE_MAX_BYTES - line->len) return;
    memcpy(line->text + line->len, text, n + 1);
    line->len += n;
}

// Дописує чужий текст, не більше max байтів; обрізання завжди позначене "…".
static void put_untrusted(line_t *line, const char *s, size_t n, size_t max) {
    size_t room = LINE_MAX_BYTES - line->len;
    if (max > room) max = room;
    size_t start = line->len, mark = start;   // mark: де ще вміщується "…"
    for (size_t i = 0; i < n;) {
        uint32_t c;
        size_t used = decode((const unsigned char *)s + i, n - i, &c);
        bool ok = used && allowed(c);
        size_t width = ok ? used : 1;
        if (line->len - start + width > max) {
            line->len = mark;
            line->text[mark] = 0;
            if (max >= 3) put(line, "…");
            return;
        }
        memcpy(line->text + line->len, ok ? s + i : "?", width);
        line->len += width;
        line->text[line->len] = 0;
        if (line->len - start + 3 <= max) mark = line->len;
        i += used ? used : 1;
    }
}

// Аргументи предка. Межа між шляхом і порожнім argv[0] тут неоднозначна, тому це
// годиться лише для уточнення в дужках, а не для команди, яку підтверджує людина.
static bool args_open(args_t *a, pid_t pid) {
    memset(a, 0, sizeof *a);
    int mib[] = {CTL_KERN, KERN_PROCARGS2, pid}, limit_mib[] = {CTL_KERN, KERN_ARGMAX}, limit = 0;
    size_t n = sizeof limit;
    if (sysctl(limit_mib, 2, &limit, &n, NULL, 0) || limit <= 0) return false;
    a->size = (size_t)limit;
    if (!(a->data = malloc(a->size))) return false;
    if (sysctl(mib, 3, a->data, &a->size, NULL, 0) || a->size <= sizeof(int)) return false;
    memcpy(&a->argc, a->data, sizeof(int));
    a->end = a->data + a->size;
    a->arg = a->data + sizeof(int);
    while (a->arg < a->end && *a->arg) a->arg++;    // шлях до програми
    while (a->arg < a->end && !*a->arg) a->arg++;   // вирівнювання
    return true;
}

// Наступний аргумент; довжина в *n. NULL, коли аргументи скінчилися.
static const char *args_next(args_t *a, size_t *n) {
    if (a->argc <= 0 || !a->arg || a->arg >= a->end) return NULL;
    const char *s = a->arg;
    *n = strnlen(s, (size_t)(a->end - s));
    a->arg = s + *n < a->end ? s + *n + 1 : a->end;
    a->argc--;
    return s;
}

static bool starts(const char *s, const char *prefix) {
    return !strncmp(s, prefix, strlen(prefix));
}

static const char *base(const char *s, size_t *n) {
    for (size_t i = *n; i > 0; i--)
        if (s[i - 1] == '/' && i < *n) { *n -= i; return s + i; }
    return s;
}

static bool is_shell(const char *name) {
    static const char *const shells[] = {"sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh"};
    for (size_t i = 0; i < sizeof shells / sizeof *shells; i++)
        if (!strcmp(name, shells[i])) return true;
    return false;
}

// Назва за шляхом із ядра, у дужках уточнення з argv. Нікого не приховуємо.
static void label(line_t *out, const char *path, args_t *args, const char *home) {
    static const char *const system_dirs[] = {
        "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/",
        "/Library/Developer/CommandLineTools/usr/bin/"};
    size_t home_len = home ? strlen(home) : 0;
    bool in_home = home_len > 1 && !strncmp(path, home, home_len) && path[home_len] == '/';
    if (!*path) { put(out, "?"); return; }
    if (starts(path, "/Applications/") || starts(path, "/System/Applications/")) {
        const char *dot = strstr(path, ".app/");
        if (dot) {
            size_t n = (size_t)(dot - path);
            const char *name = base(path, &n);
            put_untrusted(out, name, n, LABEL_MAX);
            return;
        }
    }
    if (in_home && starts(path + home_len, "/.local/share/claude/versions/")) {
        put(out, "claude");
        return;
    }
    size_t name_len = strlen(path), n = 0;
    const char *name = base(path, &name_len), *detail = NULL;
    if (is_shell(name)) {
        if (args_next(args, &n) && (detail = args_next(args, &n)) && *detail != '-')
            detail = base(detail, &n);
    } else if (!strcmp(name, "git") && args_next(args, &n)) {
        while ((detail = args_next(args, &n)) && *detail == '-')
            if (!strcmp(detail, "-c") || !strcmp(detail, "-C")) args_next(args, &n);
    }
    if (detail && !n) detail = NULL;
    size_t max = detail ? LABEL_MAX - DETAIL_MAX - 3 : LABEL_MAX;
    bool is_system = false;
    for (size_t i = 0; i < sizeof system_dirs / sizeof *system_dirs; i++)
        is_system |= starts(path, system_dirs[i]);
    if (is_system) {
        put_untrusted(out, name, name_len, max);
    } else if (starts(path, "/opt/homebrew/Cellar/")) {
        put(out, "brew:");
        put_untrusted(out, name, name_len, max - 5);
    } else if (in_home) {
        put(out, "~");
        put_untrusted(out, path + home_len, strlen(path + home_len), max - 1);
    } else {
        put_untrusted(out, path, strlen(path), max);
    }
    if (detail) {
        put(out, " (");
        put_untrusted(out, detail, n, DETAIL_MAX);
        put(out, ")");
    }
}

static pid_t parent_of(pid_t pid) {
    struct proc_bsdshortinfo info;
    int n = proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, sizeof info);
    return n == (int)sizeof info ? (pid_t)info.pbsi_ppid : 0;
}

static void flush(line_t *line, emit_t emit, void *context) {
    emit(context, line->text);
    *line = (line_t){.len = 0};
    put(line, "  ");
}

// Нікого не пропускає: інакше довгим ланцюжком можна сховати проміжний процес.
static void chain(pid_t pid, const char *home, emit_t emit, void *context) {
    line_t out = {.len = 0}, previous = {.len = 0};
    pid_t p = parent_of(pid);
    int depth = 0;
    put(&out, "Запустив: ");
    if (p < 1) put(&out, "невідомо");
    for (; p > 1 && depth < MAX_DEPTH; p = parent_of(p), depth++) {
        char path[PROC_PIDPATHINFO_MAXSIZE] = "";
        if (proc_pidpath(p, path, sizeof path) <= 0) path[0] = 0;
        args_t args;
        if (!args_open(&args, p)) args.argc = 0;
        line_t item = {.len = 0};
        label(&item, path, &args, home);
        free(args.data);
        if (depth && !strcmp(item.text, previous.text)) continue;
        if (out.len + item.len > WRAP) flush(&out, emit, context);
        if (depth) put(&out, "← ");
        put(&out, item.text);
        put(&out, " ");
        previous = item;
    }
    emit(context, out.text);
    if (p > 1) emit(context, "УВАГА: ланцюжок запуску показано не повністю");
}

// argv[0] процес обирає сам, тому програму беремо з ядра. Пробіли стискаються, а
// довга команда переноситься: заповнювач не виштовхне справжню команду непомітно.
static void command(char *const *argv, int argc, const char *path, emit_t emit, void *context) {
    line_t out = {.len = 0};
    int lines = 1;
    bool space = false;
    put(&out, "Команда: «");
    put_untrusted(&out, *path ? path : "?", *path ? strlen(path) : 1, 200);
    for (int a = 1; a < argc && argv[a]; a++) {
        const char *s = argv[a];
        size_t n = strlen(s);
        space = true;
        for (size_t i = 0; i < n;) {
            uint32_t c;
            size_t used = decode((const unsigned char *)s + i, n - i, &c);
            bool ok = used && allowed(c);
            const char *at = s + i;
            i += used ? used : 1;
            if (ok && c == ' ') { space = true; continue; }
            if (out.len > WRAP) {
                if (lines++ == COMMAND_LINES) {
                    put(&out, "…»");
                    emit(context, out.text);
                    emit(context, "УВАГА: команда надто довга, показано не повністю");
                    return;
                }
                flush(&out, emit, context);
            }
            if (space) put(&out, " ");
            space = false;
            char one[5] = "?";
            if (ok) { memcpy(one, at, used); one[used] = 0; }
            put(&out, one);
        }
    }
    put(&out, "»");
    emit(context, out.text);
}

static void directory(line_t *out, const char *home) {
    char cwd[PATH_MAX];
    put(out, "Тека: ");
    if (!getcwd(cwd, sizeof cwd)) { put(out, "невідома"); return; }
    size_t n = home ? strlen(home) : 0;
    bool in_home = n > 1 && !strncmp(cwd, home, n) && (cwd[n] == '/' || !cwd[n]);
    if (in_home) put(out, "~");
    const char *rest = in_home ? cwd + n : cwd;
    put_untrusted(out, rest, strlen(rest), 200);
}

static void show(void *pamh, const char *text) {
    pam_info(pamh, "%s", text);
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    // PAM_SILENT ігноруємо свідомо: sudo передає його завжди (pam_silent увімкнено
    // за замовчуванням), а показати контекст - єдине призначення модуля.
    (void)flags; (void)argc; (void)argv;
    const char *user = NULL, *home = NULL;
    struct passwd entry, *found = NULL;
    char storage[4096];
    if (pam_get_item(pamh, PAM_USER, (const void **)&user) == PAM_SUCCESS && user &&
        !getpwnam_r(user, &entry, storage, sizeof storage, &found) && found)
        home = found->pw_dir;

    chain(getpid(), home, show, pamh);
    line_t line = {.len = 0};
    directory(&line, home);
    show(pamh, line.text);
    char path[PROC_PIDPATHINFO_MAXSIZE] = "";
    if (proc_pidpath(getpid(), path, sizeof path) <= 0) path[0] = 0;
    command(*_NSGetArgv(), *_NSGetArgc(), path, show, pamh);
    return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_IGNORE;
}
