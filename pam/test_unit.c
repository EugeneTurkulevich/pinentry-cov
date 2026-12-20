// Модульні тести й фазинг обробки чужого тексту; збирається з ASan і UBSan.
#include "pam_cov.c"
#include <assert.h>

static const char *cleaned(const char *s, size_t n, size_t max) {
    static line_t line;
    line = (line_t){.len = 0};
    put_untrusted(&line, s, n, max);
    return line.text;
}
#define CLEAN(s, max) cleaned(s, strlen(s), max)

static const char *labeled(const char *path, const char *packed, size_t size, int argc) {
    static line_t line;
    line = (line_t){.len = 0};
    args_t args = {.arg = packed, .end = packed + size, .argc = argc};
    label(&line, path, &args, "/Users/me");
    return line.text;
}
static char shown[8192];
static int shown_lines;
static void collect(void *context, const char *text) {
    (void)context;
    assert(strlen(text) < 500 && strlen(shown) + 500 < sizeof shown);
    strcat(strcat(shown, text), "\n");
    shown_lines++;
}
static const char *commanded(int argc, char *const *argv) {
    shown[0] = 0;
    shown_lines = 0;
    command(argv, argc, "/usr/bin/sudo", collect, NULL);
    return shown;
}

#define COMMAND(...) commanded((int)(sizeof((char *[]){__VA_ARGS__}) / sizeof(char *)), (char *[]){__VA_ARGS__})
#define LABEL(path, packed, argc) labeled(path, packed, sizeof(packed), argc)
#define SAME(a, b) do { const char *x = (a); if (strcmp(x, b)) { \
    fprintf(stderr, "%d: '%s' != '%s'\n", __LINE__, x, b); return 1; } } while (0)

int main(void) {
    SAME(CLEAN("тест ok", 50), "тест ok");
    SAME(CLEAN("a\033[2Jb\nc\r", 50), "a?[2Jb?c?");
    SAME(CLEAN("\xC2\x9B" "x\xE2\x80\xAEy\xE2\x86\x90»", 50), "?x?y??");
    SAME(CLEAN("\xC0\xAF\xFF\xE2\x82", 50), "?????");
    SAME(CLEAN("abcdef", 6), "abcdef");
    SAME(CLEAN("abcdefg", 6), "abc…");
    SAME(CLEAN("їїїї", 7), "її…");

    SAME(LABEL("/Applications/Warp.app/Contents/MacOS/stable", "x", 1), "Warp");
    SAME(LABEL("/tmp/Warp.app/x", "x", 1), "/tmp/Warp.app/x");
    SAME(LABEL("/Users/me/Warp.app/x", "x", 1), "~/Warp.app/x");
    SAME(LABEL("/Users/me/.local/share/claude/versions/2/claude", "x", 1), "claude");
    SAME(LABEL("/bin/zsh", "-zsh", 1), "zsh");
    SAME(LABEL("/bin/zsh", "zsh\0-c\0ls", 3), "zsh (-c)");
    SAME(LABEL("/bin/sh", "sh\0./a/deploy.sh", 2), "sh (deploy.sh)");
    SAME(LABEL("/tmp/zsh", "-zsh", 1), "/tmp/zsh");
    SAME(LABEL("/opt/homebrew/Cellar/bash/5/bin/bash", "bash\0b.sh", 2), "brew:bash (b.sh)");
    SAME(LABEL("/usr/bin/git", "git\0-c\0a=b\0push\0x", 5), "git (push)");
    SAME(LABEL("/usr/bin/git", "git\0-c", 900), "git");
    SAME(LABEL("", "", 0), "?");

    SAME(COMMAND("fake", "-k", "true"), "Команда: «/usr/bin/sudo -k true»\n");
    SAME(COMMAND("sudo", "a    ", "", "   ", "b"), "Команда: «/usr/bin/sudo a b»\n");
    SAME(COMMAND("", "evil", "x"), "Команда: «/usr/bin/sudo evil x»\n");
    SAME(commanded(0, (char *[]){NULL}), "Команда: «/usr/bin/sudo»\n");
    char padded[6000] = "";
    memset(padded, ' ', 2000);
    SAME(COMMAND("sudo", padded, "evil"), "Команда: «/usr/bin/sudo evil»\n");
    memset(padded, 'x', 2000);
    assert(strstr(COMMAND("sudo", padded, "evil"), " evil»") && !strstr(shown, "УВАГА"));
    memset(padded, 'x', sizeof padded - 1);
    assert(strstr(COMMAND("sudo", padded), "УВАГА") && shown_lines == COMMAND_LINES + 1);

    srandom(1);
    for (int round = 0; round < 300000; round++) {
        size_t n = (size_t)random() % 120, max = (size_t)random() % 70;
        char *raw = malloc(n ? n : 1);          // точний розмір: ASan ловить вихід за межі
        for (size_t i = 0; i < n; i++) raw[i] = (char)random();
        const char *out = cleaned(raw, n, max);
        assert(strlen(out) <= max);
        for (const unsigned char *p = (const unsigned char *)out; *p;) {
            uint32_t c;
            size_t used = decode(p, strlen((const char *)p), &c);
            assert(used && (allowed(c) || c == 0x2026));
            p += used;
        }
        if (n) assert(strlen(labeled("/bin/sh", raw, n, (int)random())) <= LABEL_MAX);
        if (n) {
            raw[n - 1] = 0;
            commanded(2, (char *[]){"sudo", raw});
        }
        free(raw);
    }
    puts("unit: OK");
    return 0;
}
