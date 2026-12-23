#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <io.h>
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif
#define SYSTEM_PREFERRED_RNG 0x00000002UL
#else
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <termios.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#endif

#include <inttypes.h>
#include <math.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define TOOL_NAME "Entropy Password Generator"
#define TOOL_VERSION "2.0.1"

#define DEFAULT_LENGTH 20
#define MIN_LENGTH 12
#define MAX_LENGTH 128
#define MAX_BATCH 10
#define MAX_GENERATION_ATTEMPTS 128
#define MAX_PRIME_ATTEMPTS 10000

#define MIN_PRIME UINT32_C(10000000)
#define MAX_PRIME UINT32_C(100000000)

#define CLASS_COUNT 4
#define ALL_CLASSES ((1U << CLASS_COUNT) - 1U)

#define INPUT_POLL_MS 250
#define FALLBACK_COLUMNS 80
#define MIN_COLUMNS 20
#define MAX_COLUMNS 200
#define FRAME_CAPACITY 4096
#define KEY_CAPACITY 32

#define EXIT_USAGE 2
#define EXIT_INTERRUPTED 130

#ifndef EPG_RANDOM_BYTES
#define EPG_RANDOM_BYTES os_random_bytes
#endif

typedef struct {
    const char *symbols;
    uint32_t count;
} CharacterClass;

typedef struct {
    char text[MAX_LENGTH + 1];
    size_t length;
} Password;

typedef struct {
    size_t length;
    unsigned int batch;
    bool batch_mode;
    bool length_given;
    bool primes;
    bool help;
    bool version;
} Options;

typedef struct {
    Password password;
    char frame[FRAME_CAPACITY];
    size_t frame_length;
    char output[FRAME_CAPACITY];
} SensitiveMemory;

typedef enum {
    KEY_NONE,
    KEY_NEW,
    KEY_LONGER,
    KEY_SHORTER,
    KEY_VISIBILITY,
    KEY_QUIT
} KeyAction;

#define CHARACTER_CLASS(literal) { literal, (uint32_t)(sizeof(literal) - 1) }

static const CharacterClass CLASSES[CLASS_COUNT] = {
    CHARACTER_CLASS("ABCDEFGHJKLMNPQRSTUVWXYZ"),
    CHARACTER_CLASS("abcdefghijkmnopqrstuvwxyz"),
    CHARACTER_CLASS("23456789"),
    CHARACTER_CLASS("!@#$%^&*-+_=?")
};

static SensitiveMemory sensitive;
static volatile sig_atomic_t exit_requested = 0;
static bool log_enabled = false;
static bool terminal_active = false;

bool os_random_bytes(void *buffer, size_t size);

static void secure_wipe(void *buffer, size_t size) {
    volatile unsigned char *bytes = buffer;

    while (size > 0) {
        *bytes++ = 0;
        size--;
    }
}

#ifdef _WIN32
typedef LONG (WINAPI *GenerateRandom)(void *algorithm, unsigned char *buffer, ULONG size, ULONG flags);

static GenerateRandom load_system_random(void) {
    HMODULE library = LoadLibraryExW(L"bcrypt.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    GenerateRandom function = NULL;
    FARPROC address;

    if (library == NULL) {
        return NULL;
    }
    address = GetProcAddress(library, "BCryptGenRandom");
    if (address != NULL) {
        memcpy(&function, &address, sizeof(function));
    }
    return function;
}
#endif

bool os_random_bytes(void *buffer, size_t size) {
#ifdef _WIN32
    static GenerateRandom generate = NULL;

    if (generate == NULL) {
        generate = load_system_random();
    }
    return generate != NULL && size <= UINT32_MAX &&
           generate(NULL, buffer, (ULONG)size, SYSTEM_PREFERRED_RNG) == 0;
#elif defined(__linux__)
    unsigned char *cursor = buffer;

    while (size > 0) {
        ssize_t received = getrandom(cursor, size, 0);
        if (received < 0) {
            if (errno == EINTR && !exit_requested) {
                continue;
            }
            return false;
        }
        if (received == 0) {
            return false;
        }
        cursor += received;
        size -= (size_t)received;
    }
    return true;
#else
    return size <= 256 && getentropy(buffer, size) == 0;
#endif
}

static bool random_below(uint32_t bound, uint32_t *result) {
    uint32_t value = 0;
    uint32_t threshold;
    int attempts = 0;

    if (bound == 0) {
        return false;
    }

    threshold = (UINT32_MAX - bound + 1U) % bound;
    do {
        if (attempts++ >= MAX_GENERATION_ATTEMPTS || !EPG_RANDOM_BYTES(&value, sizeof(value))) {
            secure_wipe(&value, sizeof(value));
            return false;
        }
    } while (value < threshold);

    *result = value % bound;
    secure_wipe(&value, sizeof(value));
    return true;
}

static uint32_t alphabet_size(void) {
    uint32_t total = 0;

    for (size_t i = 0; i < CLASS_COUNT; i++) {
        total += CLASSES[i].count;
    }
    return total;
}

static bool pick_character(char *character, unsigned int *classes_seen) {
    uint32_t index;

    if (!random_below(alphabet_size(), &index)) {
        return false;
    }

    for (size_t i = 0; i < CLASS_COUNT; i++) {
        if (index < CLASSES[i].count) {
            *character = CLASSES[i].symbols[index];
            *classes_seen |= 1U << i;
            secure_wipe(&index, sizeof(index));
            return true;
        }
        index -= CLASSES[i].count;
    }
    return false;
}

static bool generate_password(Password *password, size_t length) {
    secure_wipe(password, sizeof(*password));

    if (length < MIN_LENGTH || length > MAX_LENGTH) {
        return false;
    }

    for (int attempt = 0; attempt < MAX_GENERATION_ATTEMPTS; attempt++) {
        unsigned int classes_seen = 0;

        for (size_t i = 0; i < length; i++) {
            if (!pick_character(&password->text[i], &classes_seen)) {
                secure_wipe(password, sizeof(*password));
                return false;
            }
        }

        if (classes_seen == ALL_CLASSES) {
            password->text[length] = '\0';
            password->length = length;
            return true;
        }
    }

    secure_wipe(password, sizeof(*password));
    return false;
}

static double password_bits(size_t length) {
    double total = (double)alphabet_size();
    double accepted = 0.0;

    for (unsigned int excluded = 0; excluded <= ALL_CLASSES; excluded++) {
        double remaining = total;
        double sign = 1.0;

        for (size_t i = 0; i < CLASS_COUNT; i++) {
            if (excluded & (1U << i)) {
                remaining -= (double)CLASSES[i].count;
                sign = -sign;
            }
        }
        accepted += sign * pow(remaining / total, (double)length);
    }

    return (double)length * log2(total) + log2(accepted);
}

static uint64_t modular_power(uint64_t base, uint64_t exponent, uint64_t modulus) {
    uint64_t result = 1;

    base %= modulus;
    while (exponent > 0) {
        if (exponent & 1U) {
            result = result * base % modulus;
        }
        base = base * base % modulus;
        exponent >>= 1;
    }
    return result;
}

static bool is_prime(uint32_t candidate) {
    static const uint32_t WITNESSES[] = { 2, 3, 5, 7 };
    uint32_t odd_part;
    unsigned int shifts = 0;

    if (candidate < 2 || candidate > MAX_PRIME) {
        return false;
    }

    for (size_t i = 0; i < sizeof(WITNESSES) / sizeof(WITNESSES[0]); i++) {
        if (candidate % WITNESSES[i] == 0) {
            return candidate == WITNESSES[i];
        }
    }

    odd_part = candidate - 1;
    while (odd_part % 2 == 0) {
        odd_part /= 2;
        shifts++;
    }

    for (size_t i = 0; i < sizeof(WITNESSES) / sizeof(WITNESSES[0]); i++) {
        uint64_t value = modular_power(WITNESSES[i], odd_part, candidate);
        bool passed = value == 1 || value == candidate - 1;

        for (unsigned int round = 1; round < shifts && !passed; round++) {
            value = value * value % candidate;
            passed = value == candidate - 1;
        }
        if (!passed) {
            return false;
        }
    }
    return true;
}

static bool generate_prime(uint32_t *prime) {
    const uint32_t first_odd = MIN_PRIME + 1;
    const uint32_t odd_count = (MAX_PRIME - MIN_PRIME) / 2;

    for (int attempt = 0; attempt < MAX_PRIME_ATTEMPTS && !exit_requested; attempt++) {
        uint32_t offset;

        if (!random_below(odd_count, &offset)) {
            return false;
        }
        if (is_prime(first_odd + 2 * offset)) {
            *prime = first_odd + 2 * offset;
            return true;
        }
    }
    return false;
}

static bool utc_timestamp(char *buffer, size_t size) {
#ifdef _WIN32
    SYSTEMTIME utc;
    int written;

    GetSystemTime(&utc);
    written = snprintf(buffer, size, "%04u-%02u-%02uT%02u:%02u:%02uZ",
                       (unsigned int)utc.wYear, (unsigned int)utc.wMonth, (unsigned int)utc.wDay,
                       (unsigned int)utc.wHour, (unsigned int)utc.wMinute, (unsigned int)utc.wSecond);
    return written > 0 && (size_t)written < size;
#else
    time_t now = time(NULL);
    struct tm utc;

    return gmtime_r(&now, &utc) != NULL && strftime(buffer, size, "%Y-%m-%dT%H:%M:%SZ", &utc) > 0;
#endif
}

static bool stderr_is_terminal(void) {
#ifdef _WIN32
    return _isatty(_fileno(stderr)) != 0;
#else
    return isatty(STDERR_FILENO) == 1;
#endif
}

static void write_event(const char *event) {
    char timestamp[32];

    if (!log_enabled || (terminal_active && stderr_is_terminal())) {
        return;
    }
    fprintf(stderr, "time=%s event=%s\n",
            utc_timestamp(timestamp, sizeof(timestamp)) ? timestamp : "unavailable", event);
}

static bool parse_number(const char *text, unsigned int minimum, unsigned int maximum,
                         unsigned int *result) {
    unsigned int value = 0;
    size_t digits = 0;

    while (text[digits] != '\0') {
        if (digits == 3 || text[digits] < '0' || text[digits] > '9') {
            return false;
        }
        value = value * 10U + (unsigned int)(text[digits] - '0');
        digits++;
    }

    if (digits == 0 || value < minimum || value > maximum) {
        return false;
    }
    *result = value;
    return true;
}

static const char *parse_options(int argc, char *const argv[], Options *options) {
    *options = (Options){ .length = DEFAULT_LENGTH, .batch = 1 };

    for (int i = 1; i < argc; i++) {
        unsigned int number;

        if (strcmp(argv[i], "--batch") == 0) {
            options->batch_mode = true;
            if (i + 1 < argc && strncmp(argv[i + 1], "--", 2) != 0) {
                if (!parse_number(argv[++i], 1, MAX_BATCH, &number)) {
                    return "--batch must be a whole number from 1 to 10.";
                }
                options->batch = number;
            }
        } else if (strcmp(argv[i], "--length") == 0) {
            if (i + 1 >= argc || !parse_number(argv[++i], MIN_LENGTH, MAX_LENGTH, &number)) {
                return "--length must be a whole number from 12 to 128.";
            }
            options->length = number;
            options->length_given = true;
        } else if (strcmp(argv[i], "--primes") == 0) {
            options->primes = true;
        } else if (strcmp(argv[i], "--log") == 0) {
            continue;
        } else if (strcmp(argv[i], "--help") == 0) {
            options->help = true;
        } else if (strcmp(argv[i], "--version") == 0) {
            options->version = true;
        } else {
            return "Unknown option. Run with --help to see what is available.";
        }
    }

    if (options->primes && (options->batch_mode || options->length_given)) {
        return "--primes cannot be combined with --batch or --length.";
    }
    return NULL;
}

static bool flush_output(void) {
    if (fflush(stdout) != 0 || ferror(stdout)) {
        write_event("output_failure");
        fputs("The output could not be written.\n", stderr);
        return false;
    }
    return true;
}

static int report_generation_failure(void) {
    if (exit_requested) {
        write_event("interrupted");
        return EXIT_INTERRUPTED;
    }
    write_event("random_source_failure");
    fputs("The operating system could not supply secure random data. Nothing was generated.\n", stderr);
    return EXIT_FAILURE;
}

static int show_help(void) {
    fputs(TOOL_NAME " " TOOL_VERSION "\n\n"
          "Run without options in a terminal to open the interactive screen.\n\n"
          "  --batch [N]    print N passwords, one per line (1 to 10, default 1)\n"
          "  --length N     password length (12 to 128, default 20)\n"
          "  --primes       print two random primes and their product\n"
          "  --log          write security events to standard error\n"
          "  --version      print the version\n"
          "  --help         print this help\n", stdout);
    return flush_output() ? EXIT_SUCCESS : EXIT_FAILURE;
}

static int show_primes(void) {
    uint32_t first;
    uint32_t second;
    uint64_t product;

    if (!generate_prime(&first)) {
        return report_generation_failure();
    }
    do {
        if (!generate_prime(&second)) {
            return report_generation_failure();
        }
    } while (second == first);

    product = (uint64_t)first * second;
    printf("First prime   %" PRIu32 "\n", first);
    printf("Second prime  %" PRIu32 "\n", second);
    printf("Product       %" PRIu64 "\n", product);
    printf("Hexadecimal   %016" PRIx64 "\n", product);
    fputs("Binary        ", stdout);
    for (int bit = 63; bit >= 0; bit--) {
        putchar((product >> bit) & 1U ? '1' : '0');
    }
    putchar('\n');
    return flush_output() ? EXIT_SUCCESS : EXIT_FAILURE;
}

static int print_passwords(const Options *options, bool with_heading) {
    if (with_heading) {
        printf(TOOL_NAME "\n%u characters, %.1f bits\n\n",
               (unsigned int)options->length, password_bits(options->length));
    }

    for (unsigned int i = 0; i < options->batch; i++) {
        if (exit_requested || !generate_password(&sensitive.password, options->length)) {
            fflush(stdout);
            return report_generation_failure();
        }
        fputs(sensitive.password.text, stdout);
        putchar('\n');
        secure_wipe(&sensitive.password, sizeof(sensitive.password));
        if (!flush_output()) {
            return EXIT_FAILURE;
        }
    }

    write_event("passwords_generated");
    return EXIT_SUCCESS;
}

static void frame_add(const char *text) {
    size_t length = strlen(text);
    size_t available = sizeof(sensitive.frame) - sensitive.frame_length;

    if (length > available) {
        length = available;
    }
    memcpy(sensitive.frame + sensitive.frame_length, text, length);
    sensitive.frame_length += length;
}

static void frame_pad(size_t count) {
    while (count-- > 0) {
        frame_add(" ");
    }
}

static void frame_banner(size_t columns, size_t length) {
    char details[64];
    int written = snprintf(details, sizeof(details), "%u characters, %.1f bits",
                           (unsigned int)length, password_bits(length));
    size_t name_width = sizeof(TOOL_NAME) - 1;
    size_t details_width = written > 0 ? (size_t)written : 0;

    if (columns >= name_width + details_width + 4) {
        frame_add("\x1b[7m ");
        frame_add(TOOL_NAME);
        frame_pad(columns - name_width - details_width - 2);
        frame_add(details);
        frame_add(" \x1b[0m\r\n");
    } else {
        frame_add("\x1b[7m");
        frame_add(TOOL_NAME);
        frame_add("\x1b[0m\x1b[K\r\n");
        frame_add(details);
        frame_add("\x1b[K\r\n");
    }
}

static void frame_keys(size_t columns, bool visible) {
    static const size_t SEPARATOR_WIDTH = 4;
    const char *labels[] = { "n new", "+ longer", "- shorter", visible ? "h hide" : "h show", "q quit" };
    size_t used = 0;

    for (size_t i = 0; i < sizeof(labels) / sizeof(labels[0]); i++) {
        size_t width = strlen(labels[i]);
        char key[] = { labels[i][0], '\0' };

        if (used > 0 && used + SEPARATOR_WIDTH + width > columns) {
            frame_add("\x1b[K\r\n");
            used = 0;
        }
        if (used > 0) {
            frame_pad(SEPARATOR_WIDTH);
            used += SEPARATOR_WIDTH;
        }
        frame_add("\x1b[1m");
        frame_add(key);
        frame_add("\x1b[0m");
        frame_add(labels[i] + 1);
        used += width;
    }
}

static void build_frame(size_t columns, const Password *password, bool visible) {
    sensitive.frame_length = 0;
    frame_add("\x1b[H");
    frame_banner(columns, password->length);
    frame_add("\x1b[K\r\n");
    if (visible) {
        frame_add(password->text);
    } else {
        for (size_t i = 0; i < password->length; i++) {
            frame_add("*");
        }
    }
    frame_add("\x1b[K\r\n\x1b[K\r\n");
    frame_keys(columns, visible);
    frame_add("\x1b[K\x1b[J");
}

static KeyAction key_action(unsigned char key) {
    switch (key) {
        case 'n':
        case ' ':
            return KEY_NEW;
        case '+':
        case '=':
            return KEY_LONGER;
        case '-':
            return KEY_SHORTER;
        case 'h':
            return KEY_VISIBILITY;
        case 'q':
        case '\r':
        case '\n':
            return KEY_QUIT;
        default:
            return KEY_NONE;
    }
}

#ifdef _WIN32
static DWORD saved_input_mode;
static DWORD saved_output_mode;

static BOOL WINAPI handle_console_event(DWORD event) {
    if (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT) {
        exit_requested = 1;
        return TRUE;
    }
    return FALSE;
}

static bool install_signal_handlers(void) {
    return SetConsoleCtrlHandler(handle_console_event, TRUE) != 0;
}

static bool protect_process(void) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    return VirtualLock(&sensitive, sizeof(sensitive)) != 0;
}

static bool stdin_is_terminal(void) {
    return _isatty(_fileno(stdin)) != 0;
}

static bool stdout_is_terminal(void) {
    return _isatty(_fileno(stdout)) != 0;
}

static bool terminal_write(const char *data, size_t length) {
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);

    while (length > 0) {
        DWORD written = 0;
        if (!WriteFile(output, data, (DWORD)length, &written, NULL) || written == 0) {
            return false;
        }
        data += written;
        length -= written;
    }
    return true;
}

static size_t terminal_columns(void) {
    CONSOLE_SCREEN_BUFFER_INFO info;

    if (!GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &info)) {
        return FALLBACK_COLUMNS;
    }
    return (size_t)(info.srWindow.Right - info.srWindow.Left + 1);
}

static bool terminal_configure(void) {
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);

    if (!GetConsoleMode(input, &saved_input_mode) || !GetConsoleMode(output, &saved_output_mode)) {
        return false;
    }
    if (!SetConsoleMode(output, saved_output_mode | ENABLE_PROCESSED_OUTPUT |
                                    ENABLE_WRAP_AT_EOL_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) {
        return false;
    }
    if (!SetConsoleMode(input, ENABLE_PROCESSED_INPUT | ENABLE_WINDOW_INPUT)) {
        SetConsoleMode(output, saved_output_mode);
        return false;
    }
    return true;
}

static void terminal_unconfigure(void) {
    SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), saved_input_mode);
    SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), saved_output_mode);
}

static int terminal_read(unsigned char *keys, size_t capacity) {
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    INPUT_RECORD record;
    DWORD count = 0;
    DWORD state = WaitForSingleObject(input, INPUT_POLL_MS);

    if (state == WAIT_TIMEOUT) {
        return 0;
    }
    if (state != WAIT_OBJECT_0 || capacity == 0 ||
        !ReadConsoleInputW(input, &record, 1, &count) || count == 0) {
        return -1;
    }
    if (record.EventType == KEY_EVENT && record.Event.KeyEvent.bKeyDown &&
        record.Event.KeyEvent.uChar.UnicodeChar > 0 &&
        record.Event.KeyEvent.uChar.UnicodeChar < 128) {
        keys[0] = (unsigned char)record.Event.KeyEvent.uChar.UnicodeChar;
        return 1;
    }
    return 0;
}
#else
static struct termios saved_terminal;

static void handle_signal(int number) {
    (void)number;
    exit_requested = 1;
}

static bool install_signal_handlers(void) {
    struct sigaction action;

    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_signal;
    sigemptyset(&action.sa_mask);
    return sigaction(SIGINT, &action, NULL) == 0 &&
           sigaction(SIGTERM, &action, NULL) == 0 &&
           sigaction(SIGHUP, &action, NULL) == 0;
}

static bool protect_process(void) {
    const struct rlimit no_core = { 0, 0 };
    bool core_disabled = setrlimit(RLIMIT_CORE, &no_core) == 0;
    bool locked = mlock(&sensitive, sizeof(sensitive)) == 0;
#ifdef __linux__
    core_disabled = prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 && core_disabled;
#endif
    return core_disabled && locked;
}

static bool stdin_is_terminal(void) {
    return isatty(STDIN_FILENO) == 1;
}

static bool stdout_is_terminal(void) {
    return isatty(STDOUT_FILENO) == 1;
}

static bool terminal_write(const char *data, size_t length) {
    while (length > 0) {
        ssize_t written = write(STDOUT_FILENO, data, length);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        data += written;
        length -= (size_t)written;
    }
    return true;
}

static size_t terminal_columns(void) {
    struct winsize size;

    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) != 0 || size.ws_col == 0) {
        return FALLBACK_COLUMNS;
    }
    return size.ws_col;
}

static bool terminal_configure(void) {
    const char *name = getenv("TERM");
    struct termios settings;

    if (name == NULL || name[0] == '\0' || strcmp(name, "dumb") == 0) {
        return false;
    }
    if (tcgetattr(STDIN_FILENO, &saved_terminal) != 0) {
        return false;
    }
    settings = saved_terminal;
    settings.c_lflag &= ~(tcflag_t)(ECHO | ICANON);
    settings.c_cc[VMIN] = 1;
    settings.c_cc[VTIME] = 0;
    settings.c_cc[VSUSP] = _POSIX_VDISABLE;
    return tcsetattr(STDIN_FILENO, TCSAFLUSH, &settings) == 0;
}

static void terminal_unconfigure(void) {
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved_terminal);
}

static int terminal_read(unsigned char *keys, size_t capacity) {
    struct pollfd input = { .fd = STDIN_FILENO, .events = POLLIN };
    int ready = poll(&input, 1, INPUT_POLL_MS);
    ssize_t received;

    if (ready == 0 || (ready < 0 && errno == EINTR)) {
        return 0;
    }
    if (ready < 0) {
        return -1;
    }
    received = read(STDIN_FILENO, keys, capacity);
    if (received < 0 && errno == EINTR) {
        return 0;
    }
    return received > 0 ? (int)received : -1;
}
#endif

static bool terminal_open(void) {
    static const char ENTER[] = "\x1b[?1049h\x1b[?25l\x1b[2J";

    if (!terminal_configure()) {
        return false;
    }
    terminal_active = true;
    if (!terminal_write(ENTER, sizeof(ENTER) - 1)) {
        terminal_unconfigure();
        terminal_active = false;
        return false;
    }
    return true;
}

static void terminal_close(void) {
    static const char LEAVE[] = "\x1b[H\x1b[2J\x1b[0m\x1b[?25h\x1b[?1049l";

    terminal_write(LEAVE, sizeof(LEAVE) - 1);
    terminal_unconfigure();
    terminal_active = false;
}

static size_t usable_columns(void) {
    size_t columns = terminal_columns();

    if (columns < MIN_COLUMNS) {
        return MIN_COLUMNS;
    }
    return columns > MAX_COLUMNS ? MAX_COLUMNS : columns;
}

static int run_interactive(size_t length) {
    size_t drawn_columns = 0;
    bool visible = true;
    bool regenerate = true;
    bool redraw = true;
    bool running = true;
    int status = EXIT_SUCCESS;

    while (running && !exit_requested) {
        unsigned char keys[KEY_CAPACITY] = { 0 };
        size_t columns = usable_columns();
        int count;

        if (regenerate) {
            if (!generate_password(&sensitive.password, length)) {
                status = EXIT_FAILURE;
                break;
            }
            write_event("passwords_generated");
            regenerate = false;
            redraw = true;
        }

        if (redraw || columns != drawn_columns) {
            bool drawn;

            build_frame(columns, &sensitive.password, visible);
            drawn = terminal_write(sensitive.frame, sensitive.frame_length);
            secure_wipe(sensitive.frame, sizeof(sensitive.frame));
            if (!drawn) {
                break;
            }
            drawn_columns = columns;
            redraw = false;
        }

        count = terminal_read(keys, sizeof(keys));
        if (count < 0) {
            break;
        }

        for (int i = 0; i < count && keys[i] != 0x1b && running; i++) {
            switch (key_action(keys[i])) {
                case KEY_NEW:
                    regenerate = true;
                    break;
                case KEY_LONGER:
                    if (length < MAX_LENGTH) {
                        length++;
                        regenerate = true;
                    }
                    break;
                case KEY_SHORTER:
                    if (length > MIN_LENGTH) {
                        length--;
                        regenerate = true;
                    }
                    break;
                case KEY_VISIBILITY:
                    visible = !visible;
                    redraw = true;
                    break;
                case KEY_QUIT:
                    running = false;
                    break;
                case KEY_NONE:
                    break;
            }
        }
    }

    secure_wipe(&sensitive.password, sizeof(sensitive.password));
    terminal_close();
    if (exit_requested) {
        write_event("interrupted");
        return EXIT_INTERRUPTED;
    }
    return status == EXIT_SUCCESS ? EXIT_SUCCESS : report_generation_failure();
}

static int run_plain_terminal(const Options *options) {
    int status = print_passwords(options, true);

    if (status == EXIT_SUCCESS) {
        int character;

        fputs("\nPress Enter to exit...", stdout);
        fflush(stdout);
        do {
            character = getchar();
        } while (character != '\n' && character != EOF);
    }
    return status;
}

static int run(int argc, char *argv[]) {
    Options options;
    const char *problem = parse_options(argc, argv, &options);

    for (int i = 1; i < argc; i++) {
        log_enabled = log_enabled || strcmp(argv[i], "--log") == 0;
    }
    if (problem != NULL) {
        write_event("arguments_rejected");
        fprintf(stderr, "%s\n", problem);
        return EXIT_USAGE;
    }
    if (options.help) {
        return show_help();
    }
    if (options.version) {
        puts(TOOL_NAME " " TOOL_VERSION);
        return flush_output() ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (!install_signal_handlers()) {
        write_event("signal_setup_failure");
        fputs("The program could not start safely.\n", stderr);
        return EXIT_FAILURE;
    }
    if (!protect_process()) {
        write_event("memory_protection_unavailable");
    }
    if (options.primes) {
        return show_primes();
    }
    if (options.batch_mode || !stdin_is_terminal() || !stdout_is_terminal()) {
        return print_passwords(&options, stdout_is_terminal());
    }
    if (terminal_open()) {
        return run_interactive(options.length);
    }
    return run_plain_terminal(&options);
}

int main(int argc, char *argv[]) {
    int status;

    if (setvbuf(stdout, sensitive.output, _IOFBF, sizeof(sensitive.output)) != 0) {
        return EXIT_FAILURE;
    }
    status = run(argc, argv);
    fflush(stdout);
    secure_wipe(&sensitive, sizeof(sensitive));
    return status;
}
