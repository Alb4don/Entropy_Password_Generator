#define main program_main
#include "../entropy_password_generator.c"
#undef main

static const char *const TOKENS[] = {
    "--batch", "--length", "--primes", "--log", "--help", "--version",
    "1", "10", "12", "128", "0", "4294967308", "-1", "+5", " 7", "%n%s", "--", ""
};

static uint64_t state;
static unsigned long accepted = 0;

static uint32_t next_value(void) {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return (uint32_t)(state >> 32);
}

static void run_case(void) {
    char storage[8][24];
    char *arguments[9] = { storage[0] };
    int count = 1 + (int)(next_value() % 8);
    Options options;

    memset(storage, 0, sizeof(storage));
    for (int i = 1; i < count; i++) {
        const char *token = TOKENS[next_value() % (sizeof(TOKENS) / sizeof(TOKENS[0]))];
        memcpy(storage[i], token, strlen(token));
        if (next_value() % 4 == 0) {
            storage[i][next_value() % (sizeof(storage[i]) - 1)] = (char)next_value();
        }
        arguments[i] = malloc(strlen(storage[i]) + 1);
        if (arguments[i] == NULL) {
            abort();
        }
        memcpy(arguments[i], storage[i], strlen(storage[i]) + 1);
    }

    if (parse_options(count, arguments, &options) == NULL) {
        accepted++;
        if (options.length < MIN_LENGTH || options.length > MAX_LENGTH ||
            options.batch < 1 || options.batch > MAX_BATCH ||
            (options.primes && options.batch_mode)) {
            abort();
        }
    }
    for (int i = 1; i < count; i++) {
        free(arguments[i]);
    }
}

int main(void) {
    const unsigned long cases = 3000000;

    if (!os_random_bytes(&state, sizeof(state)) || state == 0) {
        return EXIT_FAILURE;
    }
    printf("seed %016" PRIx64 "\n", state);
    fflush(stdout);
    for (unsigned long i = 0; i < cases; i++) {
        run_case();
    }
    printf("%lu cases, %lu accepted, no violation\n", cases, accepted);
    return EXIT_SUCCESS;
}
