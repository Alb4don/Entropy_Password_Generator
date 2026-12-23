#include <stddef.h>

int program_main(int argc, char *argv[]);
_Bool test_random(void *buffer, size_t size);

#define EPG_RANDOM_BYTES test_random
#define main program_main
#include "../entropy_password_generator.c"
#undef main

static int failures = 0;
static int random_mode = 0;
static int random_calls_left = 0;

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "FAILED %s:%d %s\n", __FILE__, __LINE__, #condition); \
            failures++; \
        } \
    } while (0)

bool test_random(void *buffer, size_t size) {
    if (random_mode == 1) {
        memset(buffer, 0xff, size);
        return true;
    }
    if (random_mode == 2 && random_calls_left-- <= 0) {
        return false;
    }
    return os_random_bytes(buffer, size);
}

static bool all_zero(const void *data, size_t size) {
    const unsigned char *bytes = data;

    for (size_t i = 0; i < size; i++) {
        if (bytes[i] != 0) {
            return false;
        }
    }
    return true;
}

static void test_every_password_has_all_classes(void) {
    for (int i = 0; i < 200000; i++) {
        Password password;
        unsigned int seen = 0;
        size_t length = MIN_LENGTH + (size_t)i % 20;

        CHECK(generate_password(&password, length));
        CHECK(strlen(password.text) == length);
        for (size_t c = 0; c < length; c++) {
            unsigned int before = seen;
            bool known = false;
            for (size_t k = 0; k < CLASS_COUNT; k++) {
                if (strchr(CLASSES[k].symbols, password.text[c])) {
                    seen |= 1U << k;
                    known = true;
                }
            }
            CHECK(known && seen >= before);
        }
        CHECK(seen == ALL_CLASSES);
    }
}

static void test_random_below_is_uniform(void) {
    enum { BINS = 70, DRAWS = 1400000 };
    static unsigned int counts[BINS];
    double statistic = 0.0;
    double expected = (double)DRAWS / BINS;

    for (int i = 0; i < DRAWS; i++) {
        uint32_t value = BINS;
        CHECK(random_below(BINS, &value) && value < BINS);
        counts[value % BINS]++;
    }
    for (int i = 0; i < BINS; i++) {
        double difference = counts[i] - expected;
        statistic += difference * difference / expected;
    }
    CHECK(statistic > 25.0 && statistic < 140.0);
}

static void test_random_failure_leaves_nothing_behind(void) {
    for (int calls = 0; calls < 20; calls++) {
        Password password;
        memset(&password, 'x', sizeof(password));
        random_mode = 2;
        random_calls_left = calls;
        CHECK(!generate_password(&password, 20));
        CHECK(all_zero(&password, sizeof(password)));
    }
    random_mode = 1;
    Password password;
    uint32_t prime;
    CHECK(!generate_password(&password, 20));
    CHECK(all_zero(&password, sizeof(password)));
    CHECK(!generate_prime(&prime));
    random_mode = 0;
}

static void test_length_limits(void) {
    Password password;
    CHECK(!generate_password(&password, 0));
    CHECK(!generate_password(&password, MIN_LENGTH - 1));
    CHECK(!generate_password(&password, MAX_LENGTH + 1));
    CHECK(generate_password(&password, MAX_LENGTH));
    CHECK(password.text[MAX_LENGTH] == '\0');
}

static void test_bits(void) {
    CHECK(alphabet_size() == 70);
    CHECK(fabs(password_bits(MIN_LENGTH) - EXPECTED_BITS_12) < 1e-6);
    CHECK(fabs(password_bits(DEFAULT_LENGTH) - EXPECTED_BITS_20) < 1e-6);
    CHECK(fabs(password_bits(MAX_LENGTH) - EXPECTED_BITS_128) < 1e-6);
}

static bool trial_division(uint32_t n) {
    if (n < 2) {
        return false;
    }
    for (uint32_t d = 2; (uint64_t)d * d <= n; d++) {
        if (n % d == 0) {
            return false;
        }
    }
    return true;
}

static void test_primes(void) {
    for (uint32_t n = 0; n < 200000; n++) {
        CHECK(is_prime(n) == trial_division(n));
    }
    for (uint32_t n = MAX_PRIME - 200000; n <= MAX_PRIME; n++) {
        CHECK(is_prime(n) == trial_division(n));
    }
    for (int i = 0; i < 2000; i++) {
        uint32_t prime = 0;
        CHECK(generate_prime(&prime));
        CHECK(prime >= MIN_PRIME && prime <= MAX_PRIME && trial_division(prime));
    }
}

static void test_parse_number(void) {
    static const char *const REJECTED[] = {
        "", " 5", "5 ", "+5", "-5", "0", "11", "abc", "5a", "0x5", "5.0", "1e1", "0005",
        "99999999999999999999", "4294967297", "\xd9\xa5", "5\n"
    };
    unsigned int value = 77;

    for (size_t i = 0; i < sizeof(REJECTED) / sizeof(REJECTED[0]); i++) {
        CHECK(!parse_number(REJECTED[i], 1, 10, &value));
    }
    CHECK(value == 77);
    CHECK(parse_number("1", 1, 10, &value) && value == 1);
    CHECK(parse_number("10", 1, 10, &value) && value == 10);
}

static void test_frames_fit(void) {
    Password password;

    CHECK(generate_password(&password, MAX_LENGTH));
    for (size_t columns = MIN_COLUMNS; columns <= MAX_COLUMNS; columns++) {
        for (int visible = 0; visible < 2; visible++) {
            build_frame(columns, &password, visible);
            CHECK(sensitive.frame_length < sizeof(sensitive.frame));
        }
    }
}

int main(void) {
    test_every_password_has_all_classes();
    test_random_below_is_uniform();
    test_random_failure_leaves_nothing_behind();
    test_length_limits();
    test_bits();
    test_primes();
    test_parse_number();
    test_frames_fit();
    puts(failures == 0 ? "core tests passed" : "core tests FAILED");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
