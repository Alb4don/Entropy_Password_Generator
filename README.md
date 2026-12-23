
- It generates two large prime numbers, computes their product, and derives a unique 20-character password from the result.
- Employs 40 iterations of the Miller-Rabin algorithm to generate reliable prime numbers between 10,000,000 and 100,000,000.
- Supports generating up to 10 passwords in a single run for bulk operations.

 ![entropy](https://github.com/user-attachments/assets/c42e861e-e3c4-4628-8b36-5cfe88900f03)

# Requirements

- A C compiler (e.g., GCC, Clang, or MSVC).
- Access to the Windows API and advapi32.lib for cryptographic functions.
- Access to /dev/urandom or /dev/random for entropy.

# Installation

- Linux and macOS (C compiler, make):

    make
    make check
    sudo make install

- Windows (MinGW-w64), or open the file in Code::Blocks and build it:

      gcc -std=c11 -O2 entropy_password_generator.c -o entropy-password-generator.exe

- `make sanitize` repeats the tests under AddressSanitizer and UndefinedBehaviorSanitizer. `make fuzz` runs three million random command lines through the option parser.

# Usage

- Run it without options to open the screen. Copy the password before leaving, because the screen is cleared on exit.

| Key | Action |
|---|---|
| n or Space | new password |
| + / - | longer / shorter |
| h | hide or show |
| q or Enter | quit |

| Option | Effect |
|---|---|
| --batch [N] | print N passwords, one per line (1 to 10, default 1) |
| --length N | 12 to 128 characters, default 20 |
| --primes | print two random primes and their product |
| --log | write security events to standard error |
| --version, --help | |

- Exit codes: 0 success, 1 failure, 2 invalid arguments, 130 interrupted.
