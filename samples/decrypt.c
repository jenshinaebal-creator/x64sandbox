// Runtime-decrypted strings: the API Calls tab should show plaintext hellos.
#include <windows.h>
#include <stdio.h>
#include <string.h>

static void xor_string(char* s, unsigned char key)
{
    for (; *s; s++) *s ^= key;
}

int main(void)
{
    char name[] = "C:\\Users\\david\\Desktop\\decrypted.txt";
    char text[] = "runtime-decrypted-string";
    char caption[] = "decrypt test";

    // Encrypt in memory, then decrypt at the call site. The API formatter sees
    // the plaintext bytes; a naive byte-only log would show the ciphertext.
    xor_string(name, 0x33);
    xor_string(text, 0x33);
    xor_string(caption, 0x33);

    xor_string(name, 0x33);
    xor_string(text, 0x33);
    xor_string(caption, 0x33);

    HANDLE h = CreateFileA(name, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(h, text, (DWORD)strlen(text), &written, 0);
        CloseHandle(h);
    }
    MessageBoxA(0, text, caption, 0);
    return 0;
}
