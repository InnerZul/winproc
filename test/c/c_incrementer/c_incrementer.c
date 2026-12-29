//go:build ignore
// +build ignore

#include <conio.h>
#include <stdio.h>

int main(void) {
    int counter = 1000;
    int key;
    int previousKey = 0;

    printf("%d\n", counter);
    fflush(stdout);

    while ((key = _getch()) != EOF) {
        /* Teclas especiais usam um segundo código. */
        if (key == 0 || key == 0xE0) {
            (void)_getch();
        }
        /* Enter pode gerar CR/LF ou CR duplicado; conta uma vez. */
        if ((key == '\r' || key == '\n') &&
            (previousKey == '\r' || previousKey == '\n')) {
            previousKey = 0;
            continue;
        }
        previousKey = key;
        counter++;
        printf("%d\n", counter);
        fflush(stdout);
    }

    return 0;
}
