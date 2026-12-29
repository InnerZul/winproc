//go:build ignore
// +build ignore

#include <stdio.h>

int main(void) {
    int counter = 1000;
    char line[128];

    printf("%d\n", counter);
    fflush(stdout);

    while (fgets(line, sizeof(line), stdin) != NULL) {
        counter++;
        printf("%d\n", counter);
        fflush(stdout);
    }

    return 0;
}
