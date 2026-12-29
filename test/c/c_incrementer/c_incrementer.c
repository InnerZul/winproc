//go:build ignore
// +build ignore

#include <stdio.h>

int main(void) {
    int counter = 1000;
    double input;

    for (;;) {
        printf("Digite um numero: ");
        fflush(stdout);

        if (scanf("%lf", &input) != 1) {
            if (feof(stdin)) return 0;
            fprintf(stderr, "Valor invalido.\n");
            return 1;
        }

        printf("%d\n", counter);
        fflush(stdout);
        counter++;
    }
}
