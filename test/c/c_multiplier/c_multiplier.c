//go:build ignore
// +build ignore

#include <stdio.h>
#include <stdlib.h>

double multiply(double a, double b) {
    return a * b;
}

int main(void) {
    double a;
    double b;
    double c;

    printf("a * b = c\n");

    printf("a=");
    fflush(stdout);
    if (scanf("%lf", &a) != 1) {
        fprintf(stderr, "Valor de a invalido.\n");
        return 1;
    }

    printf("b=");
    fflush(stdout);
    if (scanf("%lf", &b) != 1) {
        fprintf(stderr, "Valor de b invalido.\n");
        return 1;
    }

    c = multiply(a, b);
    printf("c=%g\n", c);
    fflush(stdout);
    system("pause");
    return 0;
}
