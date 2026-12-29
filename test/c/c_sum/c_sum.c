//go:build ignore
// +build ignore

#include <stdio.h>
#include <stdlib.h>

double sum(double a, double b, double c, double d) {
    return a + b + c + d;
}

int main(void) {
    double a;
    double b;
    double c;
    double d;
    double e;

    printf("a + b + c + d = e\n");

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

    printf("c=");
    fflush(stdout);
    if (scanf("%lf", &c) != 1) {
        fprintf(stderr, "Valor de c invalido.\n");
        return 1;
    }

    printf("d=");
    fflush(stdout);
    if (scanf("%lf", &d) != 1) {
        fprintf(stderr, "Valor de d invalido.\n");
        return 1;
    }

    e = sum(a, b, c, d);
    printf("e=%g\n", e);
    fflush(stdout);
    system("pause");
    return 0;
}
