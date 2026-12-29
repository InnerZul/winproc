#include <stdio.h>

double multiply(double a, double b) {
    return a * b;
}

int main(void) {
    double a;
    double b;
    double result;

    printf("Digite o primeiro valor: ");
    if (scanf("%lf", &a) != 1) {
        fprintf(stderr, "Primeiro valor invalido.\n");
        return 1;
    }

    printf("Digite o segundo valor: ");
    if (scanf("%lf", &b) != 1) {
        fprintf(stderr, "Segundo valor invalido.\n");
        return 1;
    }

    result = multiply(a, b);
    printf("Resultado: %g\n", result);
    return 0;
}
