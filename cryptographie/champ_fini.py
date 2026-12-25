def additionner(a, b, modulo):
    return (a + b) % modulo


def soustraire(a, b, modulo):
    return (a - b) % modulo


def multiplier(a, b, modulo):
    return (a * b) % modulo


def puissance(a, exposant, modulo):
    return pow(a, exposant, modulo)


def etendre_euclide(a, b):
    if b == 0:
        return a, 1, 0
    pgcd, x1, y1 = etendre_euclide(b, a % b)
    return pgcd, y1, x1 - (a // b) * y1


def inverse_modulaire(a, modulo):
    pgcd, x, _ = etendre_euclide(a % modulo, modulo)
    if pgcd != 1:
        raise ValueError("L'inverse modulaire n'existe pas.")
    return x % modulo
