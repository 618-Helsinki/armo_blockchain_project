from .champ_fini import inverse_modulaire

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A = 0
B = 7
ORDRE = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GENERATEUR_X = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GENERATEUR_Y = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
GENERATEUR = (GENERATEUR_X, GENERATEUR_Y)
POINT_INFINI = None


def point_valide(point):
    if point is None:
        return True
    x, y = point
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + A * x + B)) % P == 0


def additionner_points(point1, point2):
    if point1 is None:
        return point2
    if point2 is None:
        return point1

    x1, y1 = point1
    x2, y2 = point2

    if x1 == x2 and (y1 + y2) % P == 0:
        return POINT_INFINI

    if point1 == point2:
        if y1 == 0:
            return POINT_INFINI
        pente = (3 * x1 * x1 + A) * inverse_modulaire(2 * y1, P) % P
    else:
        pente = (y2 - y1) * inverse_modulaire(x2 - x1, P) % P

    x3 = (pente * pente - x1 - x2) % P
    y3 = (pente * (x1 - x3) - y1) % P
    return x3, y3


def multiplier_point(scalaire, point=GENERATEUR):
    if scalaire % ORDRE == 0 or point is None:
        return POINT_INFINI
    if scalaire < 0:
        return multiplier_point(-scalaire, (point[0], (-point[1]) % P))

    resultat = POINT_INFINI
    courant = point
    while scalaire:
        if scalaire & 1:
            resultat = additionner_points(resultat, courant)
        courant = additionner_points(courant, courant)
        scalaire >>= 1
    return resultat
