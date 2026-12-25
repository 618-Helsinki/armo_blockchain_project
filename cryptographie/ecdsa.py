import hashlib
import hmac
from .courbe_secp256k1 import ORDRE, GENERATEUR, multiplier_point


def hacher_message(message):
    if isinstance(message, str):
        message = message.encode("utf-8")
    return hashlib.sha256(message).digest()


def bits_vers_entier(donnees, longueur_bits):
    valeur = int.from_bytes(donnees, "big")
    decalage = len(donnees) * 8 - longueur_bits
    if decalage > 0:
        valeur >>= decalage
    return valeur


def entier_vers_octets(valeur, longueur):
    return valeur.to_bytes(longueur, "big")


def generer_nonce_rfc6979(cle_privee, hachage):
    taille = (ORDRE.bit_length() + 7) // 8
    longueur_bits = ORDRE.bit_length()
    valeur_b = entier_vers_octets(cle_privee, taille)
    valeur_h = entier_vers_octets(bits_vers_entier(hachage, longueur_bits) % ORDRE, taille)

    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + valeur_b + valeur_h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + valeur_b + valeur_h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()

    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidat = bits_vers_entier(v, longueur_bits)
        if 1 <= candidat < ORDRE:
            return candidat
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def generer_cle_privee():
    import secrets
    return secrets.randbelow(ORDRE - 1) + 1


def generer_cle_publique(cle_privee):
    if not 1 <= cle_privee < ORDRE:
        raise ValueError("La clé privée est hors limites.")
    return multiplier_point(cle_privee, GENERATEUR)


def generer_paire_cles():
    cle_privee = generer_cle_privee()
    return cle_privee, generer_cle_publique(cle_privee)


def signer_message(message, cle_privee):
    if not 1 <= cle_privee < ORDRE:
        raise ValueError("La clé privée est hors limites.")

    hachage = hacher_message(message)
    z = bits_vers_entier(hachage, ORDRE.bit_length())

    while True:
        nonce = generer_nonce_rfc6979(cle_privee, hachage)
        point = multiplier_point(nonce, GENERATEUR)
        r = point[0] % ORDRE
        if r == 0:
            hachage = hashlib.sha256(hachage + b"\\x00").digest()
            continue
        s = (pow(nonce, -1, ORDRE) * (z + r * cle_privee)) % ORDRE
        if s != 0:
            return r, s
        hachage = hashlib.sha256(hachage + b"\\x01").digest()


def verifier_signature(message, signature, cle_publique):
    if cle_publique is None or not isinstance(signature, tuple) or len(signature) != 2:
        return False

    r, s = signature
    if not (1 <= r < ORDRE and 1 <= s < ORDRE):
        return False

    hachage = hacher_message(message)
    z = bits_vers_entier(hachage, ORDRE.bit_length())

    try:
        inverse_s = pow(s, -1, ORDRE)
        u1 = z * inverse_s % ORDRE
        u2 = r * inverse_s % ORDRE
        point = additionner_points_verification(
            multiplier_point(u1, GENERATEUR),
            multiplier_point(u2, cle_publique)
        )
        return point is not None and point[0] % ORDRE == r
    except (ValueError, TypeError, ZeroDivisionError):
        return False


def additionner_points_verification(point1, point2):
    from .courbe_secp256k1 import additionner_points
    return additionner_points(point1, point2)
