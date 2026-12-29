# Vecteurs de test

| Fichier | Contenu | Origine |
| --- | --- | --- |
| `ed25519_sign.input` | 1 024 vecteurs Ed25519 (clé secrète, clé publique, message, signature). Les lignes 1, 2, 3 et 1024 sont les vecteurs TEST 1, TEST 2, TEST 3 et TEST 1024 de la RFC 8032, §7.1. | Fichier `sign.input` de l'implémentation de référence d'Ed25519 (Bernstein et al., domaine public), tel que distribué dans le paquet `cryptography_vectors` (projet pyca/cryptography). |
| `openssl_ecdsa_rfc6979.txt` | Vecteurs déterministes de la RFC 6979, annexe A.2, au format des tests OpenSSL (signatures DER). | Paquet `cryptography_vectors`, fichier `asymmetric/ECDSA/RFC6979/evppkey_ecdsa_rfc6979.txt` (copyright OpenSSL Project, licence Apache 2.0). |

Les valeurs de k, r et s de la RFC 6979 (courbe P-256) et le vecteur
TEST SHA(abc) de la RFC 8032 sont recopiés directement du texte des RFC
dans les fichiers de test.
