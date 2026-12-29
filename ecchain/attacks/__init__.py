"""
Démonstrations d'attaques sur les signatures et sur la blockchain.

    nonce_reuse    récupération de clé ECDSA par réutilisation du nonce
    biased_nonce   récupération de clé ECDSA par nonces biaisés (réseaux, LLL)
    malleability   malléabilité (r, n − s) et (R, S + L) ; règle low-s
    replay         rejeu de transaction ; nonce de compte et chain_id
    eddsa_misuse   limites d'EdDSA : API « double clé publique », points de
                   petit ordre, divergence cofactorisé / sans cofacteur
    timing         fuite temporelle du double-and-add ; échelle de Montgomery

Chaque scénario renvoie un dictionnaire de résultats, utilisé par les tests,
par demo.py et par le rapport.
"""
