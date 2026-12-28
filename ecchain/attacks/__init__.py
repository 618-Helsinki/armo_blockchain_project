"""
ecchain — Blockchain pédagogique dont les transactions sont signées
en ECDSA (secp256k1) ou en EdDSA (Ed25519).

Projet ARMO — Master 1 SSI.

Sous-paquets :
    ecchain.crypto      couche cryptographique écrite from scratch
    ecchain.blockchain  transactions, arbre de Merkle, blocs, preuve de travail
    ecchain.attacks     démonstrations d'attaques sur les signatures
"""

__version__ = "1.0.0"
