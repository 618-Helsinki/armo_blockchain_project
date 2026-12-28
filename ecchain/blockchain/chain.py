"""
La chaîne : état des comptes, mempool, minage et validation complète.

Modèle à comptes (comme Ethereum) : l'état est un solde et un nonce par
adresse. Une transaction n'est valide que si
    - son schéma est connu et sa signature est correcte ;
    - son chain_id est celui du réseau ;
    - son nonce est exactement le prochain nonce attendu de l'expéditeur ;
    - le solde de l'expéditeur couvre le montant.

Les protections de sécurité sont regroupées dans ChainConfig. Elles sont
toutes ACTIVES par défaut ; les démonstrations d'attaques (ecchain.attacks)
les désactivent une à une pour montrer ce que chacune empêche.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field

from ..crypto.schemes import SCHEMES, reference_registry, scratch_registry
from .block import Block, BlockHeader
from .transaction import COINBASE, Transaction

ZERO_HASH = b"\x00" * 32
MAX_FUTURE_DRIFT = 2 * 3600          # secondes tolérées dans le futur


class ValidationError(Exception):
    """Transaction ou bloc invalide ; le message donne la règle violée."""


@dataclass
class ChainConfig:
    chain_id: int = 1
    difficulty_bits: int = 16
    block_reward: int = 50
    max_txs_per_block: int = 2000
    backend: str = "scratch"             # "scratch" ou "reference"

    # --- Protections (toutes actives par défaut) ---------------------------
    account_nonces: bool = True          # anti-rejeu : nonce de compte séquentiel
    check_chain_id: bool = True          # anti-rejeu inter-chaînes
    enforce_low_s: bool = True           # ECDSA : refuse s > n/2 (non-malléabilité)
    ed25519_cofactored: bool = True      # Ed25519 : équation [8]SB = [8]R + [8]kA
    reject_small_order: bool = True      # Ed25519 : refuse A et R de petit ordre
    txid_includes_signature: bool = False  # True = identifiant malléable (pré-SegWit)
    dedupe_txids: bool = False           # mémoire des txid (redondante avec les nonces de compte)


@dataclass
class ChainReport:
    valid: bool
    height: int
    blocks_checked: int
    transactions_checked: int
    by_scheme: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)
    seconds: float = 0.0


class _State:
    """Soldes, nonces de compte et identifiants déjà inclus."""

    def __init__(self):
        self.balances: dict[str, int] = {}
        self.nonces: dict[str, int] = {}
        self.seen: set[str] = set()

    def copy(self) -> "_State":
        s = _State()
        s.balances = dict(self.balances)
        s.nonces = dict(self.nonces)
        s.seen = set(self.seen)
        return s


class Blockchain:
    def __init__(self, config: ChainConfig | None = None,
                 allocations: dict[str, int] | None = None,
                 genesis_timestamp: int = 1_700_000_000):
        self.config = config or ChainConfig()
        self.allocations = dict(allocations or {})
        self.genesis_timestamp = genesis_timestamp
        self.schemes = self._make_registry()
        self.blocks: list[Block] = []
        self.state = _State()
        self.mempool: list[Transaction] = []
        self._pending = _State()
        self._connect(self._build_genesis(), verify_signatures=False)

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------

    def _make_registry(self):
        c = self.config
        if c.backend == "reference":
            return reference_registry()
        return scratch_registry(require_low_s=c.enforce_low_s,
                                cofactored=c.ed25519_cofactored,
                                reject_small_order=c.reject_small_order)

    def _build_genesis(self) -> Block:
        txs = [Transaction.coinbase(addr, amount, 0, self.config.chain_id,
                                    self.genesis_timestamp)
               for addr, amount in sorted(self.allocations.items())]
        header = BlockHeader(1, 0, ZERO_HASH, Block.merkle_root_of(txs),
                             self.genesis_timestamp, self.config.difficulty_bits)
        header.mine()
        return Block(header, txs)

    # ------------------------------------------------------------------
    # Accès
    # ------------------------------------------------------------------

    @property
    def tip(self) -> Block:
        return self.blocks[-1]

    @property
    def height(self) -> int:
        return self.tip.height

    def balance(self, address: str) -> int:
        return self.state.balances.get(address, 0)

    def next_nonce(self, address: str, pending: bool = True) -> int:
        st = self._pending if pending else self.state
        return st.nonces.get(address, 0)

    def tx_key(self, tx: Transaction) -> str:
        return tx.wtxid() if self.config.txid_includes_signature else tx.txid()

    # ------------------------------------------------------------------
    # Validation d'une transaction
    # ------------------------------------------------------------------

    def check_transaction(self, tx: Transaction, state: _State,
                          verify_signature: bool = True) -> None:
        """Lève ValidationError si tx n'est pas applicable à l'état donné."""
        c = self.config
        if tx.scheme not in SCHEMES:
            raise ValidationError(f"schéma inconnu : {tx.scheme}")
        if c.check_chain_id and tx.chain_id != c.chain_id:
            raise ValidationError(f"chain_id {tx.chain_id} ≠ {c.chain_id} (rejeu inter-chaînes ?)")
        if tx.amount <= 0:
            raise ValidationError("montant non positif")
        if verify_signature and not tx.verify_with(self.schemes[tx.scheme]):
            raise ValidationError("signature invalide")
        key = self.tx_key(tx)
        if c.dedupe_txids and key in state.seen:
            raise ValidationError(f"transaction déjà incluse ({key[:16]}…)")
        sender = tx.sender
        if c.account_nonces:
            expected = state.nonces.get(sender, 0)
            if tx.nonce != expected:
                raise ValidationError(f"nonce {tx.nonce} ≠ nonce attendu {expected} (rejeu ?)")
        if state.balances.get(sender, 0) < tx.amount:
            raise ValidationError("solde insuffisant")

    def _apply(self, tx: Transaction, state: _State) -> None:
        if not tx.is_coinbase:
            sender = tx.sender
            state.balances[sender] -= tx.amount
            state.nonces[sender] = state.nonces.get(sender, 0) + 1
        state.balances[tx.recipient] = state.balances.get(tx.recipient, 0) + tx.amount
        state.seen.add(self.tx_key(tx))

    # ------------------------------------------------------------------
    # Mempool et minage
    # ------------------------------------------------------------------

    def submit(self, tx: Transaction) -> str:
        """Ajoute une transaction au mempool après validation complète."""
        self.check_transaction(tx, self._pending)
        self._apply(tx, self._pending)
        self.mempool.append(tx)
        return tx.txid()

    def mine_block(self, miner: str, timestamp: int | None = None) -> Block:
        """Assemble le mempool dans un bloc, résout la preuve de travail, l'ajoute."""
        c = self.config
        ts = max(timestamp or int(time.time()), self.tip.header.timestamp)
        txs = self.mempool[:c.max_txs_per_block]
        height = self.height + 1
        coinbase = Transaction.coinbase(miner, c.block_reward, height, c.chain_id, ts)
        block_txs = [coinbase] + txs
        header = BlockHeader(1, height, self.tip.hash, Block.merkle_root_of(block_txs),
                             ts, c.difficulty_bits)
        header.mine()
        block = Block(header, block_txs)
        # Les signatures du mempool ont déjà été vérifiées par submit().
        self.add_block(block, verify_signatures=False)
        return block

    # ------------------------------------------------------------------
    # Validation et ajout d'un bloc
    # ------------------------------------------------------------------

    def validate_block(self, block: Block, prev: Block | None, state: _State,
                       verify_signatures: bool = True) -> _State:
        """Valide block au-dessus de prev ; renvoie le nouvel état (state n'est pas modifié)."""
        c, h = self.config, block.header
        if prev is None:
            if h.height != 0 or h.prev_hash != ZERO_HASH:
                raise ValidationError("bloc de genèse mal formé")
        else:
            if h.height != prev.height + 1:
                raise ValidationError(f"hauteur {h.height} ≠ {prev.height + 1}")
            if h.prev_hash != prev.hash:
                raise ValidationError("prev_hash ne désigne pas le bloc précédent (chaînage rompu)")
            if h.timestamp < prev.header.timestamp:
                raise ValidationError("horodatage antérieur au bloc précédent")
        if h.timestamp > time.time() + MAX_FUTURE_DRIFT:
            raise ValidationError("horodatage trop loin dans le futur")
        if h.difficulty_bits != c.difficulty_bits:
            raise ValidationError("difficulté incorrecte")
        if not h.meets_target():
            raise ValidationError("preuve de travail invalide")
        if block.compute_merkle_root() != h.merkle_root:
            raise ValidationError("racine de Merkle incorrecte (transactions modifiées)")
        if not block.transactions:
            raise ValidationError("bloc sans transaction")
        if len(block.transactions) > c.max_txs_per_block + 1:
            raise ValidationError("trop de transactions")

        new = state.copy()
        if prev is None:
            expected = [Transaction.coinbase(a, v, 0, c.chain_id, h.timestamp)
                        for a, v in sorted(self.allocations.items())]
            if [t.serialize() for t in block.transactions] != [t.serialize() for t in expected]:
                raise ValidationError("allocations de genèse inattendues")
            for tx in block.transactions:
                self._apply(tx, new)
            return new

        cb, rest = block.transactions[0], block.transactions[1:]
        if not cb.is_coinbase or cb.amount != c.block_reward or cb.nonce != h.height \
                or cb.chain_id != c.chain_id:
            raise ValidationError("transaction coinbase invalide")
        self._apply(cb, new)
        for i, tx in enumerate(rest, start=1):
            if tx.is_coinbase:
                raise ValidationError(f"tx {i} : coinbase en dehors de la position 0")
            try:
                self.check_transaction(tx, new, verify_signature=verify_signatures)
            except ValidationError as e:
                raise ValidationError(f"tx {i} ({tx.scheme}) : {e}") from None
            self._apply(tx, new)
        return new

    def add_block(self, block: Block, verify_signatures: bool = True) -> None:
        new_state = self.validate_block(block, self.tip, self.state, verify_signatures)
        self.blocks.append(block)
        self.state = new_state
        included = {self.tx_key(t) for t in block.transactions}
        self.mempool = [t for t in self.mempool if self.tx_key(t) not in included]
        self._rebuild_pending()

    def _connect(self, block: Block, verify_signatures: bool) -> None:
        self.state = self.validate_block(block, None, _State(), verify_signatures)
        self.blocks = [block]
        self._rebuild_pending()

    def _rebuild_pending(self) -> None:
        self._pending = self.state.copy()
        kept = []
        for tx in self.mempool:
            try:
                self.check_transaction(tx, self._pending, verify_signature=False)
            except ValidationError:
                continue
            self._apply(tx, self._pending)
            kept.append(tx)
        self.mempool = kept

    # ------------------------------------------------------------------
    # Validation complète de la chaîne
    # ------------------------------------------------------------------

    def validate_chain(self, blocks: list[Block] | None = None) -> ChainReport:
        """
        Rejoue toute la chaîne depuis la genèse sur un état vierge :
        chaînage, preuve de travail, racines de Merkle, coinbase, signatures,
        nonces et soldes. S'arrête au premier bloc invalide.
        """
        blocks = self.blocks if blocks is None else blocks
        t0 = time.perf_counter()
        state, prev = _State(), None
        n_tx, by_scheme, errors = 0, {}, []
        for b in blocks:
            try:
                state = self.validate_block(b, prev, state)
            except ValidationError as e:
                errors.append((b.height, str(e)))
                break
            for tx in b.transactions:
                by_scheme[tx.scheme] = by_scheme.get(tx.scheme, 0) + 1
                n_tx += 1
            prev = b
        return ChainReport(valid=not errors, height=blocks[-1].height,
                           blocks_checked=len(blocks) if not errors else errors[0][0] + 1,
                           transactions_checked=n_tx, by_scheme=by_scheme,
                           errors=errors, seconds=time.perf_counter() - t0)

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------

    def to_json(self, indent: int = 2) -> str:
        return json.dumps({"config": asdict(self.config),
                           "allocations": self.allocations,
                           "blocks": [b.to_dict() for b in self.blocks]},
                          indent=indent, ensure_ascii=False)
