"""Sequence models with the same interface as detectors.py. Needs PyTorch; a GPU helps.

Supervised, trained on benign and attack episodes:

    GRU          bidirectional GRU, max-pooled                       (RNN)
    LSTM         bidirectional LSTM, max-pooled                      (RNN)
    CNN          1-D convolutions of widths 3, 5 and 7, max-pooled    (TextCNN)
    Transformer  two encoder layers, learned positions, max-pooled
    BERT         four encoder layers with a [CLS] token, first pretrained as a masked
                 language model on the training sequences (labels unused), then
                 fine-tuned on the labels; the head reads [CLS] and the max-pool

Anomaly detector, trained on benign episodes only:

    DeepLog      two-layer LSTM language model of the next operation (Du et al., CCS
                 2017); the score is the mean surprise (negative log-likelihood) per
                 operation, and the alarm is above the 95th percentile of held-back
                 benign episodes

A sequence longer than MAXLEN keeps its first and last halves. With fold=True, what repeats
is folded first (see fold), so that a busy file does not push everything else out: in live
windows beside fio the plain cut leaves the object view little but reads and writes of one file. For the supervised
models, the epoch with the best validation loss on held-back training scripts is kept.
"""

import numpy as np
import torch
from torch import nn

MAXLEN = 1024
DEVICE = "cuda" if torch.cuda.is_available() else "cpu"
PAD, UNK, CLS, MASK, FIRST = 0, 1, 2, 3, 4  # token ids; real tokens start at FIRST


def fold(x, keep=2, longest=4):
    """Shorten repetitions: a block of 1 to longest tokens that follows itself more than keep times stays keep times."""
    x = list(x)
    for w in range(1, longest + 1):
        out, i = [], 0
        while i < len(x):
            block, r = x[i:i + w], 1
            while len(block) == w and x[i + r * w:i + (r + 1) * w] == block:
                r += 1
            if r > keep:
                out += block * keep
                i += r * w
            else:
                out.append(x[i])
                i += 1
        x = out
    return x


def _autocast(kind):
    """bfloat16 on GPUs that have it. Not float16: without loss scaling its small gradients vanish. Recurrent
    networks stay in float32, which their fast GPU kernels support everywhere."""
    on = DEVICE == "cuda" and kind not in ("GRU", "LSTM", "DeepLog") and torch.cuda.is_bf16_supported(including_emulation=False)
    return torch.autocast(DEVICE, dtype=torch.bfloat16, enabled=on)


def _pool(h, pad):
    return h.masked_fill(pad[..., None], -1e4).amax(1)


class _Net(nn.Module):
    def __init__(self, vocab, kind, dim=128):
        super().__init__()
        if kind == "BERT":
            dim = 192
        self.kind, self.emb = kind, nn.Embedding(vocab, dim, padding_idx=PAD)
        if kind in ("GRU", "LSTM"):
            rnn = nn.GRU if kind == "GRU" else nn.LSTM
            self.body = rnn(dim, dim // 2, batch_first=True, bidirectional=True)
        elif kind == "CNN":
            self.convs = nn.ModuleList(nn.Conv1d(dim, dim, k, padding=k // 2) for k in (3, 5, 7))
            dim = 3 * dim
        else:
            layers = 4 if kind == "BERT" else 2
            self.pos = nn.Embedding(MAXLEN + 1, dim)
            layer = nn.TransformerEncoderLayer(dim, 4, 4 * dim if kind == "BERT" else 2 * dim, dropout=0.1,
                                               batch_first=True, norm_first=True)
            self.body = nn.TransformerEncoder(layer, layers, enable_nested_tensor=False)
            if kind == "BERT":
                self.norm = nn.LayerNorm(dim)
                self.mlm = nn.Linear(dim, vocab)  # masked-token head, used in pretraining only
        self.head = nn.Sequential(nn.Dropout(0.2), nn.Linear(2 * dim if kind == "BERT" else dim, 1))

    def encode(self, x):
        pad, h = x == PAD, self.emb(x)
        if self.kind in ("GRU", "LSTM"):
            return self.body(h)[0], pad
        if self.kind == "CNN":
            h = h.masked_fill(pad[..., None], 0).transpose(1, 2)
            return torch.cat([torch.relu(c(h)) for c in self.convs], 1).transpose(1, 2), pad
        h = self.body(h + self.pos(torch.arange(x.shape[1], device=x.device)), src_key_padding_mask=pad)
        return (self.norm(h) if self.kind == "BERT" else h), pad

    def forward(self, x):
        h, pad = self.encode(x)
        z = torch.cat([h[:, 0], _pool(h, pad)], 1) if self.kind == "BERT" else _pool(h, pad)
        return self.head(z).squeeze(-1)


class Deep:
    fold = False  # models saved before this option existed

    def __init__(self, kind, seed=0, epochs=12, batch=32, lr=1e-3, pretrain=None, fold=False):
        self.fold = fold
        self.kind, self.seed, self.epochs, self.batch = kind, seed, epochs, batch
        self.lr = 3e-4 if kind == "BERT" and lr == 1e-3 else lr
        self.pretrain = pretrain if pretrain is not None else max(2, epochs // 2)

    def _cut(self, x):
        if len(x) > MAXLEN and self.fold:
            x = fold(x)
        return list(x[:MAXLEN // 2]) + list(x[-MAXLEN // 2:]) if len(x) > MAXLEN else x

    def _ids(self, x):
        x = self._cut(x)
        ids = [self.vocab.get(t, UNK) for t in x] or [UNK]
        return torch.tensor(([CLS] if self.kind == "BERT" else []) + ids)

    def _batches(self, seqs, order):
        for i in range(0, len(order), self.batch):
            k = order[i:i + self.batch]
            yield k, nn.utils.rnn.pad_sequence([seqs[j] for j in k], batch_first=True).to(DEVICE)

    def _new(self):
        return _Net(len(self.vocab) + FIRST, self.kind).to(DEVICE)

    def _mlm(self, seqs, rng):
        """Masked-language-model pretraining: 15% of tokens, 80% masked, 10% random, 10% kept."""
        opt = torch.optim.AdamW(self.net.parameters(), self.lr, weight_decay=0.01)
        vocab = len(self.vocab) + FIRST
        for _ in range(self.pretrain):
            self.net.train()
            for _, x in self._batches(seqs, rng.permutation(len(seqs))):
                real = x >= FIRST
                pick = (torch.rand(x.shape, device=DEVICE) < 0.15) & real
                if not pick.any():
                    continue
                u = torch.rand(x.shape, device=DEVICE)
                inp = x.clone()
                inp[pick & (u < 0.8)] = MASK
                swap = pick & (u >= 0.8) & (u < 0.9)
                inp[swap] = torch.randint(FIRST, vocab, (int(swap.sum()),), device=DEVICE)
                opt.zero_grad()
                with _autocast(self.kind):
                    h, _ = self.net.encode(inp)
                    loss = nn.functional.cross_entropy(self.net.mlm(h[pick]).float(), x[pick])
                loss.backward()
                nn.utils.clip_grad_norm_(self.net.parameters(), 1.0)
                opt.step()

    def fit(self, X, y):
        torch.manual_seed(self.seed)
        rng, y = np.random.default_rng(self.seed), np.asarray(y)
        self.vocab = {t: i + FIRST for i, t in enumerate(sorted({t for x in X for t in x}))}
        seqs, target = [self._ids(x) for x in X], torch.tensor(y, dtype=torch.float32)
        order = rng.permutation(len(X))
        val, tr = order[:max(1, len(X) // 8)], order[max(1, len(X) // 8):]
        weight = torch.tensor((y[tr] == 0).sum() / max(1, (y[tr] == 1).sum()), dtype=torch.float32, device=DEVICE)
        loss_fn = nn.BCEWithLogitsLoss(pos_weight=weight)
        self.net = self._new()
        if self.kind == "BERT":
            self._mlm([seqs[i] for i in tr], rng)
        opt = torch.optim.AdamW(self.net.parameters(), self.lr, weight_decay=0.01)
        best, state = float("inf"), None
        for _ in range(self.epochs):
            self.net.train()
            for k, x in self._batches(seqs, rng.permutation(tr)):
                opt.zero_grad()
                with _autocast(self.kind):
                    loss = loss_fn(self.net(x).float(), target[k].to(DEVICE))
                loss.backward()
                nn.utils.clip_grad_norm_(self.net.parameters(), 1.0)
                opt.step()
            self.net.eval()
            with torch.no_grad():
                v = sum(loss_fn(self.net(x).float(), target[k].to(DEVICE)).item() * len(k)
                        for k, x in self._batches(seqs, val))
            if v < best:
                best, state = v, {n: p.detach().clone() for n, p in self.net.state_dict().items()}
        self.net.load_state_dict(state)
        return self

    def score(self, X):
        seqs, out = [self._ids(x) for x in X], np.zeros(len(X))
        order = np.argsort([len(s) for s in seqs])
        self.net.eval()
        with torch.no_grad():
            for k, x in self._batches(seqs, order):
                out[k] = torch.sigmoid(self.net(x).float()).cpu().numpy()
        return out

    def predict(self, X):
        return (self.score(X) >= 0.5).astype(int)

    def __getstate__(self):  # saved models load on a CPU-only machine
        d = dict(self.__dict__)
        if "net" in d:
            d["net"] = {k: v.detach().cpu() for k, v in self.net.state_dict().items()}
        return d

    def __setstate__(self, d):
        state = d.pop("net", None)
        self.__dict__.update(d)
        if state is not None:
            self.net = self._new()
            self.net.load_state_dict(state)
            self.net.eval()


class _LM(nn.Module):
    def __init__(self, vocab, dim=128):
        super().__init__()
        self.emb = nn.Embedding(vocab, dim, padding_idx=PAD)
        self.rnn = nn.LSTM(dim, dim, 2, batch_first=True, dropout=0.1)
        self.out = nn.Linear(dim, vocab)

    def forward(self, x):
        return self.out(self.rnn(self.emb(x))[0])


class DeepLog(Deep):
    """Next-operation language model of benign behaviour; scores are surprise, not probabilities."""

    def __init__(self, seed=0, epochs=12, batch=32, lr=1e-3, fold=False):
        super().__init__("DeepLog", seed, epochs, batch, lr, fold=fold)

    def _new(self):
        return _LM(len(self.vocab) + FIRST).to(DEVICE)

    def _ids(self, x):
        x = self._cut(x)
        return torch.tensor([CLS] + [self.vocab.get(t, UNK) for t in x])  # CLS: start of sequence

    def _surprise(self, x):
        logits = self.net(x[:, :-1]).float()
        nll = nn.functional.cross_entropy(logits.transpose(1, 2), x[:, 1:], reduction="none")
        keep = x[:, 1:] != PAD
        return (nll * keep).sum(1) / keep.sum(1).clamp(min=1)

    def fit(self, X, y):
        torch.manual_seed(self.seed)
        rng, y = np.random.default_rng(self.seed), np.asarray(y)
        benign = [x for x, t in zip(X, y) if t == 0]
        hold = set(rng.permutation(len(benign))[:max(1, len(benign) // 4)].tolist())
        learn = [x for i, x in enumerate(benign) if i not in hold]
        self.vocab = {t: i + FIRST for i, t in enumerate(sorted({t for x in learn for t in x}))}
        seqs = [self._ids(x) for x in learn]
        self.net = self._new()
        opt = torch.optim.AdamW(self.net.parameters(), self.lr, weight_decay=0.01)
        for _ in range(self.epochs):
            self.net.train()
            for _, x in self._batches(seqs, rng.permutation(len(seqs))):
                opt.zero_grad()
                with _autocast(self.kind):
                    loss = self._surprise(x).mean()
                loss.backward()
                nn.utils.clip_grad_norm_(self.net.parameters(), 1.0)
                opt.step()
        self.threshold = float(np.quantile(self.score([benign[i] for i in sorted(hold)]), 0.95))
        return self

    def score(self, X):
        seqs, out = [self._ids(x) for x in X], np.zeros(len(X))
        order = np.argsort([len(s) for s in seqs])
        self.net.eval()
        with torch.no_grad():
            for k, x in self._batches(seqs, order):
                out[k] = self._surprise(x).cpu().numpy()
        return out

    def predict(self, X):
        return (self.score(X) > self.threshold).astype(int)


DEEP = {
    "GRU": lambda seed=0, **kw: Deep("GRU", seed, **kw),
    "LSTM": lambda seed=0, **kw: Deep("LSTM", seed, **kw),
    "CNN": lambda seed=0, **kw: Deep("CNN", seed, **kw),
    "Transformer": lambda seed=0, **kw: Deep("Transformer", seed, **kw),
    "BERT": lambda seed=0, **kw: Deep("BERT", seed, **kw),
    "DeepLog": lambda seed=0, **kw: DeepLog(seed, **kw),
}
