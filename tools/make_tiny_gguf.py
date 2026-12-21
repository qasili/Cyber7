#!/usr/bin/env python3
"""Create a ~1 MB *random-weight* GGUF model for testing Cyber7's upload / fallback plumbing.

It produces gibberish text on purpose: it exists only so you can verify, without downloading gigabytes, that
uploading a .gguf, selecting it, and the online->local fallback all work on your machine.
For real answers upload a real model (e.g. a Q4_K_M .gguf of Qwen2.5-Instruct, Llama-3.2-Instruct, Phi-3.5-mini).

    pip install gguf numpy
    python tools/make_tiny_gguf.py            # writes tiny-test-model.gguf in the current folder
"""
import sys

import numpy as np
from gguf import GGUFWriter

out = sys.argv[1] if len(sys.argv) > 1 else "tiny-test-model.gguf"
rng = np.random.default_rng(7)

# --- tiny SentencePiece-style vocab: specials, 256 byte tokens, then a few real pieces
tokens, scores, types = ["<unk>", "<s>", "</s>"], [0.0, 0.0, 0.0], [2, 3, 3]
for b in range(256):
    tokens.append(f"<0x{b:02X}>"); scores.append(0.0); types.append(6)
pieces = ["\u2581"] + [chr(c) for c in range(ord("a"), ord("z") + 1)] + [chr(c) for c in range(ord("A"), ord("Z") + 1)] + list(".,:;-_()[]/'\"0123456789")
pieces += ["\u2581the", "\u2581a", "\u2581to", "\u2581of", "\u2581and", "\u2581is", "\u2581in", "\u2581security", "\u2581access", "\u2581least", "\u2581privilege"]
for i, p in enumerate(pieces):
    tokens.append(p); scores.append(-1.0 - i * 0.01); types.append(1)

n_vocab, n_embd, n_head, n_ff, n_layer, n_ctx = len(tokens), 64, 4, 128, 2, 2048

w = GGUFWriter(out, "llama")
w.add_name("cyber7-tiny-test")
w.add_context_length(n_ctx)
w.add_embedding_length(n_embd)
w.add_block_count(n_layer)
w.add_feed_forward_length(n_ff)
w.add_head_count(n_head)
w.add_head_count_kv(n_head)
w.add_layer_norm_rms_eps(1e-5)
w.add_rope_dimension_count(n_embd // n_head)
w.add_file_type(0)
w.add_tokenizer_model("llama")
w.add_token_list(tokens)
w.add_token_scores(scores)
w.add_token_types(types)
w.add_bos_token_id(1)
w.add_eos_token_id(2)
w.add_unk_token_id(0)
w.add_add_bos_token(True)
w.add_chat_template(
    "{% for m in messages %}<|{{ m['role'] }}|>\n{{ m['content'] }}\n{% endfor %}<|assistant|>\n"
)


def mat(*shape):
    return (rng.standard_normal(shape) * 0.05).astype(np.float32)


w.add_tensor("token_embd.weight", mat(n_vocab, n_embd))
w.add_tensor("output_norm.weight", np.ones(n_embd, dtype=np.float32))
w.add_tensor("output.weight", mat(n_vocab, n_embd))
for i in range(n_layer):
    p = f"blk.{i}."
    w.add_tensor(p + "attn_norm.weight", np.ones(n_embd, dtype=np.float32))
    for n in ("attn_q", "attn_k", "attn_v", "attn_output"):
        w.add_tensor(p + n + ".weight", mat(n_embd, n_embd))
    w.add_tensor(p + "ffn_norm.weight", np.ones(n_embd, dtype=np.float32))
    w.add_tensor(p + "ffn_gate.weight", mat(n_ff, n_embd))
    w.add_tensor(p + "ffn_up.weight", mat(n_ff, n_embd))
    w.add_tensor(p + "ffn_down.weight", mat(n_embd, n_ff))

w.write_header_to_file()
w.write_kv_data_to_file()
w.write_tensors_to_file()
w.close()
print(f"wrote {out}")
