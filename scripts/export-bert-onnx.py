#!/usr/bin/env python3
"""Export BertForSequenceClassification safetensors -> ONNX (opset 14).

Hand-built graph (no torch): embeddings + 12 encoder layers + pooler +
classifier, exact erf GELU, manual LayerNorm. Weights are copied
verbatim from the pinned safetensors checkpoint
(xxhama/bert-base-uncased-webattack rev 856ac73d, Apache-2.0;
see internal/modeldl DefaultClassifierPin).

Usage:
  pip install onnx safetensors onnxruntime numpy
  python3 scripts/export-bert-onnx.py model.safetensors model-fp32.onnx
  # then INT8 dynamic quantization (the pinned default artifact):
  python3 -c "from onnxruntime.quantization import quantize_dynamic, QuantType; \
    quantize_dynamic('model-fp32.onnx','bert-base-uncased-webattack.onnx',\
    weight_type=QuantType.QInt8, op_types_to_quantize=['MatMul'])"

Verified 2026-12-31: FP32 export vs independent NumPy BERT forward,
max logits diff 1.4e-6; INT8 artifact 181,454,871 bytes,
sha256 0f46ae7f8a9c7cfef113ac46c1aa437558b3b08fd3212657e652968013b8fa04,
sample verdicts unchanged, ~40 ms/inference at seq 64 on 1 thread.
Note: position embeddings use a direct Slice (not Range+Gather) —
ONNX Runtime's EnableAll optimizer rewrites Range+Gather into a
broken Slice on this graph.
"""
import sys
import numpy as np
import onnx
from onnx import helper, TensorProto, numpy_helper
from safetensors.numpy import load_file

SRC, DST = sys.argv[1], sys.argv[2]
W = load_file(SRC)
nodes, inits = [], []
uid = [0]

def name(p):
    uid[0] += 1
    return f"{p}{uid[0]}"

def init(arr, n=None):
    n = n or name("c")
    inits.append(numpy_helper.from_array(np.ascontiguousarray(arr), n))
    return n

def node(op, ins, attrs=None, out=None):
    out = out or name("t")
    nodes.append(helper.make_node(op, ins, [out], **(attrs or {})))
    return out

def const_i64(vals):
    return init(np.array(vals, dtype=np.int64))

def const_f32(vals):
    return init(np.array(vals, dtype=np.float32))

def gemm(x, wkey, bkey):
    # MatMul+Add (ORT Gemm rejects rank-3 inputs); weight stored transposed.
    return node("Add", [node("MatMul", [x, init(W[wkey].T.copy())]), init(W[bkey])])

def layernorm(x, wkey, bkey, eps=1e-12):
    mean = node("ReduceMean", [x], {"axes": [-1], "keepdims": 1})
    d = node("Sub", [x, mean])
    var = node("ReduceMean", [node("Mul", [d, d])], {"axes": [-1], "keepdims": 1})
    denom = node("Sqrt", [node("Add", [var, const_f32(eps)])])
    norm = node("Div", [d, denom])
    return node("Add", [node("Mul", [norm, init(W[wkey])]), init(W[bkey])])

# ---- embeddings ----
shape = node("Shape", ["input_ids"])
seq = node("Gather", [shape, const_i64([1])])          # [1]
batch = node("Gather", [shape, const_i64([0])])        # [1]
pos_emb = node("Slice", [init(W["bert.embeddings.position_embeddings.weight"]), const_i64([0]), seq, const_i64([0])])
emb = node("Add", [
    node("Gather", [init(W["bert.embeddings.word_embeddings.weight"]), "input_ids"]),
    pos_emb,
])
emb = node("Add", [emb, node("Gather", [init(W["bert.embeddings.token_type_embeddings.weight"]), "token_type_ids"])])
x = layernorm(emb, "bert.embeddings.LayerNorm.weight", "bert.embeddings.LayerNorm.bias")

# attention mask -> additive [batch,1,1,seq]
mask = node("Cast", ["attention_mask"], {"to": TensorProto.FLOAT})
mask = node("Mul", [node("Sub", [const_f32(1.0), mask]), const_f32(-10000.0)])
mask = node("Reshape", [mask, node("Concat", [batch, const_i64([1, 1]), seq], {"axis": 0})])


for i in range(12):
    p = f"bert.encoder.layer.{i}."
    def heads(t):
        r = node("Reshape", [t, node("Concat", [batch, seq, const_i64([12, 64])], {"axis": 0})])
        return node("Transpose", [r], {"perm": [0, 2, 1, 3]})
    q = heads(gemm(x, p + "attention.self.query.weight", p + "attention.self.query.bias"))
    k = heads(gemm(x, p + "attention.self.key.weight", p + "attention.self.key.bias"))
    v = heads(gemm(x, p + "attention.self.value.weight", p + "attention.self.value.bias"))
    scores = node("MatMul", [q, node("Transpose", [k], {"perm": [0, 1, 3, 2]})])
    scores = node("Div", [scores, const_f32(8.0)])
    probs = node("Softmax", [node("Add", [scores, mask])], {"axis": -1})
    ctx = node("Transpose", [node("MatMul", [probs, v])], {"perm": [0, 2, 1, 3]})
    ctx = node("Reshape", [ctx, node("Concat", [batch, seq, const_i64([768])], {"axis": 0})])
    attn = gemm(ctx, p + "attention.output.dense.weight", p + "attention.output.dense.bias")
    x = layernorm(node("Add", [x, attn]), p + "attention.output.LayerNorm.weight", p + "attention.output.LayerNorm.bias")
    inter = gemm(x, p + "intermediate.dense.weight", p + "intermediate.dense.bias")
    # exact GELU: 0.5 * x * (1 + erf(x / sqrt(2)))
    gelu = node("Mul", [node("Mul", [inter, const_f32(0.5)]),
                        node("Add", [const_f32(1.0), node("Erf", [node("Div", [inter, const_f32(1.4142135623730951)])])])])
    out = gemm(gelu, p + "output.dense.weight", p + "output.dense.bias")
    x = layernorm(node("Add", [x, out]), p + "output.LayerNorm.weight", p + "output.LayerNorm.bias")

cls = node("Slice", [x, const_i64([0]), const_i64([1]), const_i64([1])])
cls = node("Reshape", [cls, node("Concat", [batch, const_i64([768])], {"axis": 0})])
pooled = node("Tanh", [gemm(cls, "bert.pooler.dense.weight", "bert.pooler.dense.bias")])
logits = node("Add", [node("MatMul", [pooled, init(W["classifier.weight"].T.copy())]),
                      init(W["classifier.bias"])], out="logits")

graph = helper.make_graph(
    nodes, "bert-base-uncased-webattack",
    [helper.make_tensor_value_info(n, TensorProto.INT64, ["batch", "seq"])
     for n in ("input_ids", "attention_mask", "token_type_ids")],
    [helper.make_tensor_value_info("logits", TensorProto.FLOAT, ["batch", 5])],
    inits)
model = helper.make_model(graph, producer_name="yingshield-export",
                          opset_imports=[helper.make_opsetid("", 14)])
model.ir_version = 8
onnx.checker.check_model(model)
onnx.save(model, DST)
print("saved", DST)
