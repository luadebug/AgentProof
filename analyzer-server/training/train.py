"""One round of LoRA training. Without --start a new adapter is made, with it an earlier one is trained further.

The records are lines of JSON: {"kind": "skill", "name": "skill", "label": 1, "text": "..."}, where label 1 is harmful.
A skill may also have "files": [{"path": "...", "text": "..."}]. The learning rate falls to zero by the end of the
records or of the time, whichever comes first.
"""
import argparse
import json
from pathlib import Path
import random
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from server import PAD, QUESTION, STEP, TOKENS, folder, padded

RECORDS = 16   # of one step of the optimizer
PASS = 4608    # tokens in one pass of the model, with the padding: 18 GB of video memory
POOL = 1024    # records whose lengths are compared, so that like lengths share a pass
WARM = 40      # steps until the learning rate is full


def reader(base):
    """The function that turns a record into the tokens the model is trained on."""
    from transformers import AutoTokenizer
    sys.path.insert(0, str(base))
    from scripts.package_inputs import encode_package  # the released model reads skills in this format
    tokenizer = AutoTokenizer.from_pretrained(base)
    tokenizer.pad_token_id = PAD
    end = tokenizer.encode(QUESTION, add_special_tokens=False)

    def read(record):
        if record['kind'] == 'skill':
            package = {'skill_text': record['text'], 'files': record.get('files') or []}
            return encode_package(tokenizer, package, QUESTION.removeprefix('\nHypothesis: '), TOKENS)[0]
        heading = 'MCP TOOL' if record['kind'] == 'mcp' else record['name']
        ids = tokenizer.encode(f'Premise: [{heading}]\n{record["text"]}', add_special_tokens=False)
        return ids[:TOKENS - len(end)] + end

    return read


def passes_of(data, shuffle):
    """The records in passes of like length: a third less padding than with any 16 records together."""
    passes = []
    for start in range(0, len(data), POOL):
        pool, some = sorted(data[start:start + POOL], key=lambda item: len(item[0])), []
        while pool:
            count = 1
            while (count < min(len(pool), RECORDS)
                   and min(TOKENS, padded(len(pool[count][0]))) * (count + 1) <= PASS):
                count += 1
            some.append(pool[:count])
            pool = pool[count:]
        shuffle(some)
        passes += some
    return passes


def prepared(base, start):
    """The released model with the adapter to train."""
    import torch
    from fla.modules import l2norm
    from fla.ops.utils import cumsum
    from peft import LoraConfig, PeftModel, get_peft_model
    from transformers import AutoModelForSequenceClassification
    # Not tuned again for every length and size of a batch, as in server.py.
    for kernel in (l2norm.l2norm_fwd_kernel, l2norm.l2norm_bwd_kernel):
        kernel.keys = ['D']
    kernel = cumsum.chunk_local_cumsum_scalar_kernel.fn
    kernel.keys = [key for key in kernel.keys if key != 'B']
    model = AutoModelForSequenceClassification.from_pretrained(base, dtype=torch.bfloat16, attn_implementation='sdpa')
    model.config.use_cache = model.config.get_text_config().use_cache = False
    if start:
        model = PeftModel.from_pretrained(model, start, is_trainable=True)
    else:
        model = get_peft_model(model, LoraConfig(
            r=8, lora_alpha=16, lora_dropout=0, task_type='SEQ_CLS',
            target_modules=['q_proj', 'v_proj', 'in_proj_qkv', 'out_proj'], modules_to_save=['score']))
    model.cuda().train()
    for weights in model.parameters():
        if weights.requires_grad:
            weights.data = weights.data.float()
    return model


def train(model, data, out, rate, minutes, rnd):
    import torch
    weights = [w for w in model.parameters() if w.requires_grad]
    optimizer = torch.optim.AdamW(weights, lr=rate, weight_decay=0.01)
    rnd.shuffle(data)
    passes = passes_of(data, rnd.shuffle)
    total, used, seen, steps = sum(len(ids) for ids, _ in data), 0, 0, 0
    start = time.monotonic()
    while passes and (done := max(used / total, (time.monotonic() - start) / (60 * minutes))) < 1:
        for group in optimizer.param_groups:
            group['lr'] = rate * min((steps + 1) / WARM, 1) * (1 - done)
        part = [passes.pop(0)]
        while passes and sum(map(len, part)) < RECORDS:
            part.append(passes.pop(0))
        size, lost = sum(map(len, part)), 0.0
        for batch in part:
            width = min(TOKENS, padded(max(len(ids) for ids, _ in batch)))
            ids = torch.tensor([ids + [PAD] * (width - len(ids)) for ids, _ in batch], device='cuda')
            with torch.autocast('cuda', dtype=torch.bfloat16):
                logits = model(input_ids=ids, attention_mask=torch.ones_like(ids)).logits.float()
            # The score of server.py: above zero means harmful.
            scores = logits[:, 1] - torch.logsumexp(logits[:, [0, 2]], 1)
            labels = torch.tensor([float(label) for _, label in batch], device='cuda')
            loss = torch.nn.functional.binary_cross_entropy_with_logits(scores, labels, reduction='sum')
            (loss / size).backward()
            lost += loss.item()
        torch.nn.utils.clip_grad_norm_(weights, 1.0)
        optimizer.step()
        optimizer.zero_grad(set_to_none=True)
        steps += 1
        seen += size
        used += sum(len(ids) for batch in part for ids, _ in batch)
        if steps < 10 or steps % 10 == 0:
            spent = time.monotonic() - start
            print(f'{seen}/{len(data)} loss {lost / size:.3f}, {used / spent:.0f} tokens/s, '
                  f'{torch.cuda.max_memory_allocated() / 1e9:.1f} GB', flush=True)
        if steps % 100 == 0:
            model.save_pretrained(out / 'part')
    model.save_pretrained(out)
    print(f'{out}: {seen} records, {steps} steps, {(time.monotonic() - start) / 60:.1f} minutes')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--base', type=folder, required=True, help='folder of the released model')
    parser.add_argument('--data', type=Path, required=True, help='JSONL file of the round')
    parser.add_argument('--out', type=Path, required=True, help='new folder for the adapter')
    parser.add_argument('--start', type=folder, help='adapter to train further')
    parser.add_argument('--rate', type=float, required=True, help='highest learning rate')
    parser.add_argument('--minutes', type=float, required=True, help='longest time of the training')
    options = parser.parse_args()
    import torch
    torch.manual_seed(42)
    options.out.mkdir(parents=True)  # an earlier adapter is never overwritten
    read = reader(options.base)
    with options.data.open(encoding='utf-8') as lines:
        data = [(read(record), record['label']) for record in map(json.loads, lines)]
    print(f'{len(data)} records, {sum(len(ids) for ids, _ in data)} tokens', flush=True)
    train(prepared(options.base, options.start), data, options.out, options.rate, options.minutes, random.Random(42))


if __name__ == '__main__':
    main()
